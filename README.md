# Aperture Harness

A Switchframe-managed suite of composable tools, services, and plugins for container-first, multi-machine agent fleets — designed to start lean and coalesce into a complete agent harness over time.

## Modules

- **Gantry (`modules/gantry/`)** — declarative multi-machine & container fleet manager and auto-deployer, pluggable machine drivers (`local`, `ssh`, external CLI drivers via Switchframe overlays), Azure Bastion & Cloudflare Tunnel carriers, and unified sync-backed machine maintenance (`maintain`).
- **Aperture Gateway (`modules/gateway/`)** — a tunnel-service container where providers broadcast named capabilities and roles (`authority`, `proxy`, `provider`, `user`, `admin`), paired with a thin host-native connector, zero static localhost ports (per-user Named Pipe / Unix domain socket), pluggable carriers & auth verifiers (including live Authelia/OIDC JWKS), parallel namespaced SSH config with conflict detection (`60-aperture-gw-<namespace>.conf`), and dual-tier SSH with local-desktop UAC admin-grant brokering.
- **Container Manager (`modules/containers/`)** — lightweight Podman / rootless OCI lifecycle wrapper (native Linux, Windows Hyper-V preferred / WSL supported, macOS) with layered `allowedEngines` policy, repeat-safe `deploy`, scoped `aperture.managed=true` ownership, and bounded pruning.
- **Vault (`modules/vault/`)** — thin host auth relay brokering short-lived, scope-bound credentials on demand into Gateway and containerized MCP proxies.
- **Bridge (`modules/bridge/`)** — stateless, replaceable OCI container satellite hosting pluggable agent session backends (`stdio-ndjson` AHP/SDK workers and headless command adapters), queued task dispatch, cross-machine peer messaging/asks, and exactly-once handoff batons backed solely by Gateway's central `gateway-state` store.
- **Chamber (`modules/chamber/`)** — stateless, replaceable OCI container satellite for isolated build/test/worktree workspaces bind-mounting tracked host paths, stateless Git asset probing into Gateway `assets`, per-repo account scoping, PR lifecycle plans/publication, and exclusive Gateway-tracked asset leases.
- **Search (`modules/search/`, `search`)** — stateless, replaceable OCI container satellite providing hybrid lexical/semantic search.
- **Chronicle (`modules/chronicle/`, `chronicle`)** — stateless, replaceable OCI container satellite providing session digests, ramp-up, and quota tracking.
- **AHP (`modules/ahp/`, `ahp`)** — command module for the AHP workflow.

## Containers

The suite declares these OCI containers: `aperture-gateway` (tunnel hub and central state store), `aperture-bridge`, `aperture-chamber`, `aperture-search`, and `aperture-chronicle`.

## Background services and jobs

- **`gateway-connector`** — service running `gateway connect`, paired with the host-native connector. Uses peer-restart switchover with a 15s drain and heartbeat-file readiness.
- **`vault-relay`** — service running `vault serve`. Uses peer-restart switchover with a 10s drain and heartbeat-file readiness.
- **`gantry-maintain-auto`** — job running `gantry maintain --auto-non-admin` immediately on any Switchframe slot-diff event (`onSlotChange: "any"`), with an 1800s backstop interval, overlap skipped, and a 300s timeout.

## Design principles

1. **Delivered by Aperture Switchframe.** Promoted as a modular `suite-v1` footprint with immutable version slots, stable outer `PATH` stubs, zero-UAC silent updates, peer generation drain, and strict performance ceilings.
2. **Container-first with thin host connectors.** Run services in rootless OCI containers and keep only minimal OS-bound connectors on the host.
3. **Named services, zero static ports.** Every service—including authoritative masters co-located on the Gateway host—dials outbound into Aperture Gateway with a service name, role, and generation.
4. **Parallel coexistence & organization-neutral portability.** Multiple harnesses (e.g., personal and enterprise fleets) coexist on one machine via isolated namespaces and explicit conflict resolution, with zero org-specific assumptions baked into the public suite.

## Quick start

### 1. Set up a machine from GitHub (converges all paths to the same final state)

With **Node.js (v22+)** and **Git** installed, run the setup script in a normal (non-elevated) shell. It automatically:
- Detects if your trusted sync folder already has a verified `bootstrap-windows.ps1` / `bootstrap-posix.sh` script and offers to run it with your approval;
- Detects if Switchframe and `aperture-harness` are already set up and reconciles straight into `aperture maintain`; or
- Prompts only for minimal cold-start details (canonical machine name, target knowledge/loadout repo, optional suites/sync root/Gateway), prints a **Final Confirmation Summary**, installs Switchframe + `aperture-harness`, ensures your local Ed25519 SSH keypair + sync-root bootstrap receipt, starts the Switchframe Supervisor, and offers to run `aperture maintain`.

**Windows (PowerShell):**

```powershell
$tmp = Join-Path $env:TEMP ("aperture-setup-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
git clone --depth 1 --branch main https://github.com/ThomasMichon/aperture-harness $tmp
try { node (Join-Path $tmp 'modules\gantry\setup.mjs') } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
```

**macOS / Linux (bash):**

```bash
(
  tmp="$(mktemp -d)" && trap 'rm -rf "$tmp"' EXIT
  git clone --depth 1 --branch main https://github.com/ThomasMichon/aperture-harness "$tmp"
  node "$tmp/modules/gantry/setup.mjs"
)
```

Once installed, you can re-run the same flow anytime with `aperture gantry setup` (or run `aperture maintain` directly to drain queued elevated tasks in one `UAC`/`sudo` prompt).

### 2. Sync-root fleet bootstrap & queued maintenance (`aperture maintain`)

From an already-configured machine, emit portable, idempotent, secret-free bootstrap scripts into your trusted sync folder (for example `<OneDrive>/Apps/Aperture/scripts/`):

```bash
aperture gantry bootstrap-scripts emit
aperture gantry bootstrap-scripts status
```

On any new or recovered machine, run the emitted script from your sync folder, then drain queued elevated prerequisites in a single `UAC`/`sudo` prompt:

```powershell
# Windows (PowerShell)
& "$env:OneDriveCommercial\Apps\Aperture\scripts\bootstrap-windows.ps1"
aperture maintain
```

```bash
# macOS / Linux (bash)
"$SYNC_ROOT/scripts/bootstrap-posix.sh"
aperture maintain
```

Inspect non-secret public-key receipts published by bootstrapped hosts anytime with `aperture gantry bootstrap-scripts receipts`.

### Local test verification

```bash
node tools/run-tests.mjs --tier unit
```

## Documentation

- [Roadmap](ROADMAP.md)
- [Aperture Harness Vision](visions/README.md)
- [Gantry Fleet Manager Vision](visions/gantry.md)
- [Unified Machine Setup & Maintenance Vision](visions/maintenance.md)
- [Aperture Gateway Vision](visions/gateway.md)
- [Aperture Vault Vision](visions/vault.md)
- [Wire Protocol Specification (`aperture-gw/1`)](docs/gateway-protocol-v1.md)
- [Self-Hosting Gateway & Fleet Setup Guide](docs/self-hosting.md)
- [Contributing](CONTRIBUTING.md)
