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
- **`gantry-maintain-auto`** — job running `gantry maintain --auto-non-admin` every 300s, with overlap skipped and a 120s timeout.

## Design principles

1. **Delivered by Aperture Switchframe.** Promoted as a modular `suite-v1` footprint with immutable version slots, stable outer `PATH` stubs, zero-UAC silent updates, peer generation drain, and strict performance ceilings.
2. **Container-first with thin host connectors.** Run services in rootless OCI containers and keep only minimal OS-bound connectors on the host.
3. **Named services, zero static ports.** Every service—including authoritative masters co-located on the Gateway host—dials outbound into Aperture Gateway with a service name, role, and generation.
4. **Parallel coexistence & organization-neutral portability.** Multiple harnesses (e.g., personal and enterprise fleets) coexist on one machine via isolated namespaces and explicit conflict resolution, with zero org-specific assumptions baked into the public suite.

## Quick start (local verification)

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
- [Contributing](CONTRIBUTING.md)
