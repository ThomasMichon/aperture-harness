# Aperture Harness

A Switchframe-managed suite of composable tools, services, and plugins for container-first, multi-machine agent fleets — designed to start lean and coalesce into a complete agent harness over time.

## Modules

- **Gantry (`modules/gantry/`)** — declarative multi-machine & container fleet manager and auto-deployer, pluggable machine drivers (`local`, `ssh`, external CLI drivers via Switchframe overlays), Azure Bastion & Cloudflare Tunnel carriers, and unified sync-backed machine maintenance (`maintain`).
- **Aperture Gateway (`modules/gateway/`)** — a tunnel-service container where providers broadcast named capabilities and roles (`authority`, `proxy`, `provider`, `user`, `admin`), paired with a thin host-native connector, zero static localhost ports (per-user Named Pipe / Unix domain socket), pluggable carriers & auth verifiers (including live Authelia/OIDC JWKS), parallel namespaced SSH config with conflict detection (`60-aperture-gw-<namespace>.conf`), and dual-tier SSH with local-desktop UAC admin-grant brokering.
- **Container Manager (`modules/containers/`)** — lightweight Podman / rootless OCI lifecycle wrapper (native Linux, Windows Hyper-V preferred / WSL supported, macOS) with layered `allowedEngines` policy, repeat-safe `deploy`, scoped `aperture.managed=true` ownership, and bounded pruning.
- **Vault** *(Phase 2B)* — thin host auth relay brokering short-lived, scope-bound credentials on demand into Gateway and containerized MCP proxies.
- **Bridge & Chamber** *(Phase 3 — containerized satellites)* — replaceable OCI containers for agent sessions, dispatch, messaging, handoffs, and isolated build/test/worktree workspaces backed by Gateway's central state store.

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
