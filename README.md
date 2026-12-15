# Aperture Harness

A Switchframe-managed suite of composable tools, services, and plugins for container-first, multi-machine agent fleets — designed to start lean and coalesce into a complete agent harness over time.

## Modules

- **Aperture Gateway (`modules/gateway/`)** — a tunnel-service container where providers broadcast named capabilities and roles (`authority`, `proxy`, `provider`, `user`, `admin`), paired with a thin host-native connector, zero static localhost ports (per-user Named Pipe / Unix domain socket), pluggable carriers & auth verifiers, parallel namespaced SSH config with multi-harness conflict detection (`60-aperture-gw-<namespace>.conf`), and dual-tier SSH with local-desktop UAC admin-grant brokering.
- **Container Manager (`modules/containers/`)** — lightweight Podman / rootless OCI lifecycle wrapper (native Linux, Windows Hyper-V preferred / WSL supported, macOS) with repeat-safe `deploy` (`configHash` + caller-supplied `dedupeKey`), scoped `aperture.managed=true` ownership, and bounded container/image pruning.
- **Bridge** *(planned)* — agent-to-agent and container-hosted Copilot SDK 2.0 (AHP-serving) session communication, task dispatch, and baton handoffs.
- **Vault** *(planned)* — local credential management, short-lived host-station credential brokering/pushing into containers, and authenticated MCP proxying.
- **Chamber** *(planned)* — isolated Git worktrees and containerized workspaces for checkouts, builds, tests, and PR lifecycle.

## Design principles

1. **Delivered by Aperture Switchframe.** Promoted as a modular `suite-v1` footprint with immutable version slots, stable outer `PATH` stubs, zero-UAC silent updates, peer generation drain, and strict performance ceilings.
2. **Container-first with thin host connectors.** Run services in rootless OCI containers and keep only minimal OS-bound connectors on the host.
3. **Named services, zero static ports.** Every service—including authoritative masters co-located on the Gateway host—dials outbound into Aperture Gateway with a service name, role, and generation.
4. **Parallel coexistence & organization-neutral portability.** Multiple harnesses (e.g., personal and enterprise fleets) coexist on one machine via isolated namespaces and explicit conflict resolution, with zero org-specific assumptions baked into the public suite.

## Quick start (local verification)

```bash
node tools/hygiene-lint.mjs
node tools/test-gateway.mjs
node tools/test-ssh-and-broker.mjs
```

## Documentation

- [Aperture Harness Vision](visions/README.md)
- [Aperture Gateway Vision](visions/gateway.md)
- [Wire Protocol Specification (`aperture-gw/1`)](docs/gateway-protocol-v1.md)
- [Contributing](CONTRIBUTING.md)
