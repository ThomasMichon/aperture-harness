# Aperture Harness Vision

An operator can connect machines, run persistent containerized agent sessions, broker credentials safely, and isolate workspaces across a personal or enterprise fleet—without manual daemon repairs, hardcoded localhost ports, or organization-specific assumptions baked into the core suite.

## Container-first, federated execution

- **Thin host substrate:** Host machines run only the minimal native connectors required to integrate with the OS: **Switchframe** (installer and Supervisor), the **Gateway Host Connector** (outbound tunnel, local IPC pipe/socket, dual-tier SSH bridge), the **Container Manager** (Podman / OCI lifecycle), and the **Vault Auth Relay** (interactive OS/keychain credential brokering).
- **Containerized services everywhere:** The Gateway tunnel hub, Bridge (including container-hosted Copilot SDK 2.0 AHP servers), Chamber workspace runners, and supporting services run in rootless OCI containers—updated cleanly by redeploying container images or by running Switchframe inside long-lived containers.
- **Authority vs. proxy federation:** Always-on hosts run authoritative (`authority`) service instances that hold canonical fleet rosters and durable state. Developer workstations and laptops run thin `proxy` instances that defer to `authority` when online and continue local work with explicit stale-state markers when disconnected.

## Strict portability and extensibility

- **Zero hardcoded ownership or org assumptions:** Repository URLs, domains, DNS names, and authentication providers come strictly from machine-local configuration or external companion suites.
- **Versioned contracts:** Every wire protocol (`aperture-gw/1`), suite manifest (`suite-v1`), and module interface supports capability negotiation and side-by-side generation handover so Switchframe can roll forward or roll back cleanly.

## Operational invariants for services and tooling

- **Standby on missing or invalid config:** Long-running services always start cleanly even when configuration is absent or invalid. Instead of crash-looping, they report `awaiting-config`, watch for valid configuration via `fs.watch` plus a backup check, and activate automatically once valid config appears.
- **On-demand authentication:** Services always start cleanly even when credentials are unavailable or expired. Authentication is pulled on-demand per connection or request from an explicit configured provider (`tokenFile`, credential command, or local broker), never frozen as upfront startup constants or assumed from ambient environment variables.
- **Opportunistic config pickup:** One-off CLI calls discover active Switchframe suite/harness overlays on startup, and long-running services reload cleanly when their configuration or consuming harness's active slot changes.

## Related visions

- [Citadel: Fleet Manager & Auto-Deployer](citadel.md)
- [Aperture Gateway](gateway.md)
- [Aperture Container Manager](containers.md)
