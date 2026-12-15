# Aperture Harness Vision

An operator can connect machines, run persistent containerized agent sessions, broker credentials safely, and isolate workspaces across a personal or enterprise fleet—without manual daemon repairs, hardcoded localhost ports, or organization-specific assumptions baked into the core suite.

## Container-first, federated execution

- **Pluggable OCI runtimes with configurable engine policy:** Support multiple OCI runtimes (**Podman** preferred by default for rootless operation and zero Desktop conflicts, alongside **`nerdctl`** and **Docker** as selectable options). Consuming harnesses or machine configs can restrict allowed engines (for example disallowing Docker on enterprise fleets without Docker licensing) without imposing that restriction upstream on personal/home fleets.
- **Thin host substrate:** Host machines run only the minimal native connectors required to integrate with the OS: **Switchframe** (installer and Supervisor), the **Gateway Host Connector** (outbound tunnel, local IPC pipe/socket, dual-tier SSH bridge), the **Container Manager** (Podman / OSS OCI lifecycle), and the **Vault Auth Relay** (interactive OS/keychain credential brokering). Suite tools ship through Switchframe's stable outer `PATH` binstubs with isolated runtimes so host Python (such as 3.9) and global `PATH` stay untouched and callers never need to adjust env vars.
- **Containerized services everywhere:** The Gateway tunnel hub, Bridge (including container-hosted Copilot SDK 2.0 AHP servers), Chamber workspace runners, and supporting services run in rootless OCI containers—updated cleanly by redeploying container images or by running Switchframe inside long-lived containers.
- **Authority vs. proxy federation:** Always-on hosts run authoritative (`authority`) service instances that hold canonical fleet rosters and durable state. Developer workstations and laptops run thin `proxy` instances that defer to `authority` when online and continue local work with explicit stale-state markers when disconnected.

## Strict portability, layered config, and schema evolution

- **Zero hardcoded ownership or org assumptions:** Repository URLs, domains, DNS names, and authentication providers come strictly from layered configuration or external companion suites.
- **Four-layer dynamic config propagation:** Every suite app and service resolves effective configuration in predictable precedence order: **(1) base suite defaults → (2) consuming harness overlay → (3) operator knowledge/config repository → (4) machine-local overrides**. After any upstream promotion or config-repo update, one-off CLI invocations pick up the updated merged config immediately at startup, and long-running services watch layer change pointers (`fs.watch` plus a backup check) and reload in-process.
- **Atomic whole-suite install + config-driven app self-election:** Switchframe installs complete suites atomically. Individual apps and services elect whether to run or remain dormant based on the machine's layered loadout configuration—avoiding partial-suite install complexity while giving per-machine control.
- **Versioned contracts & forward tolerance:** Every wire protocol (`aperture-gw/1`), suite manifest (`suite-v1`), and configuration file decouples schema version from release version and ignores or warns on unknown fields so machines at mixed versions coexist smoothly during rolling promotions.

## Operational invariants for services and tooling

- **Standby on missing or invalid config:** Long-running services always start cleanly even when configuration is absent or invalid (or when the machine's loadout elects them dormant). Instead of crash-looping, they report `awaiting-config` or `dormant`, watch for changes via `fs.watch` plus a backup check, and activate automatically once enabled with valid config.
- **On-demand authentication (zero ambient secrets):** Services always start cleanly even when credentials are unavailable or expired. Authentication is pulled on-demand per connection or request from an explicit configured provider (token file, credential command, or local broker), never frozen as upfront startup constants, stored in config repos, baked into container images, or read from ambient environment variables.
- **Explicit sequenced gates (for elevated, loadout-altering, or disruptive steps):** Routine updates run hands-off without user prompts. On-machine steps that require Windows UAC (or elevated host privilege), alter machine loadouts, or risk shutting down or disrupting active work sit behind explicit, sequenced gates. Downstream work accumulates cleanly behind the gate until an authorized agent or the user running a single activation command releases it.

## Related visions

- [Citadel: Fleet Manager & Auto-Deployer](citadel.md)
- [Aperture Gateway](gateway.md)
- [Aperture Container Manager](containers.md)
