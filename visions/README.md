# Aperture Harness Vision

Last revised: 2026-12-27

An operator can connect machines, run persistent containerized agent sessions, broker credentials safely, and isolate workspaces across a personal or enterprise fleet—without manual daemon repairs, hardcoded localhost ports, or organization-specific assumptions baked into the core suite.

## Four on the host; everything else in containers

Host machines stay minimal, predictable, and boring. Only **four** components run natively on any user machine:

1. **Switchframe** — atomic per-user auto-updater and single Supervisor.
2. **Gantry** — OCI container manager (**Podman** preferred by default, with **`nerdctl`** and **Docker** selectable under layered `allowedEngines` policy) and multi-machine compute/driver manager.
3. **SSH / Relay (Gateway Host Connector)** — outbound tunnel, per-user Named Pipe / Unix socket IPC, parallel `60-aperture-gw-<ns>.conf` SSH layer, and dual-tier user/admin SSH.
4. **Vault (Host Auth Relay)** — thin bridge to user-space credentials (OS keychain, credential managers, identity brokers) issuing short-lived, scope-bound tokens on demand without ever exporting reusable secrets into images or config repos.

No fifth host daemon, host-side agent orchestrator, or host-side Python/npm package tree is permitted. Host-native tools stay **zero-dependency** (inspectable JS on the bundled runtime or single binaries) exposed through Switchframe's stable outer `PATH` stubs.

**Everything past those four runs in replaceable OCI containers** — the Aperture Gateway hub, Bridge (containerized agent/AHP hosts, dispatch, peer messaging, handoffs), Chamber (isolated build/test/worktree workspaces), authenticated MCP proxies, and search/chronicle workers. Containing complex and fast-evolving workloads keeps messiness and failure isolated to disposable containers whose rollback is reverting a single immutable image digest.

## Centralized global state in Gateway, stateless satellites, and tracked machine assets

- **Central state authority in Gateway:** Global fleet control state lives centrally in the authoritative **Aperture Gateway** container pod across its four-tier storage architecture (relational PostgreSQL control & index store, content-addressed object store for attachments/artifacts, local-only Git working wiki, and deliberate promotion boundaries to curated GitHub Knowledge/Harness repos): machine/container presence, agent sessions, ownership claims, Forum threads, Steering Cards, Global Agenda DAG, durable Routines, handoff batons, and the global catalog of machine-resident durable assets. Gateway also emits encrypted, whole-system archival backups so zero-SLA Gateway hosts can be restored from one archive file. Separate, bounded evidence stores hold operational telemetry and sanitized session history; neither owns live fleet or session state.
- **Stateless/replaceable satellites:** Containerized services operate as satellites against Gateway rather than duplicating local databases across workstations.
- **Machine-resident durable assets:** Git worktrees, product repositories, build artifacts, and prototypes live on actual machine disks (never inside ephemeral container layers or Switchframe slots). Disk remains the source of truth for Git/files; Gateway holds global tracking, ownership, and leases reconciled from stateless host probes.

## Strict portability, layered config, and cross-release state contracts

- **Zero hardcoded ownership or org assumptions:** Repository URLs, domains, DNS names, cloud compute drivers, and authentication providers come strictly from layered configuration or consuming harnesses.
- **Four-layer dynamic config propagation:** Every suite app and service resolves effective configuration in predictable precedence order: **(1) base suite defaults → (2) consuming harness overlay → (3) operator knowledge/config repository → (4) machine-local overrides**. Consuming harnesses act as consumers and configurators behind the scenes while users and agents invoke `aperture-harness` and `switchframe` directly on `PATH`.
- **Atomic whole-suite install + Desired-State Ledger:** Switchframe installs complete suites atomically and reconciles every host via a level-triggered **Desired-State Ledger (`applied-ledger.json`)**—diffing each release's complete declared footprint (`apps`, `resources.stateDirs`, `resources.systemDeps`, `resources.containers`, and optional `retirements[]`) against owned host state across three retention classes (Class A ephemeral auto-retire, Class B `cache`/`runtime` two-phase mark-and-sweep after `keepSlots`, Class C durable user state & cross-suite refcounted `systemDeps` surfacing zero-refcount cleanup into `aperture maintain`). Individual apps and services elect whether to run or remain dormant based on layered configuration.
- **Cross-release state contract (always bootable & repairable):** Every persisted JSON file and Gateway store schema carries an explicit `schemaVersion`. Readers validate known fields, tolerate unknown additive fields within a supported `schemaVersion` without pausing execution, and preserve them on read/modify/write (unknown fields never grant authority). Release `N` reads both `N-1` and `N+1` records within the same schema version, guarded in CI by checked-in fixtures. Breaking `schemaVersion` bumps take an atomic pre-migration backup and refuse incompatible unattended rollback before slot selection, naming affected records and the backup path; if a breaking `schemaVersion` or contract mismatch still occurs at runtime (such as after a manual rollback or direct binary downgrade), services **start cleanly in safe-start mode**: compatible records stay usable, ordinary serializer writes to incompatible records are blocked to prevent corruption by an older serializer, and interactive operator sessions and repair agents remain fully unblocked to inspect and run explicit, backed-up, version-aware migration or repair. Rollback selects a prior Switchframe slot or container image digest — never accumulating per-bugfix legacy-behavior environment variable flags.
- **Two-track release train with `stable` health and compatibility gates:** `dev` promotes automatically to **`current`** for dogfood/pilot hosts, and cuts weekly (plus qualified hotfixes) to **`stable`** for ordinary installations. Promotion checks the exact candidate against both [live-fleet squawk](telemetry.md#live-fleet-squawk--stable-promotion) and the independent version-over-version deployment and rollback gate (`N-1 → N → N+1 → N`). A failed gate or insufficient evidence leaves `stable` unchanged.
- **Release-scoped consumer guidance:** The promoted suite includes a local Copilot plugin marketplace. Its catalog and plugin versions match the containing release, and its files count toward the suite's footprint budget. The marketplace is generated at promotion, not maintained on the development branch. Guidance adds no host process or authority to modify installed slots, repair a deployment, or contribute source changes.

## Operational invariants for services and tooling

- **Guard real harm only:** Every refusal or check must name the concrete harm it prevents (wrong machine, credential/data leak, unverified code, crossing OS user/account boundaries, deleting unowned files). Run operations and report native failure causes instead of chains of brittle pre-assertions.
- **Standby on missing or invalid config:** Long-running services always start cleanly even when configuration is absent or invalid (or when elected dormant), reporting `awaiting-config` or `dormant` and self-activating via `fs.watch` + backup check once valid.
- **On-demand authentication (zero ambient secrets):** Services always start cleanly even when credentials are unavailable or expired. Credentials are pulled on-demand per connection or request from an explicit configured provider — never frozen at startup, stored in config repos, baked into images, or read from ambient env vars.
- **Explicit sequenced gates & one-command batched maintenance:** Routine updates and safe non-admin declarative queue items run hands-off. Elevated host steps (Windows UAC / Linux `sudo`), disruptive loadout changes, bootstrap/recovery tasks, and Switchframe sequenced gates accumulate per machine in the operator's trusted file-sync root (OneDrive on Windows by default, or an equivalent configured sync folder) and drain through **one non-admin local command per machine** with **at most one elevation prompt per batch**. See [Unified Machine Setup & Maintenance](maintenance.md).
- **Lean by default & zero-flake CI/promotion SLAs:** Every mechanism, option, dependency, and test requires an agreed need and stays within hard budgets: CLI startup ≤ 150 ms on Linux/macOS (≤ 400 ms on Windows, reflecting Windows Node process spawn overhead), idle host connector/relay ≤ 100 MiB RSS / ≤ 1% of 1 CPU core (600 ms/min) / ≤ 1 MiB retained heap growth over 50 maintenance cycles. Transient or flaky CI failures are treated as zero-tolerance defects and fixed at their root cause—never shrugged off with blind reruns. Tiered CI and promotion wall-clock ceilings apply across the release train: **PR CI ≤ 5 min** total (keeping per-OS unit validation ≤ 3 min), **`dev → current` promotion ≤ 30 min** (or **≤ 1–2 hr** when local-promote directly from `dev` is available for dogfooding), and **`current → stable` promotion ≤ 6 hr** (covering multi-version `N-1 → N → N+1 → N` upgrade/rollback gauntlets, fresh-host restore drills, and live-fleet `stable-squawk` gates). Deterministic work lives in tested commands; skills hold judgment only.

## Related visions

- [Gantry: Multi-Machine & Container Fleet Manager](gantry.md)
- [Unified Machine Setup & Maintenance](maintenance.md)
- [Aperture Gateway: Named Tunnel Hub, Global State & Dual-Tier SSH](gateway.md)
- [Aperture Vault: Thin Host Auth Relay](vault.md)
- [Aperture Container Manager](containers.md)
- [Aperture Search: Stateless Hybrid Search Satellite](search.md)
- [Switchframe & Aperture Telemetry](telemetry.md) — operational signals, portable backup, and live release health.
- [Aperture Session Logging](session-logging.md) — sanitized historical session records and analytical queries.
- [Aperture Chronicle](chronicle.md) — human-facing digests, ramp-up briefings, and quota snapshots.
- [Aperture AHP Hosts, Venues & Windows](ahp-hosts-and-venues.md)
- [Aperture Service-API-First Control Plane, Web Observatory & Client Surfaces](control-plane-and-ui.md)
- [Aperture Ownership, Claims & Fleet Topology](ownership-and-topology.md)
- [Aperture Forum & Tasks: Interactive Routing, Fleet-Steward Moderators, Global Agenda & Automated Routines](forum-and-agenda.md) — primary single-operator `Forum & Tasks` space, decision-engine routing with human-in-the-loop approval & tuning dataset, dedicated vs. per-agent follow-up queues, Fleet-Steward Master Agenda, and fresh-session durable routines.
- [Aperture Multi-Forge Repositories, Working Sets & PRs-as-Conversations](forges-repos-and-pull-requests.md)
