# Aperture Harness Roadmap

Last updated: 2026-12-30

Authoritative intent lives in [visions/README.md](visions/README.md). This top-level roadmap summarizes the shipped baseline, standing engineering gates, and the active build-out phases—with detailed slice plans broken out into focused sub-pages under `docs/roadmap/` so every document stays small and easy to maintain.

---

## Architecture at a Glance: 4 on the Host, Everything Else in Containers

| Layer | Execution Home | Role |
|---|---|---|
| **Host-Native Substrate (Hard Cap: 4)** | User workstations & Linux hosts (zero-dep Node ESM / single binaries, updated by Switchframe) | **1. Switchframe** (auto-updater & Supervisor), **2. Gantry** (multi-machine + OCI container manager + local `maintain` runner), **3. SSH / Relay** (Gateway Host Connector + dual-tier SSH), **4. Vault** (thin host auth relay). |
| **Central State Hub (Container Pod)** | Rootless OCI containers (`Podman` preferred; `nerdctl` / `Docker` via `allowedEngines`) | **Aperture Gateway** — named tunnel hub (`aperture-gw/1`), deterministic control plane (`gateway-control/1`), four-tier storage pod (Tier 1 relational control/index store, Tier 2 content-addressed object store, Tier 3 local-only Working Wiki Git, Tier 4 deliberate external repos), and encrypted whole-system archival backups. |
| **Replaceable Satellites (Containers)** | Rootless OCI containers pinned by immutable image digest | **AHP Hosts / Bridge** (containerized Copilot SDK runtimes, stateless `decision.ask` Router, Moderators, workers), **Chamber / Venues** (isolated workspaces & reusable compute pools), authenticated **MCP proxies**, **Search**, **Chronicle**, **Telemetry**, and **Session Logging**. |

No fifth host daemon, no host-side agent orchestrator, and no host-side Python venv / npm package trees are permitted.

---

## Shipped Foundation (Live on `stable` / `current` / `dev`)

- **Gantry, Convergent Setup & Sync-Backed Maintenance (`modules/gantry/`, `modules/containers/`):** Pluggable machine drivers (`local`, `ssh`, external CLI overlays), layered `allowedEngines` OCI policy, repeat-safe container & satellite deployments (`gateway`, `bridge`, `chamber`, `search`, `chronicle` with `configHash`, `dedupeKey`, persistent volumes, rollback, scoped pruning), Azure Bastion & Cloudflare Tunnel carriers, secret-free sync-root bootstrap scripts (`aperture gantry bootstrap-scripts`), unified convergent setup (`aperture gantry setup`), and one-command sync-backed maintenance (`aperture maintain` with receipts, loopback-only Win32-OpenSSH, and single batched elevation).
- **Gateway Control Plane (`gateway-control/1`), Web Workbench & AHP Hosts/Venues (`modules/gateway/`, `modules/ahp/`):** Multiplexed `aperture-gw/1` tunnel hub, authoritative `gateway-control/1` API + `/api/v1/*` HTTP/SSE/WS endpoints, symmetric client surfaces (`gateway mcp`, `gateway observatory`, `gateway ui` localhost reverse-proxied Web Workbench at `/ui/`), dynamic multi-repo Worktree Venue Allocator (`venues.provision`, zero-inference prefix enforcement, `rollout.pause`/`rollout.resume`), generation-draining host connector, JWT/Authelia JWKS verifier, parallel namespaced `60-aperture-gw-<ns>.conf` SSH emitter, and local-desktop UAC Ed25519 admin-grant broker.
- **Vault & Authenticated MCP Proxy (`modules/vault/`):** Thin host auth relay (`keychain`, `gcm`, `keepassxc`, `token-file`, `command`, plus Switchframe overlay discovery) and replaceable OCI MCP proxy.
- **Satellites (`modules/bridge/`, `modules/chamber/`, `modules/search/`, `modules/chronicle/`):** Stateless, read-only rootless Podman OCI satellites for Bridge, Chamber, hybrid BM25 + semantic Search, and Chronicle digests/ramp-up/quota snapshots.
- **Release Train, Multi-Version Gauntlet & Fleet Squawk Gate:** `modules/state-contract.mjs` (`schemaVersion`, `N-1`/`N+1`/`v2` fixtures), Desired-State Ledger (`suite/suite.json`), timed two-tier unit/container runner (`budgets.json`), daily rate-limited `promote-stable.yml` running a live rootless-Podman `N-1 → N → N+1 → rollback to N` Gateway/Web-UX/multi-venue gauntlet, fleet `squawkSummary` + `gantry maintain promotion-check`, and fail-closed `stable-squawk` issue gating.

---

## Standing Engineering Gates

1. **Zero org-specific assumptions:** Keep public `aperture-harness` 100% organization-neutral; cloud compute CLIs, corporate identity brokers, and org policies plug in via consuming-harness overlays.
2. **Zero-flake CI & tiered promotion SLAs (`budgets.json`, `REVIEW.md`):** Zero tolerance for transient/flaky CI failures (fix at root cause, never blind reruns or budget inflation). Hard ceilings: **PR CI ≤ 5 min** total (per-OS unit validation **≤ 3 min**, leaf unit tests `< 1 s`), **`dev → current` ≤ 30 min** (or **≤ 1–2 hr** with local-promote from `dev`), **`current → stable` ≤ 6 hr**, CLI warm startup `≤ 150 ms` Linux/macOS (`≤ 400 ms` Windows), idle host connector/relay `≤ 100 MiB RSS` / `≤ 1%` of 1 CPU core.
3. **Cross-release state contract & safe-start recovery:** Every persisted JSON/DB schema carries `schemaVersion`, preserves additive unknown fields without pausing (unknown fields never grant authority), refuses incompatible unattended rollbacks before slot selection, and boots cleanly in safe-start mode on runtime mismatches or backup restore so the operator and repair agents are never locked out.
4. **Code over instructions:** Deterministic work lives in tested commands; skills hold judgment only.

---

## Active & Planned Build-Out Phases

| Phase | Focus | Status | Plan |
|---|---|---|---|
| **Phase 6** | Telemetry Sinks, Incremental Session Logging & Live Release Health | **In Progress** *(PRs #68, #70, #73 merged to `dev`; Gantry pod deployment & automated Connector backfill remaining)* | [docs/roadmap/phase-6-observability-and-session-logging.md](docs/roadmap/phase-6-observability-and-session-logging.md) |
| **Phase 7** | Four-Tier Gateway Storage, Resource-Boundary Fencing & Whole-System Backups | **Shipped** *(PRs #71, #72, #74, #75 merged to `dev`)* | [docs/roadmap/phase-7-storage-fencing-and-recovery.md](docs/roadmap/phase-7-storage-fencing-and-recovery.md) |
| **Phase 8** | Declarative Blueprint, Multi-Forge PRs, Reusable Compute & Thread-Custody Ephemeral Sessions | **Shipped** *(PRs #78, #80, #81, #83 merged to `dev`)* | [docs/roadmap/phase-8-blueprint-venues-and-ephemeral-sessions.md](docs/roadmap/phase-8-blueprint-venues-and-ephemeral-sessions.md) |
| **Phase 9** | Slow Chat Forum, Steering Cards, Global Agenda DAG & Fresh-Session Automated Routines | **Shipped** *(PRs #84, #85, #86, #87 merged to `dev`)* | [docs/roadmap/phase-9-slow-chat-forum-and-routines.md](docs/roadmap/phase-9-slow-chat-forum-and-routines.md) |
| **Phase 10** | Minimal Machine Harness Venues, Multi-Venue Tool Muxing (`venue_*`) & Immutable Host Guidance Reload | **Shipped** *(PRs #91, #94, #95, #96, #97 merged to `dev`)* | [docs/roadmap/phase-10-machine-harnesses-tool-muxing-and-guidance-reload.md](docs/roadmap/phase-10-machine-harnesses-tool-muxing-and-guidance-reload.md) |
| **Phase 11** | Primary `Forum & Tasks` Space, Interactive Route Approval & Tuning Engine, Fleet-Steward Agent Queues & Obligation Visibility | **Shipped** *(PRs #99, #101, #100, #102 and Slice 11.4: Workbench UI)* | [docs/roadmap/phase-11-forum-tasks-routing-approval-and-agent-queues.md](docs/roadmap/phase-11-forum-tasks-routing-approval-and-agent-queues.md) |

> **Sequencing note:** Phase 11 builds directly on the shipped Phases 7–10 and Phase 6 core substrate (while Phase 6's remaining Gantry telemetry-pod deployment and automated Connector backfill finish independently) and breaks into four independently shippable vertical slices gated by unit, control-plane, and Playwright UX verification.
