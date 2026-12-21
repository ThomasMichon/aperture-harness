# Aperture Harness Roadmap

Last updated: 2026-12-18

Authoritative intent lives in [visions/README.md](visions/README.md). This roadmap lays out what is already shipped, the hard engineering constraints every contributor and agent must uphold, and the concrete next build-out phases ready for parallel contribution.

---

## Architecture at a Glance: 4 on the Host, Everything Else in Containers

| Layer | Execution Home | Role |
|---|---|---|
| **Host-Native Substrate (Hard Cap: 4)** | User workstations & Linux hosts (zero-dep Node ESM / single binaries, updated by Switchframe) | **1. Switchframe** (auto-updater & Supervisor), **2. Gantry** (multi-machine + OCI container manager + local `maintain` runner), **3. SSH / Relay** (Gateway Host Connector + dual-tier SSH), **4. Vault** (thin host auth relay). |
| **Central State Hub (Container)** | Rootless OCI container (`Podman` preferred; `nerdctl` / `Docker` via `allowedEngines`) | **Aperture Gateway** — named tunnel hub (`aperture-gw/1`) and single schema-versioned global state store (fleet presence, sessions, task/ask routing, handoffs, tracked machine-resident worktrees/repos/artifacts/prototypes). |
| **Replaceable Satellites (Containers)** | Rootless OCI containers pinned by immutable image digest | **Bridge** (containerized agent/AHP hosts, dispatch, messaging, handoffs), **Chamber** (isolated build/test/worktree workspaces mounting tracked host paths), authenticated **MCP proxies**, **Search / Chronicle**. |

No fifth host daemon, no host-side agent orchestrator, and no host-side Python venv / npm package trees are permitted.

---

## Shipped Foundation (Live on `current` / `main`)

- **Gantry (`modules/gantry/`, `modules/containers/`):** Pluggable machine drivers (`local`, `ssh`, external CLI drivers discovered opportunistically via Switchframe `gantry-drivers.json` overlays), layered `allowedEngines` OCI policy, repeat-safe container deployments (`configHash`, `dedupeKey`, immutable secret revisions, bounded readiness rollback, scoped pruning), public Azure Bastion direct & pinned SSH-over-Bastion carriers, and Cloudflare Tunnel (`cloudflared`) OCI sidecar planning/deployment.
- **Aperture Gateway & Dual-Tier SSH (`modules/gateway/`):** Multiplexed `aperture-gw/1` tunnel hub container and zero-downtime generation-draining host connector, static-token / RS256 / EdDSA JWT + live HTTPS Authelia/OIDC JWKS verifier (discovery, TTL cache, concurrent `kid`-rotation refresh, streaming 1 MiB cap), parallel namespaced `60-aperture-gw-<ns>.conf` SSH emitter with distinct `.admin` hostnames and conflict auditing, and local-desktop UAC Ed25519 admin-grant broker (`admin-init`, `admin-grant`, `admin-revoke`).
- **State Contracts & Quality Gates:** `modules/state-contract.mjs` (`schemaVersion`, mode `0600`, nested unknown-field RMW preservation, checked-in `N-1`/`N+1` fixtures), timed two-tier test runner (`budgets.json`), public hygiene lint, and `dev -> current -> stable` promotion pipelines.

---

## Standing Engineering Gates

1. **Zero org-specific assumptions:** Keep public `aperture-harness` 100% organization-neutral; cloud compute CLIs, corporate identity brokers, and work-fleet policies plug in via consuming-harness overlays.
2. **Hard budgets (`budgets.json`):** CI `≤ 3 min/OS`, CLI warm startup `≤ 150 ms` on Linux/macOS (`≤ 400 ms` on Windows), idle host connector/relay `≤ 100 MiB RSS` / `≤ 1%` of 1 CPU core (600 ms/min) / `≤ 1 MiB` heap growth per 50 cycles.
3. **Two-tier test isolation:** Tests are strictly **Tier 1 pure unit** (`< 1 s` per leaf test, sandboxed env, zero host mutation) or **Tier 2 containerized** (disposable rootless Podman container, repo `:ro`). Reserve live host E2E for high-confidence OS-specific verification via Switchframe local overrides.
4. **Cross-release state contract & Desired-State Ledger:** Every persisted JSON/DB schema carries `schemaVersion`, tolerates and preserves unknown fields, and passes checked-in `N-1`/`N+1` fixtures (no per-bugfix legacy env-var flags). Every suite declares its owned `resources` (`stateDirs`, `systemDeps`, `containers`) and optional `retirements[]` in `suite/suite.json` so Switchframe reconciles upgrades, rollbacks, and withdrawals via `applied-ledger.json` without leaving cruft behind.
5. **Code over instructions:** Deterministic work lives in tested commands; skills hold judgment only.

---

## Build-Out Phases (Ready for Parallel Contribution)

### Phase 2A — Unified Sync-Backed Machine Setup & Maintenance (`gantry maintain`) *(Priority Next)*
See [visions/maintenance.md](visions/maintenance.md). Eliminates per-host manual setup and repeated UAC prompts by consolidating host setup and elevated maintenance into **one non-admin local command per machine** with **at most one UAC/`sudo` prompt per batch**:
1. **Sync root & single-writer queue/receipt store (`modules/gantry/maintenance.mjs`):** Auto-discover the operator's trusted sync root (OneDrive `<OneDrive>/Apps/Aperture` on Windows by default; configurable sync root on macOS/Linux) with single-writer immutable task files (`queues/<machineId>/<taskId>.json` + cohort/all targeting) and target-owned receipts (`receipts/<machineId>/<taskId>.json`, `state/<machineId>/status.json`), guarded by `schemaVersion` and `N-1`/`N+1` fixtures.
2. **Declarative built-in handlers + trusted bootstrap/recovery scripts:**
   - Standard idempotent declarative handlers: `ensure-system-sshd`, `sync-admin-authorized-keys`, `init-admin-signing-key`, `ensure-oci-runtime` (respecting `allowedEngines`), `reconcile-gateway-connector`, `reconcile-ssh-config`, and `drain-switchframe-gates`.
   - Support full self-bootstrapping and emergency recovery scripts inside the trusted operator sync folder (always surfaced explicitly in the reviewable plan and SHA-256 hash-bound before elevation).
3. **Two-lane execution:**
   - Background hands-off auto-drain for safe, non-elevated declarative queue items.
   - Local non-admin `gantry maintain [--dry-run] [--machine <id>]` command showing one plain-language plan, running all non-admin steps first, and executing **all** pending elevated steps + Switchframe gates in **one single hash-bound UAC (Windows) or `sudo` (POSIX) worker**.
   - Companion controller commands (`gantry maintain enqueue`, `gantry maintain status`) for queueing fleet-wide prerequisites once and observing per-machine receipts as sync completes.

### Phase 2B — Aperture Vault (Host Piece #4 of 4)
See [visions/vault.md](visions/vault.md).
1. **Thin zero-dep host auth relay (`modules/vault/`):** Per-user Named Pipe (Windows) / `0600` Unix socket (POSIX) + optional scoped Gateway provider, issuing short-lived, audience/URL-bound tokens on demand with zero ambient env secrets and resilient standby when locked.
2. **Pluggable auth providers:** Built-in OS keychain, Git Credential Manager, KeePassXC, and token-file/command providers; Switchframe overlay discovery for consuming-harness identity brokers.
3. **Containerized Vault client & authenticated MCP proxy:** Replaceable OCI container image bridging authenticated HTTP/stdio MCP servers using short-lived Vault tokens.

### Phase 3 — Gateway Central State Hub & Containerized Satellites
See [visions/gateway.md](visions/gateway.md).
1. **Gateway Central State Store:** Single schema-versioned store (`node:sqlite` or versioned atomic store with pre-migration backups and `N-1`/`N+1` CI fixtures) tracking fleet presence, active sessions, task/ask routing, handoffs, and the global catalog of machine-resident durable assets (Git worktrees, product repos, build artifacts, prototypes reconciled from stateless host probes).
2. **Bridge (Containerized Satellite):** Replaceable OCI container hosting Copilot SDK agent sessions, queued task dispatch, peer messaging, and handoff batons against Gateway's central state store.
3. **Chamber (Containerized Satellite):** Replaceable Podman workspace containers bind-mounting tracked host Git worktrees/repos, per-repo account scoping, PR lifecycle, and Gateway-tracked claims.

### Phase 4 — Search, Chronicle & Lean Skills
- Containerized semantic/lexical search index, session chronicle/ramp-up, usage/quota snapshots, and lean markdown-only judgment skills.
