# Aperture Harness Roadmap

Last updated: 2026-12-27

Authoritative intent lives in [visions/README.md](visions/README.md). This roadmap lays out what is already shipped, the hard engineering constraints every contributor and agent must uphold, and the concrete next build-out phase ready for contribution.

---

## Architecture at a Glance: 4 on the Host, Everything Else in Containers

| Layer | Execution Home | Role |
|---|---|---|
| **Host-Native Substrate (Hard Cap: 4)** | User workstations & Linux hosts (zero-dep Node ESM / single binaries, updated by Switchframe) | **1. Switchframe** (auto-updater & Supervisor), **2. Gantry** (multi-machine + OCI container manager + local `maintain` runner), **3. SSH / Relay** (Gateway Host Connector + dual-tier SSH), **4. Vault** (thin host auth relay). |
| **Central State Hub (Container)** | Rootless OCI container (`Podman` preferred; `nerdctl` / `Docker` via `allowedEngines`) | **Aperture Gateway** — named tunnel hub (`aperture-gw/1`) and single schema-versioned global state store (fleet presence, sessions, task/ask routing, handoffs, tracked machine-resident worktrees/repos/artifacts/prototypes). |
| **Replaceable Satellites (Containers)** | Rootless OCI containers pinned by immutable image digest | **Bridge** (containerized agent/AHP hosts, dispatch, messaging, handoffs), **Chamber** (isolated build/test/worktree workspaces mounting tracked host paths), authenticated **MCP proxies**, **Search / Chronicle**. |

No fifth host daemon, no host-side agent orchestrator, and no host-side Python venv / npm package trees are permitted.

---

## Shipped Foundation (Live on `stable` / `current` / `main`)

- **Gantry, Convergent Setup & Sync-Backed Maintenance (`modules/gantry/`, `modules/containers/`):** Pluggable machine drivers (`local`, `ssh`, external CLI drivers via Switchframe `gantry-drivers.json` overlays), layered `allowedEngines` OCI policy, repeat-safe container & satellite deployments (`gateway`, `bridge`, `chamber`, `search`, `chronicle` with `configHash`, `dedupeKey`, persistent Gateway state volume, rollback, scoped pruning), Azure Bastion direct & pinned SSH-over-Bastion carriers, Cloudflare Tunnel (`cloudflared`) sidecars, secret-free sync-root script generation (`aperture gantry bootstrap-scripts emit|status|receipts` with SHA-256 manifest), unified convergent setup (`modules/gantry/setup.mjs` / `aperture gantry setup` unifying verified sync-root scripts, already-configured reconcile, and cold interactive onboarding), and one-command sync-backed maintenance (`aperture maintain` with OneDrive/sync-root queues, per-machine receipts, loopback-only Win32-OpenSSH, fleet intent reconciliation, and single batched UAC/`sudo` elevation).
- **Aperture Gateway, Control Plane (`gateway-control/1`), Web Workbench & AHP Hosts/Venues (`modules/gateway/`, `modules/ahp/`):** Multiplexed `aperture-gw/1` tunnel hub container with built-in `gateway-state` central authority, authoritative `gateway-control/1` service API (multiplexed streams + authenticated `/api/v1/*` HTTP/SSE/WS endpoints), symmetric client surfaces (`gateway mcp`, `gateway observatory`, `gateway ui` localhost reverse-proxied Web Workbench at `/ui/` with live AHP chat streaming & idempotent turn dispatch), dynamic multi-repo Worktree Venue Allocator (`venues.provision`, zero-inference prefix enforcement, session lifecycle stop/resume/close with claim gate, `rollout.pause`/`rollout.resume`), zero-downtime generation-draining host connector, static-token / RS256 / EdDSA JWT + live HTTPS Authelia/OIDC JWKS verifier, parallel namespaced `60-aperture-gw-<ns>.conf` SSH emitter with `.admin` hostnames, and local-desktop UAC Ed25519 admin-grant broker.
- **Aperture Vault & Authenticated MCP Proxy (`modules/vault/`):** Thin zero-dep host auth relay (Windows Named Pipe / `0600` POSIX socket) with built-in `keychain`, `gcm`, `keepassxc`, `token-file`, and `command` providers, Switchframe `vault-providers.json` overlay discovery (for consuming-harness brokers such as Entra/WAM), and replaceable OCI MCP proxy (`mcp-proxy.mjs` + `Containerfile`).
- **Containerized Satellites (`modules/bridge/`, `modules/chamber/`, `modules/search/`, `modules/chronicle/`):** Stateless, read-only rootless Podman OCI satellites for **Bridge** (sessions, task dispatch, peer asks, handoffs), **Chamber** (stateless host Git worktree probing, per-repo account scoping, PR lifecycle, exclusive Gateway leases), **Search** (zero-dep hybrid BM25 + pluggable semantic vector search, similarity, and topic clustering over `:ro` corpora and Gateway central state), and **Chronicle** (redacted session digests, takeover ramp-up briefings, activity logs, and honest usage/quota snapshots) — zero fifth host daemon.
- **State Contracts, Desired-State Ledger & Two-Track Release Train:** `modules/state-contract.mjs` (`schemaVersion`, mode `0600`, Windows `EPERM`/`EBUSY` atomic rename retry, nested unknown-field RMW preservation, `N-1`/`N+1`/`v2` fixtures), `suite/suite.json` Desired-State Ledger `resources`, timed two-tier test runner (`budgets.json`), public hygiene lint, `dev -> current` auto-promotion, and post-soak `stable` baseline (`776cf03`).

---

## Standing Engineering Gates

1. **Zero org-specific assumptions:** Keep public `aperture-harness` 100% organization-neutral; cloud compute CLIs, corporate identity brokers, and work-fleet policies plug in via consuming-harness overlays.
2. **Hard budgets (`budgets.json`):** CI `≤ 3 min/OS`, CLI warm startup `≤ 150 ms` on Linux/macOS (`≤ 400 ms` on Windows), idle host connector/relay `≤ 100 MiB RSS` / `≤ 1%` of 1 CPU core (600 ms/min) / `≤ 1 MiB` heap growth per 50 cycles.
3. **Two-tier test isolation:** Tests are strictly **Tier 1 pure unit** (`< 1 s` per leaf test, sandboxed env, zero host mutation) or **Tier 2 containerized** (disposable rootless Podman container, repo `:ro`). Reserve live host E2E for high-confidence OS-specific verification via Switchframe local overrides.
4. **Cross-release state contract & Desired-State Ledger:** Every persisted JSON/DB schema carries `schemaVersion`, tolerates and preserves unknown fields, and passes checked-in `N-1`/`N+1` fixtures (no per-bugfix legacy env-var flags). Every suite declares its owned `resources` (`stateDirs`, `systemDeps`, `containers`) and optional `retirements[]` in `suite/suite.json` so Switchframe reconciles upgrades, rollbacks, and withdrawals via `applied-ledger.json` without leaving cruft behind.
5. **Code over instructions:** Deterministic work lives in tested commands; skills hold judgment only.

---

## Next Build-Out Phases

### Phase 6 — Long-Term Update Reliability, Health Monitoring & `stable` Upgrade/Rollback Gate *(Active Next)*
- **Automated `N-1 -> N -> N+1 -> rollback to N` `stable` promotion gate:** Gate `promote-stable.yml` on real multi-version upgrade and rollback validation across the previous two `stable` releases: spin up persisted Gateway/connector/maintenance state on `N-1`, upgrade to `N` (current `stable`), upgrade to `N+1` (incoming `current` candidate), verify service health, state integrity, and CLI contracts at each step, and roll back cleanly to `N`—failing closed and remaining at `N` if any upgrade or rollback check fails.
- **Continuous update health monitoring & fleet observability:** Surface per-host release track (`current` vs. `stable`), active generation, update/reconcile health, peer-drain status, and pending elevated maintenance into Gateway Observatory and Chronicle so silent update regressions are caught early before `stable` promotion.
- **Multi-forge work-plane & lean judgment skills:** Realize `visions/forges-repos-and-pull-requests.md` (multi-forge repository working sets and PRs-as-conversations) and package lean judgment-only skills invoking tested Aperture APIs/commands directly.
