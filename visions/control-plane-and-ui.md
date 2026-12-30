# Aperture Service-API-First Control Plane, Web Observatory & Client Surfaces

Part of the [Aperture Harness vision](README.md).

An operator can inspect every part of their agent fleet—machines, roles, AHP Hosts, Venues, Venue sources, repositories, worktrees, sessions, and live connections—and instantiate sessions, attach venues, and validate connectivity from a single authoritative **Gateway Control Plane API**, consumed identically by a Gateway-served web app (direct or localhost-proxied into a browser or Electron/WebView2 shell), a rich CLI/TTY app, and an agent-facing MCP toolset.

## Service-API-First via Gateway (Inverting CLI-First Tooling)

Older agent tool suites evolved **CLI-first**: user-side shell commands accumulated local registries, ad-hoc flags, and screen-scraping adapters that agents later wrapped awkwardly. Aperture inverts that order:

1. **Authoritative Gateway Control Plane Service API (`gateway-control/1`):** Every management read, lifecycle mutation, and health probe lives once inside the **Aperture Gateway** container, backed by the central `gateway-state` store and live provider registry.
2. **Dual transport, single schema:** The exact same versioned operation catalog serves:
   - **Multiplexed Gateway stream RPC (`service: "gateway-control", role: "authority"`):** Zero exposed ports required; any host or container connected through its local Gateway Connector Named Pipe / Unix socket invokes operations identically over `aperture-gw/1`.
   - **Authenticated HTTP/JSON + SSE + WebSocket API (`/api/v1/*`):** Served directly by Gateway for web apps, direct HTTPS operators, and local reverse proxies, including live event streaming (`/api/v1/events`) and AHP WebSocket proxying (`/api/v1/hosts/:hostId/ahp`).
3. **Thin, zero-duplication client surfaces:** The CLI, rich TTY observatory, MCP toolset, and web UI are strictly thin projections over `gateway-control/1`—never second sources of truth and never reimplementing business logic or local caches on workstations.

## Observatory Domain Model & Core Operations

The Control Plane API exposes a complete, uniform model of the fleet so operators and agents observe and drive the exact same entities:

| Entity | Authoritative Source | Observed Fields & Lifecycle |
|---|---|---|
| **Machines** | Live Gateway connections + `gateway-state` `machines` | `machineId`, online/offline/draining status, OS/arch, generation, principal, live connection age, registered roles. |
| **Roles / Providers** | Live Gateway provider registry | `(service, role, machineId, generation, capabilities, metadata, registeredAt)` across `ssh`, `vault`, `bridge`, `chamber`, `search`, `chronicle`, `ahp-host`, `venue`, and custom providers. |
| **AHP Hosts** | Live `ahp-host` providers + `gateway-state` `hosts` | `hostId`, `machineId`, `computeId`, container/runtime metadata, durable state volume, baseline harness mode (`:ro` slot / resident sidecar / checkout-free), loaded vs. available `guidanceFingerprint` / `guidanceStatus`, active session count, health. |
| **Venue Sources** | `gateway-state` `venueSources` + Chamber roots | Built-in projected read-only Machine Venues (composed from the 3-layer harness stack, zero per-machine repos), shared read-only Knowledge mirrors, explicit operator-approved `$HOME` escape hatches, singleton checkouts, repository roots, and dynamic container/worktree templates eligible for allocation. |
| **Venues** | Live `venue` providers + `gateway-state` `venues` | `venueId`, `sourceId`, `machineId`, kind (`machine-harness`, `knowledge-ro`, `home-escape-hatch`, `static`, `worktree`, `container`, `codespace`), validated handle/prefix, tool projection mode (`muxed` `venue_*` vs. `<prefix>_<tool>` fallback + `schemaDrift` diagnostics), projected AHP `customizations`, platform, offered tools, lifecycle state (`available` → `assigned` → `claimed` → `proved-usable` → `draining`), exclusive lease, `venueModelRequests === 0` invariant. Read-only projections also expose `projectionDigest`, `customizationNonce`, `provenanceSummary`, and `authorizedPaths`. |
| **Repos & Worktrees** | `gateway-state` `assets` (reconciled from disk) | Durable machine-resident repositories, managed Git worktrees, branch, dirty status, owner, and active leases. Disk remains source of truth for Git/files. |
| **Sessions & Attachments** | `gateway-state` `sessions` + `attachments` + live Host catalog | Active/idle/dormant AHP sessions (`sessionId`, `sessionUri`, `hostId`, model, status) and explicit 1-to-N `Host session ↔ Venue` attachments. |
| **Connection Validation** | On-demand `connections.validate` probes | Live end-to-end checks verifying Gateway carrier, `gateway-state` authority, Vault reachability, Host AHP listener handshake, and Venue tool-projection readiness—returning structured pass/fail diagnostics per hop. |

### Management & Orchestration Actions

Every client surface triggers the same Control Plane mutations:

- **Observe & filter:** Full fleet snapshot (`observatory.snapshot`) plus targeted list/get queries for every entity above and live SSE change notifications.
- **Instantiate & manage sessions:** Create, resume, list, stop, or reload an agent session on any available AHP Host (specifying Host, model/profile, optional initial Venues, and policy; triggering quiet-boundary `hosts.reload` when core Host guidance advances).
- **Connect & manage Venues:** Register Venue sources, provision dynamic Venues (via Chamber + Gantry), single- or batch-attach/detach Venues (1-to-N) to a Host session (with muxed `venue_*` routing and schema-drift diagnostics), refresh read-only projected Machine Venues or Knowledge mirrors (`venues.refresh`), and release ephemeral Venue containers while preserving durable worktrees.
- **Validate connections:** Run on-demand or pre-flight validation across any `(machine, host, venue, vault)` path before handing a session to an operator or agent.

## Symmetric Client Surfaces

### 1. Gateway-Served Web Apps (Direct, Localhost Reverse-Proxied, or Desktop Shell)

- **Served from Gateway:** The Gateway Hub container serves the Observatory & Chat Web App directly—zero extra host daemons and zero host-side npm/bundler trees.
- **Two zero-friction access paths:**
  1. **Direct HTTPS:** Operators on a network with direct authenticated Gateway HTTPS access open the Gateway web URL directly. When the Gateway Hub enables `browserAuth` (cryptographically verified edge identity JWTs and/or OIDC Authorization Code + PKCE with per-Gateway `HttpOnly; SameSite=Lax` `__Host-` session cookies), `/ui` and `/ui/` always require browser SSO credentials before serving the SPA shell (302 to `/auth/login` for OIDC, or `401` when edge-JWT-only). Behind a TLS-terminating reverse proxy over HTTP, the immediate proxy IP/CIDR must be declared in `browserAuth.trustedProxyIps` and must strip/overwrite incoming `X-Forwarded-Proto` with an unambiguous `https` value (and set `browserAuth.publicOrigin` if the proxy rewrites `Host`). Per-route browser credential checks: `POST /api/v1/rpc` and `POST /auth/logout` enforce both same-origin `Origin` and `X-Aperture-CSRF: 1`; WebSocket `/api/v1/hosts/:hostId/ahp` enforces same-origin `Origin`; read-only `GET /api/v1/observatory` and `GET /api/v1/events` authenticate via verified browser SSO credentials directly; explicit `Authorization: Bearer` API/CLI access continues to coexist on `/api/v1/*` routes alongside SSO.
  2. **Localhost reverse proxy (`gateway ui` / `aperture ui`):** On any workstation—including enterprise machines whose Gateway carrier is a stdio/Bastion tunnel with no direct HTTPS route—a thin command tunnels a loopback-only HTTP/WebSocket proxy (`127.0.0.1:<ephemeralPort>`) through the local Gateway Connector Named Pipe / Unix socket (`service: "gateway-http", role: "authority"`). The user opens that loopback URL in their local browser or hosts it inside a thin **Electron / WebView2** desktop wrapper (operating independently of direct Hub `browserAuth`).
- **Off-the-shelf AHP chat UX web-side:** Rather than inventing a custom chat protocol or hand-building rich markdown/tool-approval/terminal/changeset chrome, the web app integrates off-the-shelf AHP web SDKs (such as `@microsoft/agent-host-protocol` with `@ahpd/web` or `ahp-chat` components) connected over Gateway's authenticated AHP WebSocket proxy (`/api/v1/hosts/:hostId/ahp`). The Gateway Observatory owns fleet topology, session creation, venue attachment, and validation; the off-the-shelf AHP web client owns the live conversation pane.

### 2. Agent-Facing MCP Toolset (`gateway mcp`)

- **Schema-derived, zero duplicated logic:** A thin stdio (or Gateway-proxied) MCP server generates its `tools/list` catalog directly from `gateway-control/1`'s typed operation schemas and forwards `tools/call` over the Gateway stream.
- **Single authority for agents:** AHP Host agents use the same `observatory_*`, `session_*`, `venue_*`, and `connection_validate` tools exposed through MCP to inspect fleet state, spin up sessions, attach/detach venues, and verify links without shelling out to CLIs or scraping human tables.

### 3. Scriptable CLI, Rich TTY Observatory & CLI Launcher

- **Scriptable CLI:** Thin commands (`gateway api <op>`, `gateway observatory`, `gateway chat <sessionId> <message> [--wait]`, `gateway transcript <sessionId>`, `gateway ui`, `gateway mcp`, `gateway attach`) speak `gateway-control/1` over the local Gateway Connector pipe with strict JSON output for automation.
- **Rich interactive TTY app:** A terminal-native observatory equivalent to `worktree-manager` renders the live fleet tree (machines, hosts, venues, repos, worktrees, sessions), runs connection validation, attaches venues, and opens sessions directly from a terminal.
- **CLI Launcher & SDK Client path:** Launching into a live session from the terminal opens a loopback Gateway relay (`127.0.0.1:<ephemeralPort>`) and connects stock **`copilot --ahp ws://127.0.0.1:<port> --resume <sessionId>`** as a zero-tool AHP Window. Where terminal launcher ergonomics exceed stock `--ahp` flags (for example automatic model-list advertisement, inline venue switching, or custom session pickers), Aperture evaluates embedding a lightweight **`@microsoft/copilot-sdk` / `@microsoft/agent-host-protocol` CLI client** on the same Gateway relay while keeping stock `copilot --ahp` supported as a first-class window.

## Operational Invariants

- **Zero fifth host daemon:** Neither the web app, the MCP server, nor the localhost reverse proxy adds a persistent host daemon; `gateway ui` and `gateway mcp` are on-demand, process-scoped clients over the existing Gateway Connector pipe.
- **Strict loopback binding & downstream caller authorization for local proxies:** Localhost reverse proxies (`gateway ui`, `gateway attach`) bind strictly to `127.0.0.1` on ephemeral ports and authenticate upstream through the existing per-user Gateway Connector Named Pipe / Unix socket, keeping Gateway credentials strictly server-side (never exported into browser storage). Because loopback listeners can be reached by other local OS accounts or unrelated browser origins—and browser cookies on `127.0.0.1` are not isolated by port—every local proxy must enforce downstream authorization with a per-launch high-entropy secret kept in origin-isolated browser memory (for example handed off via URL fragment and cleared from the URL, never relying on a `127.0.0.1` cookie alone or persistent storage) presented explicitly on API requests and WebSocket handshakes (or as a connection token for local CLI/AHP relays), strict `Host` and `Origin` validation on HTTP requests and WebSocket upgrades (preventing DNS rebinding and cross-site WebSocket hijacking), and CSRF protection on all state-mutating HTTP requests.
- **Additive schema evolution:** New Control Plane collections (`hosts`, `venues`, `venueSources`, `attachments`) extend `gateway-state` additively within `schemaVersion: 1`, preserving `N-1` / `N+1` compatibility and unknown-field round-tripping in CI.
- **Responsive layout containment & Playwright UX verification:** Web UI panels, drawers, toolbars, and cards must enforce CSS grid/flex containment (`minmax(0, ...)` tracks, `min-width: 0`, wrapping toolbars, and bounded responsive grid minimums) so long repository names or narrow viewports never clip or occlude interactive buttons. Every web UX build-out or layout revision must be validated end-to-end with Playwright geometric and visual checks across desktop, narrow, and mobile viewports in Firefox and Chromium/Edge.
