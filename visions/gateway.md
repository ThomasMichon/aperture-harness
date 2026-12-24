# Aperture Gateway: Named Tunnel Hub, Global State & Dual-Tier Fleet SSH

Part of the [Aperture Harness vision](README.md).

## Providers broadcast; consumers resolve by name

Aperture Gateway is a **tunnel-service container** where every service in the fleet—including authoritative services co-located on the Gateway host itself—dials outbound and registers a typed identity:

- **`service`**: logical capability name (for example `ssh`, `chamber-roster`, `bridge-roster`, `vault-registrar`, `vault-relay`, `ahp-host`).
- **`role`**: operational role (`authority`, `proxy`, `provider`, `user`, `admin`).
- **`machineId` & `generation`**: owning machine and Switchframe/container generation number.

Consumers never memorize IP addresses or static localhost ports. A CLI, SSH `ProxyCommand`, or container client opens a named stream through its local Gateway connector over a per-user **Named Pipe** (Windows) or **Unix domain socket** (macOS/Linux), and Gateway routes the multiplexed binary stream to the matching registered provider.

## Centralized global state & stateless satellites

Gateway is the fleet's single authoritative store for global state so containerized satellites (Bridge, Chamber, MCP proxies, Search/Chronicle) remain stateless and replaceable:

- **What Gateway owns centrally:** Fleet presence and capability rosters, active agent sessions, task/ask routing, handoff batons, and the **global catalog of machine-resident durable assets** (Git worktrees, product checkouts, build artifacts, and prototypes tracked by `(machineId, path, repo, branch, owner, lease)`).
- **Disk vs. Gateway boundary:** Actual Git worktrees, source repositories, artifacts, and prototypes stay on real machine disks—never inside ephemeral container layers or Switchframe slots. Disk is the source of truth for files and Git refs; Gateway owns global discovery, ownership, and leases reconciled from stateless host probes rather than fragile duplicated registries on every workstation.
- **Version-over-version state contract:** Gateway's durable store (versioned JSON or single embedded `node:sqlite` database) carries an explicit `schemaVersion`, uses strictly additive schema evolution within a version, takes an automatic pre-migration snapshot backup before any version bump, closes cleanly on container stop/upgrade, and passes checked-in `N-1` / `N+1` compatibility fixtures in CI. Breaking bumps refuse incompatible rollback **before** activation, naming affected records and the backup path.

## Service-API-first control plane & Gateway-served web surfaces

Gateway is not only a raw byte tunnel—it is the **service-API-first control plane** for the entire fleet (`gateway-control/1` over multiplexed streams and authenticated `/api/v1/*` HTTP/SSE/WebSocket endpoints). All management reads and orchestration mutations—observing machines, roles, AHP Hosts, Venues, Venue sources, repositories, worktrees, and sessions; instantiating sessions; attaching/detaching venues; and validating live connections—are implemented once in Gateway and consumed symmetrically by thin CLI/TTY tools, an agent-facing MCP toolset, and Gateway-served web apps (accessed directly or reverse-proxied onto `127.0.0.1` via the local Gateway Connector). See [Service-API-First Control Plane, Web Observatory & Client Surfaces](control-plane-and-ui.md).

## Zero-downtime generation handover

When Switchframe activates a new suite generation or a container image redeploys, the incoming generation (`N+1`) connects and registers alongside generation `N`. Gateway immediately routes **new** streams to `N+1` while existing streams on `N` stay open until they drain and close—matching Switchframe's peer-switchover model.

## Pluggable carriers and pluggable authentication

The Gateway wire protocol (`aperture-gw/1`) is identical across every deployment; only the outer carrier and identity verifier vary by configuration:

| Environment | Carrier beneath `aperture-gw/1` | Auth provider |
|---|---|---|
| **Personal / home fleet** | Direct TLS on internal LAN DNS with automatic fallback to an external HTTPS tunnel (such as Cloudflare Tunnel) | Cloudflare Access, Authelia, GitHub OIDC, mTLS, or local shared token |
| **Enterprise / cloud fleet** | Direct private HTTPS or an external stdio/TCP tunnel command (supplied by a companion suite or host CLI) | OIDC / JWT with role claims (configured externally; never hardcoded in Gateway) |

## Dual-tier SSH with local-desktop consent

Every managed host connector can expose two distinct SSH roles:

1. **User-interactive SSH (`service: "ssh", role: "user"`):** Standard non-elevated sessions for routine operator and agent work.
2. **Admin-level SSH (`service: "ssh", role: "admin"`):** Elevated machine-administration sessions, strictly gated by a **cryptographically signed, short-lived, target-scoped elevation assertion**.

To prevent UAC or elevation prompts from appearing on headless or remote target machines:
- Each operator workstation keeps its admin signing key protected behind local OS administrator ACLs (unreadable by non-elevated processes).
- Requesting admin SSH triggers an **on-demand elevation prompt on the operator's local desktop**, unlocking the key just long enough to sign an Ed25519 assertion scoped to the operator, target machine (or explicit fleet scope), and expiry window.
- To avoid elevation fatigue during authorized multi-step maintenance, an operator may mint a **time-bounded session grant** (`scope: "session"`) in addition to single-use assertions (`scope: "single"`).
- Gateway itself never holds admin private keys; the target host's `ssh/admin` provider independently verifies the signature, target scope, expiry, and single-use nonce before opening an elevated session.

## Parallel SSH layer & multi-harness conflict isolation

An operator machine can host multiple harnesses (for example a work fleet and a personal fleet) alongside an existing legacy SSH layer (`~/.ssh/config.d/50-*`). Aperture Gateway never overwrites non-Aperture SSH fragments or lets a second harness silently hijack another harness's machine management or route:

- **Namespaced fragments & qualified aliases:** Each harness owns `60-aperture-gw-<namespace>.conf` using a version-blind Switchframe outer stub (`gateway proxy-ssh --namespace <ns> --machine <id> --role user|admin`). Qualified aliases (`agw.<namespace>.<machine>` and `agw.<namespace>.<machine>.admin`) remain permanently parallel and conflict-free.
- **Explicit conflict detection before writing:** `gateway ssh-config` audits all declared harness manifests and existing external `~/.ssh/config(.d)` files for `namespace-collision`, `management-owner-conflict`, `gateway-pathway-conflict`, `admin-key-conflict`, `alias-collision`, and `external-alias-collision`.
- **Fail-closed default with deterministic operator policies:** Ambiguous conflicts stop emission (`conflictPolicy: "fail"`) until the operator selects `"namespace-only"` (drop ambiguous short aliases while keeping every qualified route parallel) or `"priority"` (machine-local `namespacePriority` / `machineOverrides`).

