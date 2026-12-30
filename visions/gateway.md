# Aperture Gateway: Named Tunnel Hub, Global State, Storage & Dual-Tier Fleet SSH

Last revised: 2026-12-30

Part of the [Aperture Harness vision](README.md).

## Providers broadcast; consumers resolve by name

Aperture Gateway is a **tunnel-service container** where every service in the fleet—including authoritative services co-located on the Gateway host itself—dials outbound and registers a typed identity:

- **`service`**: logical capability name (for example `ssh`, `chamber-roster`, `bridge-roster`, `vault-registrar`, `vault-relay`, `ahp-host`).
- **`role`**: operational role (`authority`, `proxy`, `provider`, `user`, `admin`).
- **`machineId` & `generation`**: owning machine and Switchframe/container generation number.

Consumers never memorize IP addresses or static localhost ports. A CLI, SSH `ProxyCommand`, or container client opens a named stream through its local Gateway connector over a per-user **Named Pipe** (Windows) or **Unix domain socket** (macOS/Linux), and Gateway routes the multiplexed binary stream to the matching registered provider.

## Centralized global state & stateless satellites

Gateway is the fleet's single authoritative store for global state so containerized satellites (Bridge, Chamber, MCP proxies, Search/Chronicle) remain stateless and replaceable:

- **What Gateway owns centrally:** Fleet presence and capability rosters, active agent sessions, ownership claims, Forum threads/posts, Steering Cards, the Global Agenda DAG, durable Routine state machines, handoff batons, and the **global catalog of machine-resident durable assets** (Git worktrees, product checkouts, build artifacts, and prototypes tracked by `(machineId, path, repo, branch, owner, lease)`).
- **Disk vs. Gateway boundary:** Actual Git worktrees, source repositories, build outputs, and prototypes stay on real machine disks—never inside ephemeral container layers or Switchframe slots. Disk is the source of truth for files and Git refs; Gateway owns global discovery, ownership, and leases reconciled from stateless host probes rather than fragile duplicated registries on every workstation.
- **Version-over-version state contract (always bootable, never locked out):** Gateway's durable schemas carry an explicit `schemaVersion`, use strictly additive schema evolution within a version, take an automatic pre-migration snapshot backup before any version bump, close cleanly on container stop/upgrade, and pass checked-in `N-1` / `N+1` compatibility fixtures in CI. Compatible additive unknown fields within a supported `schemaVersion` are preserved cleanly without pausing execution (and never grant authority). Breaking `schemaVersion` bumps block *unattended* downgrade before activation (naming affected records and the backup path); if a manual rollback or breaking contract mismatch encounters incompatible records at runtime, Gateway **still starts cleanly in safe-start mode**: compatible records remain usable, incompatible records are flagged (`schema-warning`) with ordinary serializer writes blocked so an older serializer cannot corrupt newer state, while staying fully inspectable and writable through explicit, backed-up, version-aware migration or repair by the operator or an operator-directed repair agent.

## Four-tier Gateway storage & whole-system archival backups

As Gateway evolves into the operator's persistent **"thinking machine"** (holding Forum threads, Steering Cards, Global Agenda DAG, Routines, working knowledge briefs, and operational history while keeping the external GitHub Knowledge Repo clean and deliberate), Gateway separates persistence into four explicit tiers:

| Tier | Responsibility | Engine & Placement | Rollback & Hygiene |
|---|---|---|---|
| **1. Relational State & Index** | Fleet topology, claims, Forum threads/posts, Steering Cards, Global Agenda DAG, Routine state machines, and hybrid FTS / semantic vector indexes (`pgvector`). | **PostgreSQL** sibling container inside the Gateway pod *(current embedded JSON/SQLite state serves bootstrap/minimal modes and migrates cleanly into Postgres)*. | ACID multi-container concurrency, WAL Point-in-Time Recovery (PITR), and scheduled logical dumps. *(If per-mutation Git-style table branching/revert becomes necessary later, Dolt is the designated evaluation path.)* |
| **2. Freeform Object / Artifact Store** | Execution attachments, worker note-artifacts, screenshots, diffs, Zstd session chunks, and large binary payloads referenced by Tier 1 rows. | Content-addressed object store (CAS behind Gateway API or lightweight rootless S3-compatible container such as **Garage**). | Immutable content-hashed objects (SHA-256), instant deduplication, TTL garbage collection, zero SQL or Git bloat. |
| **3. Internal Working Wiki** *(local-only, never pushed to GitHub)* | Continuously evolving agent-distilled topic briefs, thread syntheses, and fast ramp-up dossiers indexed by [Aperture Search](search.md). | Local bare Git repository on a dedicated Gateway volume (no LFS required while large blobs live in Tier 2). | Full commit history, human-readable diffs, and trivial `git revert` rollback if a distiller agent degrades a brief. |
| **4. Curated External Repositories** *(GitHub)* | The operator's **Knowledge Repo** (the final personalization layer and curated encyclopedia of interests, preferences, and enduring rules) and **Harness Repos**. | Deliberate GitHub PRs and operator-approved commits only. | Never receives raw agent exhaust, scratch artifacts, or silent auto-memory dumps. |

### Zero-SLA Host Resilience: Consistent Backups & Safe-Start Recovery

Because the Gateway pod frequently runs on ephemeral or zero-SLA cloud hosts (cloud dev boxes, remote VMs, or personal servers) that can disappear without warning, Gateway produces **scheduled, atomic, self-contained whole-system backup archives** (modeled after Home Assistant OS full backups)—while recognizing that **restoring an archive should make the system immediately usable and repairable without blindly firing unattended background automations**:

- **Consistent archival cut:** Captures a single mutually consistent snapshot inside the archive binding the **active Tier 1 control-plane backend** (PostgreSQL custom-format dump in full pod deployments, or a consistent snapshot of the embedded JSON/SQLite store in bootstrap/minimal deployments) to the exact **Tier 3** Internal Working Wiki commit (`git bundle`), the actual **Tier 2 non-regenerable artifact bytes** cited by that snapshot (excluding rebuildable caches per policy; referenced object bytes are pinned during export, packaged inside the archive, and checksum-verified before restore activation), the **separate SQLite/FTS5 [Session Logging](session-logging.md) analytical catalog and retained sealed blobs/cursors** (respecting configured retention and deletion decisions so restore never resurrects expired or deleted records when current retention evidence cannot be verified), and a checksummed manifest recording exact release versions, active backend kind, `schemaVersion`s, and restore metadata.
- **Per-agent follow-up queues survive backup and restore:** The archive preserves the queue companion with Tier 1. Restored queues keep their order and waiting blockers, and work already returned for reassignment remains visible.
- **Encrypted off-host shipping & independent key verification:** Archives are encrypted at rest using a Vault-managed backup key (never storing plaintext credentials in sync roots) and shipped automatically to configured off-host durable sinks (trusted OneDrive/sync folder, external object storage, or secondary host) under rolling retention. Fresh-host key access is verified independently of the lost host.
- **Safe-start recovery & fresh authority incarnation (`gantry gateway restore <archive>`):**
  - Restore boots Gateway **immediately interactive and repairable**—the Inbox, Forum, CLI, diagnostics, and operator-directed repair agents work right away—under a fresh, non-reused `authorityIncarnation` outside the restored counter space that invalidates stale background leases and attachments from any prior Gateway instance.
  - **Pause unattended autonomy, not the operator:** Only **unattended background work** (restored mutating Routines and queued unattended `Autopilot` dispatches) starts **paused** behind a visible Recovery banner / Steering Card. The system never refuses to start or blocks an operator-directed agent from diagnosing, reconciling, or repairing state. Before re-enabling restored external/autonomous writes—including via one-click resume—Gateway confirms that any prior Gateway instance is stopped or fenced (revoking prior-incarnation broker/Venue grants so both instances cannot mutate the same targets) and completes host/forge reconciliation for affected items (skipping already-merged PRs and flagging ambiguous deltas instead of repeating external mutations); individual items remain explicitly inspectable and overridable by the operator or a repair agent.
  - **Background reconciliation & honest RPO:** Re-enrolled host probes reconcile on-disk worktrees/containers and forges reconcile live PR/merge state against restored records—skipping already-merged PRs, flagging unknown post-backup assets or deltas for operator/agent triage rather than silently deleting or blindly replaying them. Logical Routine occurrence IDs stay independent of recovery incarnation; recovery **skips missed wall-clock ticks by default** (explicit bounded coalescing only when opted in) and surfaces the unverified time gap since the last off-host archive (explicit RPO) so the operator or a repair agent can review and resume cleanly. Verified continuously in CI against real fresh-host restore drills.

## Mutation Authority, Resource-Boundary Fencing & Partition Tolerance

A database epoch alone cannot stop a network-partitioned worker that still holds SSH, a mounted worktree, or forge credentials. Gateway therefore separates **execution lease**, **resource custody**, and **mutation permission**, enforcing mutation permission at the resource boundary:

- **Managed Venues & SSH partitions:** Exclusive write permission is enforced at the actual resource boundary (keyed to the real underlying resource, not an alias) with full process-tree containment. Write custody transfers only after the previous writer is proven stopped or isolated. When SSH or a machine drops, a brief grace window delays rescheduling without extending authorization or permitting dual writers; if the host remains unreachable past grace, custody stays visibly held in `awaiting-machine` (*"last seen clean"* is never proof of cleanliness or quiescence), and only independent work not touching the old resource may reschedule onto another healthy host. Live operator takeover revokes or settles any active automated writer first.
- **External & forge write broker:** Autonomous remote Git pushes, pull-request actions, and other external forge/API mutations route exclusively through a Gateway-side broker holding write credentials outside worker reach—worker-callable Venue shells and autonomous runtimes receive **read-only** external credentials (never direct push/write forge tokens that could bypass the broker). The broker verifies the current grant, `authorityIncarnation`, and target revision, persists **intent before send**, uses provider preconditions and idempotency keys where supported, and holds lost-response ambiguous writes as **`outcome-unknown`** (never blind retry). Targets that cannot enforce this boundary stay operator-mediated.

## Service-API-first control plane & Gateway-served web surfaces

Gateway is not only a raw byte tunnel—it is the **service-API-first control plane** for the entire fleet (`gateway-control/1` over multiplexed streams and authenticated `/api/v1/*` HTTP/SSE/WebSocket endpoints). All management reads and orchestration mutations—observing machines, roles, AHP Hosts, Venues, Venue sources, repositories, worktrees, and sessions; instantiating sessions; attaching/detaching venues; and validating live connections—are implemented once in Gateway and consumed symmetrically by thin CLI/TTY tools, an agent-facing MCP toolset, and Gateway-served web apps (accessed directly or reverse-proxied onto `127.0.0.1` via the local Gateway Connector). See [Service-API-First Control Plane, Web Observatory & Client Surfaces](control-plane-and-ui.md).

## Zero-downtime generation handover & single-writer state drain

When Switchframe activates a new suite generation or a container image redeploys, the incoming generation (`N+1`) connects and registers alongside generation `N`. Gateway immediately routes **new** transport streams to `N+1` while existing streams on `N` stay open until they drain and close—matching Switchframe's peer-switchover model. For control-plane state mutations, Gateway enforces a **bounded single-writer drain** so generations `N` and `N+1` never admit concurrent state writes. Relational schema changes follow strict expand-and-contract across the rollback window (`N-1 → N → N+1 → N`, verified with crash/rollback tests after state writes). Compatible additive unknown fields within a supported `schemaVersion` are preserved cleanly without pausing execution (and never grant authority); if a manual rollback encounters an incompatible breaking `schemaVersion`, Gateway still boots cleanly, blocks ordinary serializer writes on those incompatible records with a clear warning so an older serializer cannot corrupt newer state, and keeps interactive operator sessions and repair agents fully unblocked to inspect and run explicit, backed-up, version-aware migration or repair.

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

