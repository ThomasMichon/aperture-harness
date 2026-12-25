# Aperture AHP Hosts, Venues & Windows

An operator can log into any machine, launch an agent session on any available containerized **AHP Host**, dynamically attach one or more **Venues** (bare user directories, singleton checkouts, or freshly allocated containers with supporting services) on any machine in the fleet, and interact through any chat-only **Window** (such as Copilot CLI, VS Code, or a web/desktop client)—without exposing SSH, transport topology, or reusable credentials to the agent.

## Core Architecture: Three Decoupled Roles over Aperture Gateway

Aperture replaces backend-agnostic ACP wrappers with native **`@microsoft/copilot-sdk`** + **`@microsoft/agent-host-protocol` (AHP)** across three cleanly separated roles, all tunneled over **Aperture Gateway (`aperture-gw/1`)** with zero fifth host daemon:

| Role | Execution Home | Responsibility |
|---|---|---|
| **AHP Host (Bridge evolution)** | Replaceable rootless OCI container (Linux or Windows Podman) | Runs `@microsoft/copilot-sdk` (`startAhpHost`) to own the agent loop, inference, session/chat state, authoritative durable transcripts, and host-side venue orchestration tools (`venue_*`). |
| **Venue (Chamber evolution)** | Replaceable OCI adapter container on any machine, mounting either a static host directory (`~/`, singleton checkout) or a dynamic durable managed worktree + sidecars | Runs a lightweight AHP client + **tools-only** `@microsoft/copilot-sdk` runtime (zero model inference) projecting prefixed workspace tools (`<venue>_bash`, `<venue>_view`, `<venue>_edit`, `<venue>_grep`, `<venue>_powershell`) into one or more Host sessions without installing a host-native SDK package tree. |
| **Window (Chat-Only Client)** | Any operator workstation or mobile/web device | Connects chat-only over Gateway's local connector relay (`copilot` CLI direct AHP connection, VS Code, Copilot app, or `aperture` session picker) to discover all Host sessions, send prompts, and inspect attached venues—contributing zero tools and keeping no duplicate transcript archive. |

## Host Boot Substrate vs. Projected Venues

Live multi-node spikes across Linux rootless Podman, Windows Podman Machine, and stock `copilot --ahp` established a clear boundary between **boot substrate** and **projected Venues**:

1. **Irreducible Host boot substrate (required on the Host):**
   - `@microsoft/copilot-sdk` AHP host runtime (`startAhpHost` + `createSession`/`resumeSession`/`publishSession`), binding `localServer: { hostname: "127.0.0.1", port, requireConnectionToken: false }` strictly on loopback behind authenticated Aperture Gateway streams.
   - **Durable POSIX `0700` Host storage** outside ephemeral container layers for effective Copilot home, runtime session state (`events.jsonl` segments, checkpoints, assets), and the durable AHP catalog (one writer per catalog). AHP synchronizes state; it is not an archive.
   - Host-side venue control tools (`venue_list`, `venue_create`, `venue_attach`, `venue_detach`, `venue_destroy`)—backed by the central [Gateway Control Plane API](control-plane-and-ui.md)—plus a minimal bootstrap system prompt.
   - On-demand **Aperture Vault** credential acquisition for inference and host-side connective-tissue tools.
2. **Harness guidance (skills, rules, agents, MCP pointers) — hybrid model:**
   - **Empirically verified:** A completely checkout-free Host (`pluginDir: null`) can receive virtual in-memory Open Plugins via AHP `SessionActiveClient.customizations` (`ClientPluginCustomization`, requiring `name`, `id`, `type: "plugin"`, `uri`, `nonce`), which the Host crawls over bidirectional AHP `resourceList`/`resourceRead` and materializes into live session skills.
   - **Cold-resume invariant:** On cold session resume (or before a contributing Venue reconnects), client-contributed plugins surface in `load: { kind: "degraded" }` until the contributing Venue re-attaches and re-publishes its plugin.
   - **Recommended split:** Mount an immutable **read-only Switchframe/OCI harness slot** (`/harness:ro`, zero writable Git checkout on the Host) *or* run a co-located resident local Harness Venue sidecar for always-on baseline guidance that must exist immediately on cold resume; project repo-specific, team-overlay, and Knowledge Repo skills/rules dynamically via `ClientPluginCustomization` from attached Venues.
3. **Always Venues (never coupled to the Host):**
   - Personal knowledge repositories, product repositories, host home directories, and writable harness-development worktrees live strictly as **Venues**.

## Empirically Verified Invariants & Known AHP / Runtime Limitations

Phase 5 implementations must enforce these invariants proven in live cross-OS spikes:

1. **Windows Podman `0700` state volume invariant:** `@microsoft/copilot-sdk` enforces strict `0700` owner-only permissions on its AHP client data directory (`client data directories must be owner-only (0700)`). Windows NTFS bind mounts (`drvfs`/`9p`) expose `0777` mode and fail Host startup. On Windows Podman, durable Host `/state` **must** live in an **ext4 Podman named volume** (`-v <volume>:/state`), while workspaces and `:ro` harness bundles bind-mount directly from the Windows host filesystem.
2. **Windows Podman Machine networking invariant:** Inside Windows Podman Machine (WSL2 backend), `host.containers.internal` (`169.254.1.2`) reaches the Podman WSL VM rather than the Windows host's loopback directly. Gantry on Windows must provide a managed local bridge (Unix socket or local Podman Machine loopback forward) connecting Host/Venue containers to the Windows host's Gateway Connector and Vault Relay without requiring Windows Firewall exceptions.
3. **Zero-inference Venue invariant:** Venue adapters configure a tools-only `@microsoft/copilot-sdk` session (`filesystem: { workingDirectory }` + dummy local BYOK `inference.providers`/`inference.models`) and assert zero outbound model requests (`venueModelRequests === 0`). Venue disconnects mid-turn fail only the in-flight tool calls cleanly without falling back to the Host shell.
4. **Gateway provider lifecycle & graceful drain invariant:** Carrier close or error removes registrations immediately, whereas a half-open carrier waits for the Hub's heartbeat timeout (default 90 s) plus up to 30 s sweep delay before eviction. Host and Venue containers must bump `generation` on restarts and perform graceful `SIGTERM` handovers—stopping new stream admissions while letting active streams drain cleanly—so Gateway routes new connections to the incoming generation without waiting for half-open eviction.
5. **Runtime compatibility & credential confinement contracts:**
   - **Quiet-boundary tool convergence & terminal-tool handoff:** Active client tool changes apply only between turns. Venue attachment tools (`aperture_venues_provision`, `aperture_venues_attach`) therefore declare `isTerminal: true` so the turn ends immediately after hookup and the Host automatically starts a continuation turn on `session.idle` with the newly attached `<venue>_*` tools live in the model's callable catalog.
   - **Model-catalog compatibility:** AHP Hosts must advertise their selectable model catalog cleanly to stock `copilot --ahp` and web windows, and Aperture evaluates a lightweight SDK/AHP CLI client where launcher UX requires richer host integration beyond stock `--ahp`.
   - **Client plugin schema & cold-resume reload:** `ClientPluginCustomization` declarations must conform to `CustomizationBase` (including `name`), and Venues must re-publish customizations after reconnect or cold resume so the Host resolves any `degraded` load state back to `loaded`.
   - **Host-side token confinement:** Long-lived inference OAuth tokens must never leave the operator's host; Aperture Vault must confine long-lived credentials host-side and issue only genuinely short-lived, audience-bound session tokens (or proxy token minting host-side via `GitHubTokenProvider`).
6. **Deliberate attachment, desired-state continuity & connectivity health:** Attaching and detaching Venues is always deliberate—initiated by the operator or the agent—never a random side effect of transient disconnects or idle timers. Once attached, the system's **desired state** is to keep that Venue connected for the life of the session: active Venues automatically renew their exclusive lease via `venues.renew` while the session remains open, reconcile transient Gateway or Host transport drops with bounded exponential backoff (resubscribing and republishing `session/activeClientSet`), and publish live connectivity health (`connected`, `reconnecting`, `degraded`, `detached`, reconnect count, and last error) to Gateway state and the Workbench UI. Across version updates or restarts of the AHP Host or Worktree Allocator, the Host automatically rehydrates and republishes non-closed, non-suspended sessions from durable `/state` and the Allocator automatically rehydrates on-disk worktree Venues and reconciles their active attachments back to `connected`.
7. **Session Stop/Suspend vs. Close & Quiet-Boundary Continuation:** Stopping an agent (`sessions.stop`) transitions the session to `suspended`, detaching live Venues while preserving durable transcripts and open ownership claims so `sessions.resume` restores both the session and its Venues cleanly. Only `sessions.close` marks a session terminal (`closed`), gated on settled ownership claims. Host-side terminal venue tools (`isTerminal: true`) dispatch their single coalesced post-idle continuation turn over loopback AHP `chat/turnStarted` so newly attached `activeClients[].tools` are loaded into the model's callable catalog before the next turn executes.

## Static and Dynamic Venues

All venues register centrally in Aperture Gateway's authoritative **`gateway-state`** store with explicit lifecycle states (`available` → `assigned` → `claimed` → `proved-usable` → `draining`) and exclusive leases:

- **Static venues:** Declared long-lived host workspaces—such as a user machine's bare `~/`, a singleton product repo checkout, or a pre-warmed shared workspace—mounted into a replaceable OCI Venue adapter container so the host stays within the four-component boundary (`visions/README.md`) while keeping the workspace discoverable and attachable by policy.
- **Dynamic venues:** On-demand workspaces provisioned via Chamber + Gantry by creating a durable managed Git worktree on machine disk (`visions/gateway.md`) and mounting it into a newly allocated rootless OCI container with supporting sidecar services. Ordinary release tears down only the ephemeral container and adapter while preserving durable worktree state on disk; deleting owned workspace data remains a separate explicit cleanup action.
- **Multi-venue 1-to-N attachment:** One Host session can attach and detach multiple venues across its lifetime (serially or concurrently), either assigned explicitly by the operator via CLI/API or self-orchestrated by the Host via `venue_*` tools.

## Prefixed Tool Projection & Runtime Contracts

1. **Reuse native Copilot tools without a second model loop:** Each Venue runs a small adapter over a tools-only `@microsoft/copilot-sdk` session (`client.rpc.tools.list({})` → `session.rpc.tools.initializeAndValidate()` → `session.rpc.tools.execute(...)`) with zero model requests. Native foreground and async shell handles (`bash`, `powershell`, `read_powershell`) stay scoped to `(venue, generation, session)`.
2. **Collision-free fixed prefix mapping:** Copilot hosts reserve core names (`bash`, `powershell`, `read_powershell`, `view`, `create`, `edit`, `apply_patch`, `grep`, `rg`, `glob`). Every Venue projects a fixed, validated prefix (for example `<venue>_bash`, `<venue>_view`, `<venue>_edit`, `<venue>_grep`), rejecting collisions with core tools or other attached venues. Caller text never synthesizes executable tool names.
3. **Quiet-boundary tool convergence:** Copilot's AHP host updates active client tool definitions only at a quiet boundary (between turns, including background agents). Host-side `venue_attach` returns a pending/assigned receipt and completes the turn—never blocking inside the same turn waiting for `<venue>_*` tools to appear.
4. **Explicit permission gating:** On preview hosts supporting client tool permissions, Venue clients advertise `_meta["copilot.clientToolPermissions"] = true` on initialize and reconnect, verify the echo, and wait for confirmed `chat/toolCallReady` with `_meta["copilot.clientToolExecute"] === true` before running.
5. **Disposable venue state & trust boundary:** Venue SDK state lives in a disposable temp directory separate from workspace files and never feeds durable transcript archives. For untrusted repositories or workspaces, AHP terminates in a trusted Venue adapter that forwards only approved, session-bound tool calls to a restricted worker rather than giving an untrusted process raw session visibility.

## Credential Projection via Aperture Vault

Credentials never enter prompts, tool schemas, container images, or Gateway state. **Aperture Vault** relays short-lived, scope-bound credentials over authorized Gateway streams into three independent boundaries:

1. **User-authorized host → AHP Host container:** Copilot / inference authentication (supporting `> 3,600 s` rotating GitHub session tokens via rollback-safe `extendedMaxTtlSec` up to `7,200 s`, or host-owned BYOK providers). Works symmetrically whether the Host runs on a Windows Podman node or a remote Linux node.
2. **Vault → AHP Host container:** Harness and host-side connective-tissue tool credentials (for example authenticated MCP proxies).
3. **Vault → Venue container/machine:** Target repository provider and venue-local service credentials, isolated from the Host and from other venues.

## Transport Abstraction, Performance & Token Efficiency

Because Copilot never sees SSH, Bastion, or container mechanics—and all tool outputs relevant to inference relay back to the Host over AHP—Venues optimize token and round-trip budgets at the source:

- **Distill inside the Venue:** Run `grep`, `glob`, Search indexing/ranking, diff summarization, and test-failure extraction inside the Venue before returning results.
- **Bound and page outputs:** Return bounded stdout/file slices with line-range or cursor paging rather than dumping full logs or directory trees over AHP.
- **Batch multi-step venue work:** Support compound/batched read and probe operations inside the Venue to minimize cross-network AHP round trips.
