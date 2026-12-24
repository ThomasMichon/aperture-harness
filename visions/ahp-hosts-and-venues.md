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

A Host container stays minimal and harness-agnostic by separating **boot substrate** from **writable workspaces**:

1. **Required on the Host at boot:**
   - `@microsoft/copilot-sdk` AHP host runtime (`startAhpHost` + `createSession`/`resumeSession`/`publishSession`).
   - Persistent host-mounted storage outside ephemeral container layers for effective Copilot home, runtime session state (`events.jsonl` segments, checkpoints, assets), and the durable AHP catalog (one writer per catalog). AHP synchronizes state; it is not an archive.
   - Host-side venue control tools (`venue_list`, `venue_create`, `venue_attach`, `venue_detach`, `venue_destroy`) plus a minimal bootstrap system prompt.
   - On-demand **Aperture Vault** credential acquisition for inference and host-side connective-tissue tools.
2. **Read-only harness guidance (skills, rules, agents, MCP pointers):**
   - May boot from an immutable read-only harness mount (zero writable checkout on the Host) **or** be projected dynamically at runtime via AHP `SessionActiveClient.customizations` (`ClientPluginCustomization` in Open Plugins shape, including virtual in-memory plugins carrying `Agent`, `Skill`, `Prompt`, `Rule`, `Hook`, and `McpServer` children) once qualified against the target SDK runtime.
3. **Always Venues (never coupled to the Host):**
   - Personal knowledge repositories, product repositories, host home directories, and even writable harness-development worktrees live strictly as **Venues**.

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
