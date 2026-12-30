# Phase 10 — Minimal Machine Harness Venues, Multi-Venue Tool Muxing (`venue_*`) & Immutable Host Guidance Reload

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [AHP Hosts & Venues](../../visions/ahp-hosts-and-venues.md) · [Control Plane & UI](../../visions/control-plane-and-ui.md) · [Gantry](../../visions/gantry.md) · [Ownership & Topology](../../visions/ownership-and-topology.md)

## Current Status

- **Shipped (Phases 5–9):** Containerized AHP Hosts with immutable `/harness:ro` slots, zero-inference Venue adapters projecting `<prefix>_<tool>` over AHP `session/activeClientSet`, Blueprint commissioning, Multi-Forge PRs, Tiered Compute pools, Thread-level custody, and Slow Chat Forum / Agenda / Routines.
- **Next (Phase 10):** Eliminate `7 × N` core tool duplication and sequential turn-restart churn through static muxed `venue_*` tools with Copilot SDK schema-skew protection and debounced AHP non-core muxing; introduce dedicated **Minimal Machine Harness** repos as each machine's default Venue (reserving `~/` as an explicit operator-approved escape hatch); and add immutable Host core-guidance reload (`hosts.reload`) with coalesced stale-guidance notifications.

---

## Architecture Overview

### 1. Naming Separation: Orchestration vs. Execution Tools

| Tool Family | Owner | Purpose |
|---|---|---|
| `aperture_*` | Host Control Plane (`gateway-control/1`) | Fleet and session orchestration (`aperture_venues_list`, `aperture_venues_provision`, `aperture_venues_attach`, `aperture_venues_detach`, `aperture_venues_destroy`, `aperture_host_reload`). |
| `venue_*` | Host / AHP Tool Muxer | Static muxed core workspace tools (`venue_view`, `venue_grep`, `venue_glob`, `venue_edit`, `venue_create`, `venue_bash`, `venue_read_bash`, `venue_powershell`, `venue_read_powershell`) plus debounced muxed shared non-core tools, each taking a target `venue` handle argument. |
| `<prefix>_<tool>` | Fallback / Unique Venue Projection | Automatic per-Venue fallback for any core tool exhibiting incompatible SDK schema drift, or any non-core/plugin tool unique to one Venue. |

### 2. Multi-Venue Tool Muxing & AHP Customization Flow

```text
  AHP Host Session (inference + static `venue_*` + `aperture_*`)
       │
       ├── Direct static core `venue_*({ venue, ...args })`
       │        │
       │        ▼
       │   AHP Venue Tool Muxer (Host-side or Gateway-connected AHP aggregator)
       │    • Validates `venue` handle, lease, custody, and platform/shell match
       │    • Verifies Venue core-tool schema fingerprint against static `venue_*`
       │        ├─ Compatible  ──▶ strips `venue`, forwards native tool call into Venue
       │        └─ Drifted     ──▶ falls back to `<prefix>_<tool>` + records `schemaDrift`
       │    • Debounces non-core Venue `session/activeClientSet` bursts (e.g. 100–250 ms)
       │      and folds identical `(toolName, schemaHash)` tools into muxed `venue_<tool>`
       │    • Proxies `SessionActiveClient.customizations` + `resourceList`/`resourceRead`
       │      with per-Venue URI namespacing (`aperture-venue://<venueId>/...`)
       │
       ▼
  Venue Runtime(s) (tools-only `@microsoft/copilot-sdk`, `venueModelRequests === 0`)
    • Executes `venueSession.rpc.tools.execute(...)` -> local repo/machine hooks run natively!
    • Enforces workspace confinement, shell-activity fencing, and `toolCallId` idempotency
    • Publishes `AGENTS.md`, skills, rules, and plugins via `ClientPluginCustomization`
```

#### Key Design Contracts

1. **Terse static core descriptions & prompt KV-cache stability:**
   - Core `venue_*` tool descriptions stay fixed and minimal (for example: `"Same as built-in view, executed on the specified Venue."`), eliminating ~80–90% of redundant documentation tokens and preventing KV-cache invalidation when Venues attach or detach.
   - Live Venue capabilities (`venue`, `machineId`, `platform`, `kind`, `workspace`, `supportedTools`, `repo`, `branch`) are returned in `aperture_venues_attach` and `aperture_venues_list` tool results (and compact turn-start rosters when needed) rather than mutating static core tool schemas.
2. **Schema-alignment fingerprinting across Copilot SDK versions:**
   - On attach (and reconnect), the Venue reports its canonicalized `tools.list()` parameter schemas (`schemaHash` + normalized required/property type map).
   - A Venue core tool is eligible for static `venue_<tool>` folding if and only if every required parameter of the Venue tool is present in the static `venue_<tool>` schema with a compatible JSON Schema type, and every parameter exposed by the static schema is accepted or safely ignored by the Venue tool.
   - Incompatible drift (for example a newer Venue SDK adding a new required field or changing a parameter type) automatically routes that specific tool to `<prefix>_<tool>` and records `{ tool, hostSchemaHash, venueSchemaHash, reason }` under `attachment.schemaDrift` in `gateway-state` and the Workbench UI.
3. **Debounced non-core tool muxing & parameter collision safety:**
   - When multiple Venues project custom/plugin tools over AHP, the muxer debounces rapid attach/detach updates before issuing `session/activeClientSet` to the Host.
   - Tools matching on `(nativeName, normalizedSchemaHash)` across ≥ 2 Venues fold into a single `venue_<nativeName>` tool whose description lists the currently supporting Venue handles.
   - If the underlying tool schema already declares a `venue` property, the muxer injects `aperture_venue` instead of colliding with the tool's own argument.
4. **Selective turn-boundary sync:**
   - Attaching one or more Venues (via single or batched `aperture_venues_attach`) runs **non-terminally** (no forced turn restart) when all core tools fold into static `venue_*` and no new AHP `customizations` or unmuxed/drifted tools are introduced.
   - When a batch attach introduces new Venue `customizations` (such as a Machine Harness skill/plugin or repo instructions) or unmuxed/drifted tools, the Host performs **at most one coalesced** quiet-boundary turn handoff for the entire batch.

### 3. Minimal Machine Harness Venues & `~/` Escape Hatch

- **Problem:** Landing agents directly in `$HOME` (`~/`) either pollutes user home directories with Copilot-specific `AGENTS.md` / `.github/` files, pushes operators toward noisy global Copilot hooks, or causes per-user Aperture state directories (`~/.aperture/`, `$LOCALAPPDATA/aperture-harness/`) to sit inside the Venue workspace.
- **Default Machine Venue (`kind: "machine-harness"`):**
  - Declared per machine (or per OS family with per-machine overrides) in the Knowledge Repo Blueprint under `machines[].machineHarness` (repo URL / ref or Switchframe-managed read-only/worktree slot, plus optional declared accessible user-data roots such as sync folders).
  - Contains a clean, minimal `AGENTS.md`, machine-scoped skills/instructions (OS shell conventions, sync-root/OneDrive paths, local service conventions, safe boundaries), and scoped `preToolUse`/`postToolUse` hooks.
  - Because the Venue runs a real tools-only Copilot SDK session rooted in the Machine Harness directory, its hooks enforce host-operation guardrails locally and its instructions/skills project into any attaching Host session via AHP `customizations`—with zero `$HOME` pollution and zero global hooks.
- **Operator-approved `~/` escape hatch (`kind: "home-escape-hatch"`):**
  - Must be explicitly declared and operator-approved per machine (`allowHomeEscapeHatch: true` + explicit approval policy).
  - Never auto-selected as a fallback when a Machine Harness Venue is missing or unhealthy; refusal reports the exact missing Machine Harness configuration.

### 4. Immutable Host Core-Guidance Updates, `hosts.reload` & Stale-Guidance Notifications

- **Hard boundary:** AHP Hosts mount `/harness:ro` (immutable Switchframe slot or OCI digest) and **never** write back to their own in-container harness.
- **Standard update workflow:**
  1. Agent commissions a writable worktree Venue for the target harness repo or bound Knowledge Repo (`aperture_venues_provision` / `venue_commission`).
  2. Agent edits, validates (`hygiene-lint` / harness validation), and lands changes through that repository's normal PR/review/merge or commit policy.
  3. Switchframe / Gantry materializes the updated immutable slot/mirror as generation `N+1`. (Pre-merge live testing uses an isolated preview Host or an ephemeral Venue `ClientPluginCustomization` overlay.)
  4. Either Gantry rolls generation `N+1` gracefully (routing new sessions to `N+1`), or the operator/agent invokes `hosts.reload` / `aperture_host_reload`.
- **Quiet-boundary `hosts.reload` handover:**
  - Inside a live session, `aperture_host_reload` is a terminal turn-boundary tool (`isTerminal: true`) that waits for in-flight Venue calls to settle, checkpoints session state durably to `/state`, re-launches or migrates the session onto the Host generation mounting the latest `/harness:ro` + Knowledge Repo overlay, reconciles preserved Venue attachments, and dispatches a single continuation turn confirming the active `guidanceFingerprint`.
- **Host-side `guidanceFingerprint` & coalesced stale-guidance notices:**
  - Every Host and live session records `guidanceFingerprint = sha256(harnessSlotDigest + knowledgeOverlayDigest)` alongside `loadedAt` and source revisions.
  - Switchframe/Gantry slot watchers update `availableGuidanceFingerprint` in Gateway state whenever a newer immutable guidance digest is published (`guidanceStatus: "current" | "stale"`, `changedSources`, `severity: "routine" | "required"`).
  - At the next turn start after `availableGuidanceFingerprint` advances past a session's last-notified digest, the Host injects **one** concise `[Aperture Host]` notice naming the changed source(s), old/new short digests, and the `aperture_host_reload` action—coalescing multiple intermediate commits and never repeating for the same digest. Workbench UI and CLI render a matching non-blocking reload indicator.

---

## Deliverable Slices

### 10.1 — Static Core `venue_*` Muxer, Batch Attach & Schema-Skew Fallback
- Register the static muxed core `venue_*` tool catalog (`venue_view`, `venue_grep`, `venue_glob`, `venue_edit`, `venue_create`, `venue_bash`, `venue_read_bash`, `venue_powershell`, `venue_read_powershell`) with terse static descriptions and a required `venue` parameter.
- Implement normalized core-tool schema fingerprinting on Venue connect/reconnect, folding compatible tools into `venue_*` and falling back automatically to `<prefix>_<tool>` with `schemaDrift` diagnostics on incompatible SDK version skew.
- Extend `aperture_venues_attach` to support single and batched Venue attachment, executing non-terminally when no new AHP `customizations` or unmuxed/drifted tools require a turn boundary, and returning each Venue's handle, OS platform, workspace, and supported tool list.
- Preserve `toolCallId` idempotency, custody/incarnation checks, shell-activity fencing, and Venue-local SDK hook execution end-to-end through the muxer.

### 10.2 — Debounced AHP Non-Core Tool Muxer & Customization URI Router
- Implement an AHP-aware Tool Muxer capable of intercepting and debouncing Venue `session/activeClientSet` bursts, folding shared non-core/plugin tools with identical `(toolName, normalizedSchemaHash)` across Venues into `venue_<tool>` (with collision-safe target-venue argument naming and live supporting-Venue lists in the description).
- Proxy `SessionActiveClient.customizations` (`ClientPluginCustomization`) and bidirectional `resourceList`/`resourceRead` requests with per-Venue URI namespacing (`aperture-venue://<venueId>/...`) and cold-resume recovery (`degraded` → `loaded`), coalescing batch-attach customization updates into a single turn-boundary handoff.

### 10.3 — Minimal Machine Harness Venues & Explicit `~/` Escape Hatch
- Extend the Knowledge Repo Blueprint schema (`schemaVersion: 1`, additive `N-1`/`N+1` compatible) with per-machine / per-OS `machineHarness` Venue source declarations (`kind: "machine-harness"`) and explicit opt-in `home-escape-hatch` policy (`allowHomeEscapeHatch`, operator approval gate).
- Reconcile and expose each machine's default Machine Harness Venue through Gateway Control Plane (`venues.list`, `venues.attach`, `observatory.snapshot`) and Workbench Topology, ensuring local `AGENTS.md`, skills, and `preToolUse`/`postToolUse` hooks load cleanly without writing into `$HOME` or requiring global Copilot hooks.
- Update minimal Host bootstrap instructions so attaching Machine Harness Venues and calling `venue_*` is the clear, zero-ceremony default for cross-machine work.

### 10.4 — Immutable Host Guidance Fingerprinting, Stale-Guidance Notices & `hosts.reload`
- Compute and expose `guidanceFingerprint` / `guidanceStatus` (`loadedDigest`, `availableDigest`, `changedSources`, `severity`) on Hosts and Sessions in `gateway-state`, `/api/v1/observatory`, CLI, and Workbench UI.
- Wire Switchframe slot / Knowledge Repo mirror watch events to deliver **one coalesced, deduplicated quiet-boundary `[Aperture Host]` notice** per new `availableDigest` into live sessions.
- Implement `hosts.reload` and the terminal Host tool `aperture_host_reload` to checkpoint a session cleanly at a quiet boundary, re-bind/migrate onto the new immutable `/harness:ro` Host generation `N+1`, re-attach preserved Venues, and resume with updated core guidance active—never writing back into `/harness:ro`.

---

## Exit & Verification Gates

- **Multi-machine OneDrive / sync-root propagation scenario:** End-to-end test where a Host session discovers multiple simulated machines (mixed `win32` + `linux`), batch-attaches their Minimal Machine Harness Venues in one call, verifies Venue hooks and AHP `customizations` (machine `AGENTS.md` + skills) are honored, creates a date-stamped `Test.md` via `venue_create` on `machine-a`, and fans out parallel `venue_glob`/`venue_view` probes across sibling machines without raw SSH or `7 × N` duplicated core tool schemas.
- **Version-skew & collision resilience:** Unit and AHP protocol tests verify compatible SDK versions fold into static `venue_*` (zero catalog mutation), incompatible schema drift falls back selectively to `<prefix>_<tool>` with `schemaDrift` diagnostics, non-core tools with existing `venue` params use `aperture_venue`, and debounced bursts emit bounded `session/activeClientSet` updates.
- **Machine Harness isolation:** Tests verify zero files written into `$HOME`, zero global hook modifications, and fail-closed refusal of `home-escape-hatch` without explicit operator approval.
- **Immutable guidance reload & stale-notice hygiene:** Tests verify read-only `/harness:ro` enforcement, worktree-Venue update → slot advance → single coalesced stale-guidance notice across multi-commit bursts (no repeat nagging on same digest), and clean `aperture_host_reload` handover preserving durable transcripts and attached Venues across generation `N` → `N+1`.
