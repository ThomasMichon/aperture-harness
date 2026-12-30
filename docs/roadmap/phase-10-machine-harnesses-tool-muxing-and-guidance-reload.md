# Phase 10 — Minimal Machine Harness Venues, Multi-Venue Tool Muxing (`venue_*`) & Immutable Host Guidance Reload

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [AHP Hosts & Venues](../../visions/ahp-hosts-and-venues.md) · [Control Plane & UI](../../visions/control-plane-and-ui.md) · [Gantry](../../visions/gantry.md) · [Ownership & Topology](../../visions/ownership-and-topology.md)

## Current Status

- **Shipped baseline (Phases 5 & 7–9 shipped; Phase 6 core telemetry/logging shipped with Gantry pod deployment & automated Connector backfill remaining):** Containerized AHP Hosts with immutable `/harness:ro` slots, zero-inference Venue adapters projecting `<prefix>_<tool>` over AHP `session/activeClientSet`, Blueprint commissioning, Multi-Forge PRs, Tiered Compute pools, Thread-level custody, and Slow Chat Forum / Agenda / Routines.
- **Next (Phase 10):** Eliminate `7 × N` core tool duplication and sequential turn-restart churn through static muxed `venue_*` tools with full-schema Copilot SDK version-skew protection and debounced AHP non-core muxing; introduce the **3-Layer Composed Guidance Stack** (Base Suite → optional Consuming Harness Suite(s) → Single Private User Knowledge Repo with an explicit `aperture/` overlay boundary) projecting **non-Git, read-only Host and Machine Venue contexts** with `harness-provenance.json` assembly breadcrumbs and on-demand `venues.refresh`; and add immutable Host core-guidance reload (`hosts.reload`) with coalesced stale-guidance notifications.

---

## Architecture Overview

### 1. Naming Separation: Orchestration vs. Execution Tools

| Tool Family | Owner | Purpose |
|---|---|---|
| `aperture_*` | Host Control Plane (`gateway-control/1`) | Fleet and session orchestration (`aperture_venues_list`, `aperture_venues_provision`, `aperture_venues_attach`, `aperture_venues_detach`, `aperture_venues_refresh`, `aperture_venues_destroy`, `aperture_host_reload`). |
| `venue_*` | Host / AHP Tool Muxer | Static muxed core workspace tools (`venue_view`, `venue_grep`, `venue_glob`, `venue_edit`, `venue_create`, `venue_bash`, `venue_read_bash`, `venue_powershell`, `venue_read_powershell`) plus debounced muxed shared non-core tools, each taking a target Venue routing argument. |
| `<prefix>_<tool>` | Fallback / Unique Venue Projection | Automatic per-Venue fallback for any core tool exhibiting incompatible/unproven SDK schema drift, any non-core tool that cannot safely accept a non-colliding routing argument, or any custom tool unique to one Venue. |

### 2. Multi-Venue Tool Muxing & AHP Customization Flow

```text
  AHP Host Session (inference + static `venue_*` + `aperture_*` + 3-layer projected read-only Host context)
       │
       ├── Direct static core `venue_*({ venue, ...args })`
       │        │
       │        ▼
       │   AHP Venue Tool Muxer (Host-side or Gateway-connected AHP aggregator)
       │    • Validates `venue` handle, lease, custody, and platform/shell match
       │    • Compares Venue core-tool full accepted JSON Schema shape (excluding routing arg)
       │      against the static `venue_*` contract:
       │        ├─ Proven compatible ──▶ strips routing arg, forwards native call into Venue
       │        └─ Drifted/unproven  ──▶ falls back to `<prefix>_<tool>` + records `schemaDrift`
       │    • Debounces non-core Venue `session/activeClientSet` bursts (e.g. 100–250 ms)
       │      and folds identical `(toolName, schemaHash)` tools into muxed `venue_<tool>`
       │      with a deterministic unused routing property (falling back to `<prefix>_<tool>` if unsafe)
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
2. **Full-schema alignment verification across Copilot SDK versions:**
   - On attach (and reconnect), the Venue reports its canonicalized `tools.list()` JSON Schemas (`schemaHash` + full normalized parameter schema).
   - A Venue core tool is eligible for static `venue_<tool>` folding **only** when its full accepted argument shape (excluding the routing argument—including `required`, types, `enum`/`const`, `additionalProperties`, and nested constraints) is verified compatible with the static Host `venue_<tool>` schema so that any call valid under the static Host schema is guaranteed valid under the Venue schema.
   - Whenever compatibility cannot be proven (for example a newly required field, narrowed string enum, or changed parameter type), that specific tool falls back to `<prefix>_<tool>` and records `{ tool, hostSchemaHash, venueSchemaHash, reason }` under `attachment.schemaDrift` in `gateway-state` and the Workbench UI.
3. **Debounced non-core tool muxing & collision-safe routing argument:**
   - When multiple Venues project custom/plugin tools over AHP, the muxer debounces rapid attach/detach updates before issuing `session/activeClientSet` to the Host.
   - A non-core `nativeName` folds into a single `venue_<nativeName>` tool (listing currently supporting Venue handles in its description) **only when ≥ 2 Venues offer that `nativeName` and all attached Venues offering it share one single `normalizedSchemaHash` cohort**. If two or more distinct schema cohorts exist for the same `nativeName`, every Venue retains its `<prefix>_<nativeName>` projection so projected tool names remain unique and unambiguous.
   - The muxer selects a deterministic routing property name absent from the native schema (trying `venue`, then `aperture_venue`, `aperture_target_venue`, etc., preserving all native arguments verbatim when forwarding). If safe non-colliding injection is not possible (for example a closed/opaque schema that cannot safely accept an injected routing key), the tool stays projected under `<prefix>_<tool>`.
4. **Selective turn-boundary sync (exact change condition):**
   - Attaching one or more Venues (via single or batched `aperture_venues_attach`) runs **non-terminally** (no forced turn restart) **only when both callable tool definitions AND AHP `customizations` remain unchanged**.
   - Whenever an attach or batch attach adds or changes *any* tool definition (including a newly introduced shared non-core `venue_<tool>`, an unmuxed custom tool, or a schema-drifted `<prefix>_<tool>`) or introduces/updates AHP `customizations`, the Host performs **one coalesced** quiet-boundary turn handoff for the entire batch.

### 3. 3-Layer Composed Guidance Stack, Non-Git Projected Contexts & Machine Venues

- **Inheritance model (zero file copying, single private user repo):**
  1. **Layer 1 — Base Suite (`aperture-harness`):** Immutable Switchframe slot with core runtime, Aperture skills, rules, and base Machine Venue template.
  2. **Layer 2 — Consuming Harness Suite(s) (`0..N`):** Immutable Switchframe slot(s) for shareable domain/org harnesses; selectively adopted (allowlist / enable / disable) via `loadout.json` so operators cherry-pick pieces while still receiving automatic Switchframe updates.
  3. **Layer 3 — Single Private User Knowledge Repo:** One consolidated repo owning both personal Aperture overlay and working knowledge with a clear directory boundary:
     ```text
     <knowledge-repo>/
       aperture/                 # Read-only projected overlay (Host & Machine Venues)
         loadout.json            # Layer 1 + Layer 2 suite adoption, plugin allowlists/overrides
         blueprint.json          # Machines, Venue sources, compute profiles, routines
         host-overlay/           # Personal Host skills, rules, AGENTS.md additions
         machine-venue/          # Optional per-OS / per-machine Venue overlays (win32/, linux/, <machineId>/)
       efforts/                  # Working content (shared read-only mirror/Search; 1-call writable Worktree Venue to edit)
       docs/  journal/  artifacts/
     ```
- **Non-Git read-only projected folders + `harness-provenance.json` breadcrumb:**
  - Both the **Host context** and every machine's built-in **Machine Venue ("exit-node Venue", `kind: "machine-harness"`, handle `<machineId>`)** are **non-Git, read-only projected folders** reconstructed atomically on demand from the 3-layer merge (plus `machine-facts.json` declaring `{ machineId, os, homeDir, syncRoots, authorizedPaths }` for Machine Venues).
  - Because neither folder contains a `.git/` tree, merging files from multiple upstream layers creates zero Git tracking issues and routine machine work never leaves dirty worktrees behind.
  - Every projected context includes a generated **`harness-provenance.json`** breadcrumb (summarized in bootstrap instructions) mapping each projected layer/file back to its owning `(layer, sourceRepoKey, blueprintSourceId, slotOrRef, digest)` so any agent immediately knows how its harness was assembled and which repo to provision as a writable Worktree Venue to edit any piece.
- **Knowledge working content & refreshable read-only Venues:**
  - Working Knowledge content (`efforts/`, `docs/`, `journal/`, `artifacts/`) stays outside the Host context: sessions read concurrently via a shared read-only Knowledge mirror (`knowledge-ro`), Search, or Tier 3 Working Wiki, and commission a single-writer **Knowledge Worktree Venue** in 1 call when writing (interactive/planning profiles may optionally pre-attach one).
  - Any read-only projected Venue (Machine Venue or `knowledge-ro`) can be refreshed on demand via **`venues.refresh` / `aperture_venues_refresh`**, atomically reconstructing its projection and re-publishing updated AHP customizations/hooks.
- **Explicit `~/` escape hatch (`kind: "home-escape-hatch"`):**
  - Must be explicitly declared and operator-approved per machine (`allowHomeEscapeHatch: true` + explicit approval policy); never auto-selected as a fallback when a Machine Venue is unavailable.

Declare a Machine Venue with `machineVenue.enabled: true` in the Blueprint. `osPolicies.<os>` supplies defaults; the individual machine entry overrides them. Machine Venue Knowledge overlays apply files from the overlay root, then the `common/` directory, then the matching OS and machine directories. Put shared subdirectories such as `skills/` under `common/`. Other directories at the overlay root are not projected.

Configure the Gateway with a `refreshProjectedVenue(venue, options)` adapter to rebuild the projection and make its new customizations available to the Venue runtime. The Gateway records the returned `projectionDigest` and publishes `venue.refreshed` when that digest changes. Without an adapter, refresh reports that it is unavailable.

### 4. Immutable Host Core-Guidance Updates, `hosts.reload` & Stale-Guidance Notifications

- **Hard boundary:** AHP Hosts mount their 3-layer composed projected context read-only and **never** write back to it.
- **Standard update workflow:**
  1. Agent follows `harness-provenance.json` to identify the owning repo (Layer 1, Layer 2, or Layer 3 Knowledge Repo) and commissions a writable worktree Venue (`aperture_venues_provision` / `venue_commission`).
  2. Agent edits, validates (`hygiene-lint` / harness validation), and lands changes through that repository's normal PR/review/merge or commit policy.
  3. Switchframe / Gantry materializes the updated immutable slot/mirror as generation `N+1`. (Pre-merge live testing uses an isolated preview Host or an ephemeral Venue `ClientPluginCustomization` overlay.)
  4. Gantry rolls generation `N+1` gracefully or the operator/agent invokes `hosts.reload` / `aperture_host_reload` (and `venues.refresh` / `aperture_venues_refresh` for read-only Machine Venues).
- **Quiet-boundary `hosts.reload` handover:**
  - Inside a live session, `aperture_host_reload` is a terminal turn-boundary tool (`isTerminal: true`) that waits for in-flight Venue calls to settle, checkpoints session state durably to `/state`, re-binds or migrates the session onto the Host generation mounting the reconstructed projected context, reconciles preserved Venue attachments, and dispatches a single continuation turn confirming the active `guidanceFingerprint`.
- **Host-side `guidanceFingerprint` & coalesced stale-guidance notices:**
  - Every Host generation pins the fingerprint from its read-only projection. The fingerprint includes the base suite, the consuming suites in loadout order, the Knowledge overlay, and the loadout digest.
  - Switchframe/Gantry watchers update `availableGuidanceFingerprint` in Gateway state whenever any layer advances (`guidanceStatus: "current" | "stale"`, `changedSources`, `severity: "routine" | "required"`).
  - At the next turn start after `availableGuidanceFingerprint` advances past a session's last-notified digest, the Host injects **one** concise `[Aperture Host]` notice naming the changed layer(s), old/new short digests, and the `aperture_host_reload` action—coalescing multiple intermediate commits and never repeating for the same digest. Workbench UI and CLI render a matching non-blocking reload indicator.

---

## Deliverable Slices

### 10.1 — Static Core `venue_*` Muxer, Batch Attach & Full-Schema Skew Fallback
- Register the static muxed core `venue_*` tool catalog (`venue_view`, `venue_grep`, `venue_glob`, `venue_edit`, `venue_create`, `venue_bash`, `venue_read_bash`, `venue_powershell`, `venue_read_powershell`) with terse static descriptions and a required `venue` parameter.
- Implement full accepted JSON Schema compatibility verification on Venue connect/reconnect (excluding the routing argument), folding proven-compatible tools into `venue_*` and falling back automatically to `<prefix>_<tool>` with `schemaDrift` diagnostics whenever compatibility cannot be established.
- Extend `aperture_venues_attach` to support single and batched Venue attachment, executing non-terminally only when both tool definitions and AHP `customizations` remain unchanged, and coalescing any tool/customization additions into a single quiet-boundary turn handoff.
- Preserve `toolCallId` idempotency, custody/incarnation checks, shell-activity fencing, and Venue-local SDK hook execution end-to-end through the muxer.

### 10.2 — Debounced AHP Non-Core Tool Muxer & Customization URI Router
- Implement an AHP-aware Tool Muxer capable of intercepting and debouncing Venue `session/activeClientSet` bursts, folding shared non-core/plugin tools into `venue_<tool>` only when ≥ 2 Venues offer that `nativeName` and all attached Venues offering it share one single `normalizedSchemaHash` cohort (retaining `<prefix>_<tool>` whenever multiple cohorts exist, choosing a deterministic unused routing property with `<prefix>_<tool>` fallback whenever safe injection is impossible, and listing supporting Venues in the description).
- Proxy `SessionActiveClient.customizations` (`ClientPluginCustomization`) and bidirectional `resourceList`/`resourceRead` requests with per-Venue URI namespacing (`aperture-venue://<venueId>/...`) and cold-resume recovery (`degraded` → `loaded`), coalescing batch-attach tool/customization updates into a single turn-boundary handoff.

The Host negotiates non-core aggregation separately from static core muxing. Venue adapters can supply native tool definitions with an explicit executor, and plugin declarations with list and read handlers. The Host publishes their combined catalog as one AHP active client.

On reconnect, the Host accepts tools and resources only after the Venue republishes under the current attachment lease. A resource URI grants access only to items under a declared plugin root.

### 10.3 — 3-Layer Composed Non-Git Projected Contexts, Machine Venues, `venues.refresh` & `~/` Escape Hatch
- Implement the deterministic 3-layer merger (`Layer 1 base slot → Layer 2 consuming harness slot(s) filtered by loadout.json → Layer 3 <knowledge-repo>/aperture/`) producing atomic, read-only, non-Git projected directories for Hosts (`host-overlay/`) and per-machine Exit-Node Machine Venues (`machine-venue/` + `machine-facts.json`) alongside a generated `harness-provenance.json` assembly breadcrumb.
- Expose each machine's built-in Machine Venue (`kind: "machine-harness"`, handle `<machineId>`) and shared read-only Knowledge mirror (`knowledge-ro`) through Gateway Control Plane (`venues.list`, `venues.attach`, `venues.refresh`) and Workbench Topology, plus explicit operator-approved `home-escape-hatch` policy (`allowHomeEscapeHatch`).
- Update minimal Host bootstrap instructions so agents understand the projected context, follow `harness-provenance.json` when editing harness/Knowledge sources via writable Worktree Venues, and naturally use `aperture_venues_attach` + `venue_*` for cross-machine work.

### 10.4 — Immutable Host Guidance Fingerprinting, Stale-Guidance Notices & `hosts.reload`
- Compute and expose 3-layer `guidanceFingerprint` / `guidanceStatus` (`loadedDigest`, `availableDigest`, `changedSources`, `severity`) on Hosts and Sessions in `gateway-state`, `/api/v1/observatory`, CLI, and Workbench UI.
- Wire Switchframe slot / Knowledge Repo mirror watch events to deliver **one coalesced, deduplicated quiet-boundary `[Aperture Host]` notice** per new `availableDigest` into live sessions.
- Implement `hosts.reload` and the terminal Host tool `aperture_host_reload` to checkpoint a session cleanly at a quiet boundary, re-bind/migrate onto the new generation `N+1` Host mounting the reconstructed read-only projected context, re-attach preserved Venues, and resume with updated core guidance active—never writing back into the projected context.

Point `aperture ahp host --available-guidance-provenance` at the provenance file for the latest published projection, outside the running Host's pinned workspace. The Host watches that publication path and checks it periodically. Gantry can also publish the fingerprint directly with `hosts.reportAvailableGuidance`, including `severity: "required"` when needed.

Register the replacement with a new `hostId`. `hosts.reload` with `sessionId` selects a live Host that already mounts the reported guidance. Use `targetHostId` to select an authorized Host explicitly when multiple Hosts qualify. If the session is busy, wait for the current turn to finish and retry. If a Venue cannot confirm detachment after the session stops, Gateway leaves the session suspended and saves its Venue and claim information for recovery. `hosts.reload` with `hostId` instead stops that Host from accepting new sessions without suspending its existing sessions.

The `gateway-state/1` session read methods keep ordinary session data visible to admitted readers. Only admins, the session owner, and the authenticated current Host can see guidance fields, including source revisions and reload details. The caller's machine scope applies in all three cases, including in responses to session writes.

The terminal Host tool supplies `sourceHostId` and a `reloadKey` unique to that invocation. It waits until the session is idle or closes, even if a Venue call takes longer than usual. Gateway binds Host registrations to the authenticated provider principal and checks the binding when it routes traffic. Once Gateway verifies the caller is the registered current Host, it handles the handover, any recovery, and the continuation for that session. Gateway saves a receipt with the session so the original Host can retry a missed continuation after a Gateway restart without moving the session again. Recovery notices and successful continuations have distinct turn keys. Delegation restores only saved Venue attachments and claims that Gateway can verify. It does not change their ownership or give the Host access to unrelated Venues.

---

## Exit & Verification Gates

- **Multi-machine OneDrive / sync-root propagation scenario:** End-to-end test where a Host session discovers multiple simulated machines (mixed `win32` + `linux`), batch-attaches their projected Machine Venues in one call, verifies Venue hooks and AHP `customizations` (composed machine `AGENTS.md` + skills) are honored, creates a date-stamped `Test.md` via `venue_create` inside an authorized sync root on `machine-a`, and fans out parallel `venue_glob`/`venue_view` probes across sibling machines without raw SSH or `7 × N` duplicated core tool schemas.
- **Version-skew, schema & collision resilience:** Unit and AHP protocol tests verify proven-compatible SDK versions fold into static `venue_*` (zero catalog mutation), incompatible or unproven drift (such as narrowed enums or newly required fields) falls back selectively to `<prefix>_<tool>` with `schemaDrift` diagnostics, non-core tools declaring both `venue` and `aperture_venue` receive a deterministic unused routing property (or stay prefixed if unsafe), and any tool-definition or customization change triggers one coalesced quiet-boundary handoff.
- **Machine Venue isolation & non-Git projection hygiene:** Tests verify zero unwanted Copilot configuration (`AGENTS.md`, `.github/`) or global-hook pollution in `$HOME` while permitting writes inside explicitly authorized data roots (such as OneDrive / sync roots beneath `$HOME`), verify `harness-provenance.json` maps every projected layer accurately with zero `.git/` inside projected folders, verify `venues.refresh` reconstructs updated read-only Machine Venues cleanly, and verify fail-closed refusal of `home-escape-hatch` without explicit operator approval.
- **Immutable guidance reload & stale-notice hygiene:** Tests verify read-only projected Host context enforcement, provenance-guided worktree-Venue update → slot advance → single coalesced stale-guidance notice across multi-commit bursts (no repeat nagging on same digest), and clean `aperture_host_reload` handover preserving durable transcripts and attached Venues across generation `N` → `N+1`.
