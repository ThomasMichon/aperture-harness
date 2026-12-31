# Phase 11 — Primary `Forum & Tasks` Space, Interactive Route Approval & Tuning Engine, Fleet-Steward Agent Queues & Obligation Visibility

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [Forum & Tasks](../../visions/forum-and-agenda.md) · [Control Plane & UI](../../visions/control-plane-and-ui.md) · [Ownership & Topology](../../visions/ownership-and-topology.md)

## Current Status

- **Shipped baseline (Phases 5 & 7–10 shipped; Phase 6 core telemetry/logging shipped with Gantry pod deployment & automated Connector backfill remaining):** Unified Forum Threads, Steering Cards, deterministic Global Agenda DAG, stateless `decision.ask` Router & Moderators, Automated Routines with 4-state evaluators, Multi-Forge PR custody, Thread-bound ephemeral sessions, Machine Harness Venues, muxed `venue_*` tools, and immutable Host guidance reload.
- **Next (Phase 11):** Promote the Forum out of its temporary `"Slow-Chat Inbox"` scaffold into the primary **`Forum & Tasks`** interaction space—an extension of `agent-dispatch`'s Tasks model with immediate decision-engine routing (`instant_answer`, `new_task`, `continue_task`), default operator route approval and a durable `routing_decisions` tuning dataset, flexible **dedicated-agent vs. per-agent follow-up queue** assignment, **Fleet-Steward Moderator** global awareness and zero-dropped-posts Master Agenda construction, automated post structured requirements, and rich obligation/queue/claim visibility across **`Workspaces & Chat`** and **`Topology`**.

---

## Architecture Overview

### 1. Message Intake & Route Approval Pipeline

```text
  Operator Message / Automated Post Source (Routine, Monitor, Webhook)
       │
       ▼
  Gateway Intake Service (`intake.submit` — deterministic fast-path + stateless `decision.ask`)
    • Evaluates candidate open Tasks/Threads, automated requirements, and routing policy
    • Produces typed Route Proposal:
        1) `instant_answer`  ──▶ Stays outside Tasks; direct response only
        2) `new_task`        ──▶ New unified Forum Post / Task (mode, priority, specialty, dedicated vs. queued)
        3) `continue_task`   ──▶ Appends typed steer/nudge/request/reply to existing `targetThreadId`
    • Default state: `awaiting_approval` (unless category explicitly graduated to `auto_route` by operator)
       │
       ▼
  Operator Route Decision (`intake.decide`: Approve / Override / Dismiss + optional feedback)
    • Durably logs `(proposal, candidates, scores, confidence, engineVersion, operatorDecision)`
      into Tier 1 `routing_decisions` for accuracy/confusion metrics & engine tuning
    • Commits chosen route transactionally:
        ├─ `instant_answer` ──▶ Dispatches bounded answer without creating a Task/Agenda item
        ├─ `new_task`       ──▶ Creates Forum Thread + Task & hands to Fleet-Steward Moderator / Queue
        └─ `continue_task`  ──▶ Appends typed input onto target Thread & nudges owner or follow-up queue
```

### 2. Dedicated Exclusive Agent vs. Per-Agent Follow-Up Queue

| Assignment Mode | When Used | Gateway Enforcement |
|---|---|---|
| **`dedicated`** | Large/isolated Tasks, Moderator discretion, operator override, or mandatory automated requirement (`requirements.dedicatedAgent: true`). | Binds an exclusive AHP worker session to the Task through the Agenda scheduler; Gateway rejects non-dedicated placement whenever `requirements.dedicatedAgent` is true unless explicitly overridden by the operator. |
| **`queued`** | Related follow-ups, nudges, or smaller obligations assigned to a logical agent with matching specialty and spare load capacity (automated routine occurrences still default to fresh `dedicated` sessions per `visions/forum-and-agenda.md` §6 unless configured otherwise). | Appends a revision-checked item to `agent_queue_items` (ordered by priority/position and transferred atomically across planned successor handoffs). Non-superseding same-Task continuations stay within the active revision, whereas superseding `steer` inputs invalidate `executionRevision`, revoke mutation grants, and stop/isolate active writers (§1). Switching from Task A to a queued item for a **different** Task B enforces an explicit **Task-switch isolation boundary** (detaching/settling Task A live Venue handles & mutation grants, re-authorizing Task B freshly at admission, transferring the remaining queue atomically to a **fresh successor execution context** hydrated strictly from authorized sanitized handback, and then retiring the old session—zero cross-Task transcript, raw tool output, handle, grant, or cache leakage per §7). When an agent closes, retires, or fails **without** a bound successor while holding unfinished items, Gateway deterministically moves all nonterminal (`queued`, `active`, and `waiting`, preserving blocker details) queue items back to the unattended pool for Moderator reassignment—zero dropped obligations. |

### 3. Fleet-Steward Moderator Global Awareness & Zero-Dropped-Posts Invariant

- **Unified Steward Snapshot (`steward.snapshot`):** Aggregates all open operator and automated posts, per-agent ownership, rough live agent activity (`activitySummary`, attached Venues, current Task, last active timestamp), declared/observed specialties, queue depth & load score, active obligations & claims (open PRs + review/CI checks, dirty worktrees & leases, pending Steering Cards), and **unattended posts**.
- **Zero-Dropped-Posts Audit (`steward.auditUnattended`):** Deterministic Gateway check identifying any open post with neither a live dedicated worker, a live queue item, a pending route approval, nor a resolved/answered status—elevating unattended posts prominently at the top of the **Master Agenda** (`steward.masterAgenda`).
- **Specialty, Availability & Load-Aware Assignment (`steward.proposeAssignment`):** Scores eligible agents by availability, specialty match, and weighted load (`activeWork + queueDepth + openClaims`), honoring mandatory `requirements.dedicatedAgent` and `requirements.requiredSpecialty` from automated sources.

### 4. Storage Contract

- All new Phase 11 state (`routing_intake`, `routing_decisions`, `routing_policy`, `agent_queue_items`, and additive agent metadata) persists in **SQLite (`node:sqlite` + FTS5)** behind a clean store interface ready for PostgreSQL parity on the dedicated Gateway database sibling container, with explicit `schemaVersion: 1`, additive unknown-field preservation, owner + `allowedMachines` authorization, and whole-system backup snapshot support.

---

## Deliverable Slices

### 11.1 — Interactive Intake, Routing Decision Engine, Operator Approval Gate & Tuning Dataset
- Add `modules/gateway/routing-intake.mjs` (`openRoutingIntakeStore` backed by `node:sqlite`, `schemaVersion: 1`, private owner-only storage, backup snapshot helper) storing:
  - `intake_items` (`intakeId`, `sourceKind`, `authorPrincipal`, `message`, `requirements`, `status`: `submitted | routing | awaiting_approval | approved | overridden | auto_routed | dispatched | answered | dismissed`, `proposedRoute`, `finalRoute`, `confidence`, `rationale`, `candidateThreads`, `resultRef`, `revision`, timestamps);
  - `routing_decisions` (append-only durable tuning dataset recording sanitized proposal features, candidate scores, engine version, operator verdict `approved | overridden | dismissed`, chosen route/target/assignment mode, and optional feedback);
  - `routing_policy` (per-route-category approval mode: `require_approval` by default, with explicit operator graduation to `auto_route` + minimum confidence threshold).
- Implement deterministic fast-path + stateless `decision.ask` routing orchestration (`proposeRoute`) classifying into `instant_answer`, `new_task`, or `continue_task` against open Forum Threads/Tasks.
- Expose typed `gateway-control/1` + `gateway mcp` operations (`intake.submit`, `intake.get`, `intake.list`, `intake.decide`, `intake.tuning.list`, `intake.tuning.summary`, `intake.tuning.export`, `intake.policy.get`, `intake.policy.set`) with strict principal/machine authorization, idempotency keys, and revision-checked decisions.
- Pure unit tests (`tools/test-routing-intake.mjs`, `< 250 ms` per test, zero real sockets/child processes, `tmpdir()` only) covering all 3 route types, approval/override transitions, idempotent retries, tuning confusion-matrix summary, policy graduation, and schema compatibility.

### 11.2 — Per-Agent Follow-Up Queues, Dedicated vs. Queued Assignment & Automated Post Requirements
- Add `modules/gateway/agent-queues.mjs` (`openAgentQueueStore` backed by `node:sqlite`, `schemaVersion: 1`) managing per-session ordered follow-up work queues (`agent_queue_items`: `queueItemId`, `sessionId`, `threadId`, `intakeId`, `title`, `priority`, `status`: `queued | active | waiting | done | reassigned | returned`, `assignmentMode`: `dedicated | queued`, `requirements`, `enqueuedBy`, `reason`, `position`, `revision`).
- Enforce structured automated-source requirements (`requirements.dedicatedAgent`, `requirements.requiredSpecialty`, `requirements.exitCriteria`, `requirements.priority`) deterministically across `intake.submit`, `intake.decide`, `agents.queue.enqueue`, and Agenda admission so a mandatory `dedicatedAgent: true` Task cannot be silently downgraded into another agent's follow-up queue without explicit operator override.
- Enforce the explicit **Task-switch isolation boundary** whenever `agents.queue.next` transitions a logical agent from Task A to a different Task B: detach/settle Task A live Venue handles and mutation grants, re-authorize Task B effective permissions/custody freshly at admission, and require a **fresh successor execution context** hydrated strictly from authorized sanitized handback (preserving the logical agent's queue across successor handoff while carrying zero Task A raw transcript, raw tool results, handles, grants, or caches into Task B, honoring `visions/forum-and-agenda.md` §§1, 6–7). Non-superseding same-Task continuations remain in the active revision; superseding `steer` inputs invalidate `executionRevision` per §1.
- Wire automatic orphan-queue recovery: during a planned Task-switch successor handoff, Gateway transfers the logical agent's queue atomically to the new successor session before retiring the old session; whenever a session closes, retires, or fails **without** a bound successor while holding unfinished `queued`, `active`, or `waiting` items, Gateway deterministically marks them `returned` (unattended) while preserving blocker metadata and full audit history so zero obligations are ever lost.
- Expose typed `gateway-control/1` + `gateway mcp` operations (`agents.queue.list`, `agents.queue.enqueue`, `agents.queue.reorder`, `agents.queue.reassign`, `agents.queue.updateStatus`, `agents.queue.remove`, `agents.queue.next`, `agents.queue.reclaimOrphaned`) with unit tests (`tools/test-agent-queues.mjs`).

### 11.3 — Fleet-Steward Moderator Global Awareness, Specialty/Load Assignment & Master Agenda
- Add `modules/gateway/fleet-steward.mjs` building:
  - **Agent Profiles & Live Summaries:** Persist optional additive agent `specialties[]` and bounded `activitySummary` on sessions (updated via `sessions.updateStatus` / `steward.updateAgentContext`) and compute real-time load scores from active dedicated Tasks, queued follow-up depth, and open PR/worktree claims.
  - **Global Fleet-Steward Snapshot (`steward.snapshot`):** Unified read of all open operator + automated posts/Tasks, per-agent ownership & rough activity, specialties, queue depth/load, obligations & claims (open PRs with review/CI state from `forge-store`, dirty worktrees & leases from `state-store`, pending Steering Cards from `forum-store`), and unattended posts.
  - **Zero-Dropped-Posts Audit (`steward.auditUnattended`):** Deterministic scan flagging every open post lacking an active owner, live queue item, or pending route approval.
  - **Specialty/Availability/Load Assignment Proposer (`steward.proposeAssignment`) & Master Agenda (`steward.masterAgenda`):** Deterministic scoring + Moderator proposal workflow producing a coherent prioritized Master Agenda spanning pending route approvals, unattended posts, pending Steering Cards, active dedicated Tasks, queued per-agent follow-ups, and blocked/stalled work.
- Expose typed `gateway-control/1` + `gateway mcp` operations (`steward.snapshot`, `steward.masterAgenda`, `steward.auditUnattended`, `steward.proposeAssignment`, `steward.applyAssignment`, `steward.updateAgentContext`) with unit tests (`tools/test-fleet-steward.mjs`).

Use `steward.masterAgenda` for the six work groups, or `steward.snapshot` to see each agent’s load and obligations. Both views use a default page size of 50 and accept up to 200 rows per group. Pass the group’s `nextOffsets` value as `offset` for its next page. For an agent’s next queue page in the Master Agenda, pass its `nextItemOffset` as `queueOffset`. A response can contain fewer rows than requested to stay within the RPC size limit. Counts and assignment decisions include authorized records outside the current page.

`steward.proposeAssignment` does not start a worker or change a queue. To accept a recommendation for an existing agent, send its `sessionId`, the recommended `assignmentMode`, and a unique `idempotencyKey` to `steward.applyAssignment`. Identify new work by its `threadId` or a linked `intakeId`. For a reassignment, send the existing `queueItemId` and its `expectedRevision` instead. A `spawn_dedicated` recommendation means the operator must obtain a fresh agent first. A standby Hub refuses steward requests because its state can be older than the companion stores.

An eligible agent must meet every required specialty. For work that excludes the author, both proposal and application use Agenda provenance to verify the reviewer’s independence. An active routine worker covers its Task. While a routine is running or waiting for evaluation, its worker cannot take unrelated work. A suspended worker’s queue item stays attended during a valid steering or scheduling wait, but only if it still belongs to the same worker incarnation.

### 11.4 — Web Workbench Primary `Forum & Tasks` Space, Rich `Workspaces & Chat` & Full-Clarity `Topology`
- **Primary `Forum & Tasks` Tab (`modules/gateway/web-ui.mjs`):**
  - Replace `"Slow-Chat Inbox"` with **`Forum & Tasks`** as the **first and default tab** (migrating stored `activeTab === 'inbox'` seamlessly to `'forum'`).
  - Add top-level **Message Composer** showing immediate live routing status (*Routing…* → *Proposed: Instant Answer / New Task / Continue Task #X* with confidence, rationale, and proposed Dedicated vs. Queue assignment) and inline **Approve / Override** controls (*Just Answer*, *New Task*, *Route to Task…*, *Dedicated Agent* vs. *Queue on Agent…*, *Dismiss*).
  - Add **Routing Tuning & Accuracy** panel (sample count, approval vs. override rate, per-route breakdown, recent decisions log, and per-category auto-route graduation toggles).
  - Upgrade lenses (`All Tasks & Posts`, `Pending Route Approvals`, `Master Agenda`, `Automated & Routines`, `Steering Cards`) with unattended-post alerts, automated requirement badges, and 1-click jump to the owning live session.
- **Richer `Workspaces & Chat` Tab:**
  - Always show all real live sessions and their attached Venues, plus per-session **Assigned Follow-Up Queue** (with reorder/reassign actions), **Obligations & Claims** (owned open PRs with live review/CI status, dirty worktrees & leases, pending Steering Cards), and rough activity/specialty/load badges.
- **Full-Clarity `Topology` Map:**
  - Render separate placement trees aligned with `visions/ownership-and-topology.md` (**Machines / Cloud → Hosts → Live Sessions**, **Machines / Cloud → Venues / Worktrees / Containers**, and **Threads / Tasks → Durable Custody / Claims / Open PRs**) connected by explicit attachment (`Session ↔ Venue`) and assignment/queue edges so cross-machine attachments and Thread-owned claims without live workers remain unmistakable, with search/filter and click-through navigation to `Forum & Tasks` and `Workspaces & Chat`.
- **Verification:** Add unit tests (`tools/test-gateway-web-ui.mjs`) plus end-to-end Playwright geometric and visual checks across all four required viewports (`1440×900`, `1280×800`, `1024×768`, and `390×844`, matching `tools/test-ui-layout.mjs`, plus optional `900×700`) in Chromium/Edge and Firefox verifying zero clipped/occluded controls and full interactive routing approval + queue/claim rendering.

---

## Exit & Verification Gates

- Every slice lands behind clean `gateway-control/1` + `gateway mcp` schemas, strict principal and `allowedMachines` authorization, `node tools/hygiene-lint.mjs` (100% org-neutral), pure unit tests (`< 250 ms` per test, zero real sockets/child processes in `UNIT_FILES`), whole-system backup compatibility, and green Ubuntu + Windows PR CI (`≤ 3 min/OS`).
- Slice 11.4 additionally validates all three upgraded Workbench tabs (`Forum & Tasks`, `Workspaces & Chat`, `Topology`) via Playwright layout/visual checks across desktop, narrow, and mobile viewports.
