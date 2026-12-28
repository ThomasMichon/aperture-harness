# Aperture Slow Chat: Forum, Steering Cards, Global Agenda & Automated Routines

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md).

## Purpose & Intent

An operator can capture half-formed thoughts, steer long-running engineering work, run durable automated routines, and browse prioritized decisions from one calm surface—without juggling one checkout or pinned CLI process per topic, repeating context across disconnected chat windows, or watching casual ideas turn into an unbounded graveyard of abandoned worktrees and stale issues.

Aperture decouples **operator intent** from **live agent processes** and **machine workspaces**:

- **Single mode of interaction:** The **Forum** is the operator's primary surface. Tasks, Agenda slices, automated routines, and Steering Cards are inferred and coordinated underneath the Forum conversation by Moderator agents. The operator stays in the Forum unless explicitly opening a live AHP worker session to steer a stuck agent out of a hole.
- **Single-operator architecture:** The Forum, Global Agenda, and Gateway state belong strictly to **one operator's system**. Interactions with other people arrive by pointing at external data sources (forges, pull requests, issues, messaging systems) and treating external replies or reviews as action items—never by turning a personal Gateway into a multi-tenant team forum. Select Forum posts may be exported or shared out deliberately in the future, but the working system stays single-operator.
- **What vs. How (Forum vs. Bridge/Chamber + Blueprint):** Forum Threads, Steering Cards, and the Global Agenda track **what** work is owed and **when** it is done; Bridge, Chamber, and Gantry realize **how** compute, Venues, and ephemeral Worker Sessions materialize from the operator's declarative **Knowledge Repo Blueprint** ([Gantry](gantry.md), [AHP Hosts & Venues](ahp-hosts-and-venues.md)). Commissioning a declared Venue is a single tool call, while spawning new worker sessions and assigning tasks remains mediated through Gateway and Moderators.
- **Thin consuming harnesses:** All orchestration, triage, scheduling, storage, and slow-chat plumbing live once in Aperture. Consuming domain harnesses plug in via Aperture's four-layer configuration (domain skills, repo/venue definitions, MCP bridges, org policies, and optional domain Moderator profiles) without coupling orchestration runtime to domain repositories.

---

## 1. Unified Thread Identity & Separate Lifecycles

Forum-ized dispatch converges the conversation thread and the durable work item into **one unified Thread identity and audit trail**, while keeping **conversation archival**, **execution admission**, and **resource custody** strictly separate lifecycles. All records live centrally in Gateway's Tier 1 relational store and project identically across the Web Workbench, CLI, and `gateway mcp`:

| Concept | Role | Lifecycle |
|---|---|---|
| **Thread (Unified Identity & Audit Trail)** | The single durable unit for both operator topics and programmatically-emitted work (from Routines or external triggers). Posting creates an **open obligation**—not a pinned process. | Conversation: `open` → `triaged` → `awaiting-operator` → `resolved` / `archived` |
| **Versioned Execution Contract (`executionRevision`)** | Optional, explicitly admitted work specification attached to a Thread (mode, exit criteria, Venue policy, dependencies, budget). **Only admitted execution contracts enter the Global Agenda DAG.** | Execution: `unadmitted` → `queued` → `running` → `blocked-on-steer` / `blocked-on-dep` / `awaiting-eval` → `verified` / `canceled` / `parked` |
| **Steering Card** | First-class asynchronous batch of grounded questions and structured choices posted to a Thread, bound to a specific `executionRevision` when worker-blocking. | `pending` → `answered` / `superseded` / `stale` |
| **Worker Session** | A containerized AHP session drawn from a bounded pool. Dynamically leases Venues on demand, suspends during preemption or Steering Card waits, and aggressively retires when deliberately detached and idle at a true quiet boundary. | `active` ↔ `suspended` (preemption / steer wait) → `closed` (aggressive idle retirement; zero idle processes parked on the operator) |

### Typed Inputs, Revision Binding & Quiet-Until-Ready Contract

- **Typed thread inputs (replies are not implicit commands):** Every inbound message on a Thread is typed as a **reply** (conversation), **steer** (actionable guidance), **approval** (explicit operator grant), or **external evidence** (CI/forge/webhook event). A plain reply cannot grant authority or reopen completed execution; an external event cannot promote a thread's execution mode. Gateway records all inputs durably and coalesces wakeups without dropping inputs.
- **Revision-bound authority:** Worker claims, Steering Cards, approvals, and evaluator results bind to `(executionRevision, artifactRevision)`. Mode downgrades (`Autopilot` → `Plan`), cancellations, or superseding steers increment or invalidate the revision, **revoke active mutation grants, and stop or isolate any active writers**—retaining resource custody until quiescence is confirmed (even if the Venue host is temporarily unreachable). Stale card answers remain visible in thread history without resuming work under old permissions.
- **Parentage ≠ dependency; deliverable ≠ custody:** One exploratory Thread can spawn multiple independently admitted child Threads. Parent Threads declare explicit child-success predicates—a canceled, superseded, or merely terminal child never satisfies parent completion. When exit criteria pass while a worktree or PR claim remains unsettled, Gateway reports *deliverable verified; custody unresolved* rather than closing clean or rerunning the deliverable.
- **No chat spam:** After a post arrives, the thread shows only a lightweight live **status stub** (*"Seen · queued #2"* or *"Active: worker investigating · 2 venues attached"*).
- **Execution Attachments:** Internal agent activity summaries, bounded turn metadata, and structured worker note-artifacts attach to the thread as an expandable artifact in Gateway's Object Store rather than streaming mini-updates into the conversation. Every Execution Attachment passes through **source-side, policy-authorized sanitization** before entering Gateway storage, search indexes, or backups—retaining the [Session Logging](session-logging.md) content exclusions (omitting raw tool arguments, raw tool output, arbitrary attachments, environment data, credentials, and private workspace paths; live raw transcripts remain strictly on the owning AHP Host runtime). A **Thread Reply** publishes only when an agent has a complete answer, deliverable, or Steering Card.
- **Direct escape hatch:** Every active worker badge allows dropping directly into the live AHP session (`gateway ui` chat pane or `copilot --ahp`) whenever direct real-time intervention is needed; live operator takeover revokes or settles any active automated writer on that resource first.

---

## 2. Thread Execution Modes (Preventing Backlog Explosion)

Every Forum thread carries an explicit operator-controlled **Execution Mode** so casual ideation never silently spawns worktrees, branches, or unrequested pull requests:

| Mode | Agent Authority | Permitted Side Effects | Decay & Sweep Policy |
|---|---|---|---|
| **`Discuss`** *(default for rough thoughts)* | Answer, brainstorm, explore tradeoffs, distill knowledge. | Read-only lookups; **zero** Agenda execution items, worktrees, or PRs. | Quiet > *N* days → `decision.ask` knowledge check → auto-archive cleanly (searchable, re-openable on reply). |
| **`Plan`** *(Interactive)* | Deep repository/venue research, architecture proposals, specs, visions, **Steering Cards**. | Read-only Venue access + draft artifacts; **never** creates PRs or mutates external systems. | Quiet > *N* days → batched into a periodic **Sweep Steering Card** (*Promote to Autopilot / Park / Distill & Archive*). |
| **`Autopilot`** *(Business-Time)* | Full execution from plan through verified completion. | Allocates Venues, edits, runs tests, opens/merges PRs per repository policy (never bypassing required CI checks or repository review/merge gates); pauses for Steering Cards, operator-approval gates (destructive deletion of non-source-controlled data, host elevation/system mutations, unapproved external deployments or disclosures, or explicit holds), or scheduler-driven preemption (§5). | **Never silently decays**; stalled items surface prominently on the Dashboard until resolved or explicitly parked. |

The operator can flip a thread's mode at any time (`Discuss` ↔ `Plan` ↔ `Autopilot`).

---

## 3. Two-Tier Control: Deterministic-First Gateway, Stateless `decision.ask` Router & Sharded Moderators

To prevent a single dispatcher session from accumulating unbounded context bloat while keeping Gateway Hub deterministic and zero-LLM:

1. **Deterministic-First Gateway Routing:** Pure deterministic Gateway rules handle mechanical events—exact Steering Card submissions, Routine schedule ticks, evaluator state transitions, explicit mode toggles, and budget/eligibility checks. **Never route deterministic state transitions or budget decisions through `decision.ask`.**
2. **Agent-Free Stateless Router (`decision.ask` on an AHP Host Container):**
   - Runs inside an AHP Host / Copilot SDK container using the exact same Vault authentication flow as workers (never inside the deterministic Gateway Hub container).
   - Holds **zero** rolling transcript. Invoked only for natural-language ambiguity (new unstructured posts, open-ended replies, sweep classification, and knowledge gating):
     - **Domain routing:** Which Moderator shard/lane owns this topic?
     - **Triage & overlap:** Conversational vs. actionable, priority band, duplicate/overlap with existing admitted threads?
     - **Session affinity:** Should an addendum route back to the prior worker or start a fresh session?
     - **Knowledge gate:** Does a post, Steering Card answer, or worker note contain durable context worth distilling?
3. **Sharded / Rolling Moderators (Agenda Stewards):**
   - Multiple domain-scoped or fresh-turn Moderators hydrated from `gateway-state` and distilled briefs—avoiding context rot.
   - **Moderator-only Agenda proposals, Gateway-sole commit & dispatch (initial default):** Initially, only the Router and sharded Moderators are permitted to submit Agenda proposals (ordering, dependencies, execution admission, and priority changes); **Gateway alone** validates, serializes, and commits every Agenda mutation transactionally in Tier 1 storage and deterministically dispatches ready workers. (Selective child-thread proposals from Effort-lead workers may be enabled later once invariants are proven.)
   - **Bounded worker handback:** Workers receive concrete assignments (*"ramp up and respond to Thread #N"*, *"investigate and emit a Steering Card"*, *"implement Slice B"*), save structured note-artifacts, publish their Reply or Steering Card, and declare completion. The Moderator inspects the outcome and proposes any follow-up.
4. **Loose Agent Affinity & Hard Separation of Duties:**
   - **Soft affinity by default:** A worker versed in a Thread is preferred for follow-ups, but never hard-bound; if busy, suspended under preemption, or lost to a host crash, any eligible worker can claim the Thread and ramp in from thread history, Working Wiki briefs, and sanitized attachments.
   - **Hard anti-affinity / separation of duties:** Threads such as code reviews enforce deterministic exclusion constraints (for example `excludeAuthor: true`) verified by Gateway against **trusted authorship and execution provenance** (never merely a session ID or spoofable Git author header) and rechecked against the exact pull-request head SHA when accepting review evidence. A fresh session ID is not an independent reviewer when provenance traces to the same authoring lineage; when provenance is missing or ambiguous, Gateway pauses only **automated self-dispatch** on that specific thread with a diagnostic note rather than blocking the rest of the fleet or preventing an operator-directed agent from inspecting the forge and resolving it.
5. **Self-Assigning Venues:** Workers select and lease required Venues via Gateway (`venues.provision` / attach) based on task metadata and repository rules, honoring thread-level operator overrides (`pin-venue`, `deny-venue`). Clean Venues detach and tear down automatically on completion; dirty or unmerged work remains guarded by [Ownership Claims](ownership-and-topology.md) and Gateway's resource-boundary fencing ([Gateway](gateway.md)).

---

## 4. Steering Cards (First-Class Asynchronous Ask-User)

Steering Cards replace blocking synchronous terminal prompts with a first-class asynchronous tool (`forum_emit_steering_card` via `gateway mcp`) and Forum post type:

- **Grounded context brief:** Concise summary of findings, evidence links, tradeoffs, and what unblocks upon reply.
- **Batched structured questions:** Typed fields (single-select with recommended default and rationale, multi-select, boolean) plus free-form text boxes per question and at card level.
- **Optional worker binding, revision gating & zero idle process waste:** Steering Cards support both **worker-blocking** and **standalone** flows:
  - When a Steering Card is bound to an active admitted execution (`threadId`, `executionRevision`, and any bound `artifactRevision`) and worker, emitting the card marks that execution `blocked-on-steer` and **suspends the worker** (`sessions.stop`), immediately returning its compute slot to the pool so other work proceeds. Submitting answers records the structured response on the Thread; only when `executionRevision` and any bound `artifactRevision` are still current does Gateway mark the execution runnable and queue a worker resume through Gateway's bounded scheduler (respecting pool concurrency, budget reservations, and Venue locks) with the answers injected. If the thread was downgraded, canceled, superseded, or its bound artifact changed in the meantime, the answer stays visible in thread history without resuming stale authority.
  - When a Steering Card is emitted without a running worker—such as a periodic Sweep digest, a Routine-graduation proposal, or a Knowledge-promotion nomination—it still binds to its `proposalRevision` and target entity revisions. Only when those revisions remain current does submitting answers directly commit the operator's approved decisions (archiving/promoting threads, registering a Routine, or queueing a promotion task) with no session suspend/resume lifecycle change; late answers to superseded or stale proposals stay visible in thread history without mutating newer Thread or Routine state.

---

## 5. Global Agenda & Priority Scheduling

- **Unified Priority DAG:** Replaces fragmented effort notes and ad-hoc dispatch queues with one global graph of **admitted Thread execution contracts** declaring explicit `dependsOn` edges, child-success predicates, and Venue/resource exclusivity locks (preventing concurrent workers from colliding on the same checkout or compute target).
- **External issues stay external:** Issues from GitHub, Azure DevOps, or other trackers are **not** automatically mirrored into the Global Agenda. They remain external until explicitly admitted or linked into a Thread.
- **Operator-first priority with default queueing:** Anything the operator pitches enters at high provisional priority until agreed otherwise. By default, new work **queues** behind currently running slices rather than thrashing active workers, unless the operator explicitly invokes **Preempt**. Before suspending any worker, the scheduler verifies that the preempting item is **runnable**—all `dependsOn` prerequisites satisfied, pre-dispatch budget available, and no required exclusive Venue lock held by another non-evictable owner (and never suspending an active dependency of the preempting item itself or bypassing resource-boundary fencing). Only when eligible does Gateway cleanly suspend the lowest-priority compatible worker and start the preempting item immediately; otherwise, Gateway holds the item at the head of the queue and reports the exact blocker (dependency, budget, or Venue lock holder).
- **Backpressure / WIP caps:** Soft caps on concurrent `Autopilot` items prevent silent backlog accumulation; when saturated, the Moderator prompts the operator to park or drop lower-value work before admitting more.
- **Deterministic scheduling:** Gateway runs the DAG scheduler deterministically (priority, dependencies, pool concurrency limit, Venue lock availability)—no LLM polling loops are required to dispatch ready items.

---

## 6. Automated Routines, Exit Criteria & Programmatic Evaluators

Recurring checks, scheduled digests, PR stewardship loops, and externally-triggered automations use the same Forum Thread backbone without suffering from infinite context growth or premature self-certification:

- **Programmatically-emitted threads:** Automated Routines and external emitters create Threads carrying explicit **exit criteria** and typed triggers. Mechanical threads stay out of the default Operator Inbox via Forum Lenses (§8), while persistent actionable exceptions always surface into the Operator Inbox.
- **Fresh session per occurrence by default:** Scheduled, looping, and externally-triggered tasks **do not** append occurrence after occurrence into one long-lived session. Each run spawns a **dedicated fresh AHP session** driven from clean ramp-in to completion, keeping context sharp and costs bounded.
- **Scoped follow-up routing:** Addendums or follow-ups to a specific task instance route back to that task's session *within reason* (scope and context-health adjudicated by `decision.ask`); once scope shifts or context grows stale, a fresh successor session starts with distilled ramp-in.
- **Exit criteria & four-state programmatic evaluators:** `Autopilot` and Routine threads declare explicit structured exit criteria checked by deterministic evaluators (CI checks, merge state, test receipts, schema checks) bound to `(executionRevision, artifactRevision)`. Evaluators run strictly on **new evidence** (never re-triggering merely because a prior check ran) and emit exactly one of four verdicts:
  - **`pass`:** Matching verified evidence satisfies the exit contract and allows execution closeout (separate from remaining custody settlement).
  - **`fail`:** Definitive failure; dispatches a remediation attempt **only** under an explicit, bounded remediation policy (attempt cap + backoff).
  - **`not-yet`:** External work is still pending (such as CI running); waits for a relevant external event or one bounded fallback timer—**never** redispatching a worker by itself.
  - **`cannot-verify`:** Evaluator or upstream check is unavailable; backs off cleanly and escalates one actionable exception to the Operator Inbox rather than looping.
- **Deterministic state-machine rigor & graceful graduation:** Durable multi-step loops execute as explicit Gateway-managed **Routines** with typed state machines, stable logical occurrence IDs (independent of Gateway recovery incarnation), idempotency keys, retry/backoff rules, and event triggers. Any exploratory Forum thread can graduate into a durable Routine via a Moderator Steering Card; once approved, Gateway owns the loop, spawns fresh worker sessions per occurrence, and posts concise outcomes or exception cards back to the owning Thread.

---

## 7. Warm Context, Omniscient Semantic Ramp-In & Token Governance

To eliminate both "which chat did I discuss that in?" and runaway agent token burn:

- **Universal semantic + lexical ramp-in:** Every agent assigned to answer a Forum post or execute a task has scoped search access (via [Aperture Search](search.md) and Gateway's Tier 1 full-text / optional vector indexes) across all prior Forum threads, Steering Cards, worker note-artifacts, Internal Working Wiki briefs, and authorized [Session Logging](session-logging.md) history.
- **Strict anti-auto-memory rule:** Aperture explicitly rejects aggressive auto-memory that silently promotes momentary corrections or conversational remarks into permanent hidden rules.
  - **Standing rules and personalization** enter the external **GitHub Knowledge Repo** (the operator's final harness layer and curated *"encyclopedia of user interests and behaviors"*) or the **Core Harness** *only deliberately*—via explicit promotion, approved Steering Card, or PR.
  - **Everything else** (prior posts, working briefs, recent domain terminology—for instance, recognizing that a term like *"island"* currently refers to a software architecture area rather than geography) is strictly **recency-weighted contextual ramp-in**, never silent authority.
- **Warm ramp-in & aggressive session retirement (distilled briefs + prompt caching first; pre-task seeds only if proven):**
  - Default to **fresh, ephemeral AHP sessions** hydrated from a concise durable **Thread handback** (decisions, pending work, custody pointers, artifact references), versioned sanitized read-only Working Wiki briefs, and provider prompt caching—retrieving live task facts and effective permissions freshly at admission. The brief conveys context, never authority; zero live Venue handles, grants, session caches, or Task A workspace artifacts cross into Task B. (Explicitly managed out-of-worktree reproducible compute/dependency caches per [Ownership & Topology](ownership-and-topology.md) are shared build inputs, not inherited session state; suspending and resuming a single paused task is a distinct continuation path.)
  - For non-suspended idle sessions, once all Venues are deliberately detached at a true quiet boundary, Gateway aggressively retires the session while keeping durable custody on the **Thread** and retaining Host `/state` only until incremental [Session Logging](session-logging.md) accounts for the terminal record ([Ownership & Topology](ownership-and-topology.md))—never blocking retirement on search indexing or Chronicle summaries. Intentionally `suspended` sessions (paused for preemption or Steering Card waits) remain excluded from immediate idle retirement until resumed, explicitly closed, or expired by a suspension TTL.
  - **No live transcript/process rewind across unrelated tasks.** Pre-task context-seed checkpoints may be introduced later **only** if representative benchmarks prove net cost and latency gains after invalidation and cleanup overhead; if adopted, seeds must be immutable pre-task context snapshots (never live process images), strictly bound to `(effectivePolicy, model/toolContract, wikiCommitSha, harnessSlotGen)`, and never interpreted as rolling back external state.
- **Idle-capacity Knowledge Distillation:** When `decision.ask` flags a post, Steering Card answer, or worker note as contextually valuable, Gateway enqueues it for a low-priority **Knowledge Distiller** job running on spare pool capacity. The Distiller updates concise topic briefs in Gateway's **Internal Working Wiki** (local-only Git, diffable and trivially `git revert`-able) and periodically nominates mature patterns for deliberate promotion into the external GitHub Knowledge Repo.
- **Pre-dispatch token & non-LLM budget reservations:**
  - Gateway reserves spend **before** dispatch across `(threadLineage, routine, fleet)`—accounting for routing, retries, and child threads so concurrent workers cannot oversubscribe caps and ambiguous provider calls never silently refund spend. Soft limits emit a Steering Card (*continue, narrow scope, or park*); hard circuit breakers pause execution to prevent overnight quota exhaustion.
  - Separately bound non-LLM work (attempts, concurrency, wall-clock), deduplicate event deliveries, suppress self-generated no-progress wakes, reserve headroom for operator steering and recovery, and open provider outage circuit breakers (admitting zero model work until bounded health probes recover).
  - Under quota pressure, Gateway sheds low-priority background work (Knowledge Distillation, non-critical sweeps) first while preserving interactive operator threads and Steering Cards.

---

## 8. Forum Lenses, Anti-Graveyard Sweeps & Lean Delivery Scope

- **Forum Lenses (presentation filtering, never hidden authority):**
  - **`Operator Inbox` (default):** Operator-authored threads, prioritized **Steering Cards** waiting for answers (submitting one advances cleanly to the next), completed Thread Replies with 1-click **Mode Toggle**, **Preempt**, **Follow-Up**, and **Resolve/Archive**, plus any **persistent actionable exceptions** escalated from automated Routines.
  - **`Automated / Routines`:** Mechanical Routine threads, schedules, evaluator verdicts, and audit trails—filtered out of the default inbox unless escalated.
  - **`Global Agenda` & `Fleet Topology`:** Unified priority DAG, active worker pool (`busy / max`), fleet health & squawk strip, and direct drill-down into the [Control Plane Observatory](control-plane-and-ui.md) and [Ownership & Topology](ownership-and-topology.md).
- **Scheduled Moderator Sweeps:** Periodic `decision.ask`-gated sweeps scan threads where agents already replied to catch unharvested action items before they rot—auto-closing quiet `Discuss` threads after knowledge checks, bundling quiet `Plan` threads into a single periodic Sweep Steering Card, and flagging stalled `Autopilot` items.
- **Lean v1 vs. Deferred Scope:** To uphold Aperture's lean-by-default invariant, autonomous orchestration ships incrementally without making every optional component a v1 prerequisite:

| Mandatory for Autonomous v1 | Optional / Deferred Past v1 |
|---|---|
| Single authoritative writer and active Tier 1 backend per deployment; transactional admission, deduplication, and dispatch; bounded queues, authority checks, and durable effect receipts. | Full feature parity across embedded and full PostgreSQL modes; separate S3 object-store container; `pgvector` semantic retrieval; pre-task context-seed pools. |
| Verified off-host whole-system backup of non-regenerable state; safe-start recovery and background reconciliation ([Gateway](gateway.md)); real fresh-host restore drill in CI. | Always-on WAL PITR and automated HA failover (ambiguous external effects pause automatic replay as `outcome-unknown` while staying inspectable and resolvable by the operator or a repair agent). |
| Bounded single-writer upgrade drain and real mixed-version rollback (`N-1 → N → N+1 → N`, crash-testing in-flight effects and rollback after state writes). | Schema contraction *after* the rollback window closes; extended fleet soak drills beyond per-OS PR validation. |
| Cheap paginated Inbox projection with a measured local p95 latency target at stated fleet size/load (separate from WAN/SSE delivery) and consistent snapshot reload on cursor gap. | Optional read-only Inbox enrichments backed by vector search or Grafana deep links (strictly degraded-safe, never runtime dependencies). |

---

## Non-Goals & Operational Boundaries

- **Not a multi-tenant team forum:** Single-operator system by design; external collaboration enters through external forge/messaging sources as bounded signals and action items.
- **Not an automatic external issue mirror:** External repository trackers never auto-populate the Global Agenda.
- **Zero fifth host daemon & zero LLM inside Gateway Hub:** `decision.ask` and Moderators run on containerized AHP Hosts using existing Vault auth; Gateway Hub stays deterministic.
- **No silent mutations to GitHub repos:** Neither raw operational state nor auto-memory writes directly to the operator's Knowledge or Harness repositories.
- **No observability runtime dependencies or premature schema contraction:** Grafana and live telemetry must never become runtime dependencies of the Inbox or scheduler, and relational schema contraction is never permitted before the cross-release rollback window closes.
- **Always bootable & always repairable (never lock out the operator):** Contract mismatches, version rollbacks, missing provenance, or backup restores never prevent Gateway from starting or block operator-directed agents from diagnosing, reconciling, or running explicit, backed-up, version-aware migration or repair—pausing only affected unattended background autonomy (and blocking ordinary older-serializer writes on incompatible breaking-`schemaVersion` records so newer state cannot be corrupted).

## See Also

- [Aperture Gateway: Named Tunnel Hub, Four-Tier Storage & Whole-System Backups](gateway.md)
- [Aperture Service-API-First Control Plane, Web Observatory & Client Surfaces](control-plane-and-ui.md)
- [Aperture Ownership, Claims & Fleet Topology](ownership-and-topology.md)
- [Aperture Search: Stateless Hybrid Search Satellite](search.md)
- [Aperture Session Logging](session-logging.md)
- [Aperture Chronicle](chronicle.md)
