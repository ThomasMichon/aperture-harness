# Aperture Slow Chat: Forum, Steering Cards, Global Agenda & Automated Routines

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md).

## Purpose & Intent

An operator can capture half-formed thoughts, steer long-running engineering work, run durable automated routines, and browse prioritized decisions from one calm surface—without juggling one checkout or pinned CLI process per topic, repeating context across disconnected chat windows, or watching casual ideas turn into an unbounded graveyard of abandoned worktrees and stale issues.

Aperture decouples **operator intent** from **live agent processes** and **machine workspaces**:

- **Single mode of interaction:** The **Forum** is the operator's primary surface. Tasks, Agenda slices, automated routines, and Steering Cards are inferred and coordinated underneath the Forum conversation by Moderator agents. The operator stays in the Forum unless explicitly opening a live AHP worker session to steer a stuck agent out of a hole.
- **Single-operator architecture:** The Forum, Global Agenda, and Gateway state belong strictly to **one operator's system**. Interactions with other people arrive by pointing at external data sources (forges, pull requests, issues, messaging systems) and treating external replies or reviews as action items—never by turning a personal Gateway into a multi-tenant team forum. Select Forum posts may be exported or shared out deliberately in the future, but the working system stays single-operator.
- **Thin consuming harnesses:** All orchestration, triage, scheduling, storage, and slow-chat plumbing live once in Aperture. Consuming domain harnesses plug in via Aperture's four-layer configuration (domain skills, repo/venue definitions, MCP bridges, org policies, and optional domain Moderator profiles) without coupling orchestration runtime to domain repositories.

---

## 1. The Four-Entity Domain Model

All four entities live centrally in Gateway's relational store (`gateway-state` / Tier 1 PostgreSQL) and project identically across the Web Workbench, CLI, and `gateway mcp`:

| Entity | Role | Lifecycle |
|---|---|---|
| **Forum Thread & Posts** | Unbound operator topic, question, idea, or ongoing discussion. Posting creates an **open operator obligation**—not a dedicated pinned process. | `open` → `triaged` → `working` → `awaiting-operator` → `resolved` / `archived` |
| **Agenda Item** | Concrete work unit (Effort, Slice, investigation, admitted obligation) placed in one global dependency-aware priority DAG. | `queued` → `running` → `blocked-on-steer` / `blocked-on-dep` → `done` / `parked` |
| **Steering Card** | First-class asynchronous batch of grounded questions and structured choices posted to a Thread. | `pending` → `answered` (queues worker resume) / `superseded` |
| **Worker Session** | A containerized AHP session drawn from a small bounded pool. Dynamically leases Venues on demand and suspends when idle. | `active` ↔ `suspended` (zero idle processes parked on the operator) → `closed` |

### Cardinality & Quiet-Until-Ready Contract

- **1 Thread ↔ N Agenda Items:** One exploratory thread may spawn zero, one, or many Agenda slices (or graduate into a full Effort or Routine), tracked inline on the thread's sidebar.
- **No chat spam:** After the operator posts, the thread shows only a lightweight live **status stub** (*"Seen · queued #2"* or *"Active: worker investigating · 2 venues attached"*).
- **Execution Attachments:** Internal agent activity summaries, bounded turn metadata, and structured worker note-artifacts attach to the thread as an expandable artifact in Gateway's Object Store rather than streaming mini-updates into the conversation. Every Execution Attachment passes through **source-side, policy-authorized sanitization** before entering Gateway storage, search indexes, or backups—retaining the [Session Logging](session-logging.md) content exclusions (omitting raw tool arguments, raw tool output, arbitrary attachments, environment data, credentials, and private workspace paths; live raw transcripts remain strictly on the owning AHP Host runtime). A **Thread Reply** publishes only when an agent has a complete answer, deliverable, or Steering Card.
- **Direct escape hatch:** Every active worker badge allows dropping directly into the live AHP session (`gateway ui` chat pane or `copilot --ahp`) whenever direct real-time intervention is needed.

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

## 3. Two-Tier Control: Stateless `decision.ask` Router + Sharded Moderators

To prevent a single dispatcher session from accumulating unbounded context bloat while keeping Gateway Hub deterministic and zero-LLM:

1. **Agent-Free Stateless Router (`decision.ask` on an AHP Host Container):**
   - Runs inside an AHP Host / Copilot SDK container using the exact same Vault authentication flow as workers (never inside the deterministic Gateway Hub container).
   - Holds **zero** rolling transcript. Invoked per Gateway event (new post, steering answer, worker completion artifact, sweep tick, external trigger) for fast, schema-constrained classification:
     - **Domain routing:** Which Moderator shard/lane owns this topic?
     - **Triage & overlap:** Conversational vs. actionable, priority band, duplicate/overlap with existing Agenda items?
     - **Session affinity:** Should a follow-up route back to a task's existing session or start fresh?
     - **Knowledge gate:** Does a post, Steering Card answer, or worker note contain durable context worth distilling?
2. **Sharded / Rolling Moderators (Agenda Stewards):**
   - Multiple domain-scoped or fresh-turn Moderators hydrated from `gateway-state` and distilled briefs—avoiding context rot.
   - **Moderator-only Agenda proposals, Gateway-sole commit & dispatch (initial default):** Initially, only the Router and sharded Moderators are permitted to submit Agenda proposals (ordering, dependencies, item creation, and priority changes); **Gateway alone** validates, serializes, and commits every Agenda mutation transactionally in Tier 1 storage and deterministically dispatches ready workers. (Selective child-slice proposals from Effort-lead workers may be enabled later once invariants are proven.)
   - **Bounded worker handback:** Workers receive concrete assignments (*"ramp up and respond to Thread #N"*, *"investigate and emit a Steering Card"*, *"implement Slice B"*), save structured note-artifacts, publish their Reply or Steering Card, and declare completion. The Moderator inspects the outcome and decides what happens next.
3. **Self-Assigning Venues:** Workers select and lease required Venues via Gateway (`venues.provision` / attach) based on task metadata and repository rules, honoring thread-level operator overrides (`pin-venue`, `deny-venue`). Clean Venues detach and tear down automatically on completion; dirty or unmerged work remains guarded by [Ownership Claims](ownership-and-topology.md).

---

## 4. Steering Cards (First-Class Asynchronous Ask-User)

Steering Cards replace blocking synchronous terminal prompts with a first-class asynchronous tool (`forum_emit_steering_card` via `gateway mcp`) and Forum post type:

- **Grounded context brief:** Concise summary of findings, evidence links, tradeoffs, and what unblocks upon reply.
- **Batched structured questions:** Typed fields (single-select with recommended default and rationale, multi-select, boolean) plus free-form text boxes per question and at card level.
- **Optional worker binding & zero idle process waste:** Steering Cards support both **worker-blocking** and **standalone** flows:
  - When a Steering Card is bound to an active Agenda item and worker, emitting the card marks that Agenda item `blocked-on-steer` and **suspends the worker** (`sessions.stop`), immediately returning its compute slot to the pool so other work proceeds. Submitting answers records the structured response on the Thread, marks the Agenda item runnable, and queues a worker resume through Gateway's bounded scheduler (respecting pool concurrency and Venue locks) with the answers injected.
  - When a Steering Card is emitted without a running worker—such as a periodic Sweep digest, a Routine-graduation proposal, or a Knowledge-promotion nomination—submitting answers directly commits the operator's approved decisions (archiving/promoting threads, registering a Routine, or queueing a promotion task) with no session suspend/resume lifecycle change.

---

## 5. Global Agenda & Priority Scheduling

- **Unified Priority DAG:** Replaces fragmented effort notes and ad-hoc dispatch queues with one global graph of Agenda items declaring explicit `dependsOn` edges and Venue/resource exclusivity locks (preventing concurrent workers from colliding on the same checkout or compute target).
- **External issues stay external:** Issues from GitHub, Azure DevOps, or other trackers are **not** automatically mirrored into the Global Agenda. They remain external until explicitly admitted or linked into a Thread or Effort.
- **Operator-first priority with default queueing:** Anything the operator pitches enters at high provisional priority until agreed otherwise. By default, new work **queues** behind currently running slices rather than thrashing active workers, unless the operator explicitly invokes **Preempt**. Before suspending any worker, the scheduler verifies that the preempting item is **runnable**—all `dependsOn` prerequisites satisfied and no required exclusive Venue lock held by another non-evictable owner (and never suspending an active dependency of the preempting item itself). Only when eligible does Gateway cleanly suspend the lowest-priority compatible worker and start the preempting item immediately; otherwise, Gateway holds the item at the head of the queue and reports the exact blocker (dependency or Venue lock holder).
- **Backpressure / WIP caps:** Soft caps on concurrent `Autopilot` items prevent silent backlog accumulation; when saturated, the Moderator prompts the operator to park or drop lower-value work before admitting more.
- **Deterministic scheduling:** Gateway runs the DAG scheduler deterministically (priority, dependencies, pool concurrency limit, Venue lock availability)—no LLM polling loops are required to dispatch ready items.

---

## 6. Automated Routines, Scheduled Tasks & Durable Loops

Recurring checks, scheduled digests, PR stewardship loops, and externally-triggered automations are first-class citizens without suffering from infinite context growth:

- **Fresh session per occurrence by default:** Scheduled, looping, and externally-triggered tasks **do not** append occurrence after occurrence into one long-lived session. Each run spawns a **dedicated fresh AHP session** driven from clean ramp-in to completion, keeping context sharp and costs bounded.
- **Scoped follow-up routing:** Addendums or follow-ups to a specific task instance route back to that task's session *within reason* (scope and context-health adjudicated by `decision.ask`); once scope shifts or context grows stale, a fresh successor session starts with distilled ramp-in.
- **Deterministic state-machine rigor:** Durable multi-step loops (such as PR review/merge stewardship or scheduled fleet sweeps) execute as explicit Gateway-managed **Routines** with typed state machines, idempotency keys, retry/backoff rules, and event triggers—preserving strict deterministic orchestration discipline for queued work and automated stewardship loops.
- **Graceful graduation from Forum threads:** Any exploratory Forum thread can graduate smoothly into a durable Routine. The Moderator drafts the Routine contract (trigger/schedule, execution mode, Venue policy, stop conditions, summary channel) via a Steering Card; once approved, Gateway owns the loop, spawns fresh worker sessions per occurrence, and posts concise outcomes or exception cards back to the owning Thread.

---

## 7. Omniscient Semantic Context Without Fragile Auto-Memory

To eliminate both "which chat did I discuss that in?" and unreliable auto-memory heuristics:

- **Universal semantic + lexical ramp-in:** Every agent assigned to answer a Forum post or execute a task has scoped search access (via [Aperture Search](search.md) and Gateway's PostgreSQL FTS / `pgvector` indexes) across all prior Forum threads, Steering Cards, worker note-artifacts, Internal Working Wiki briefs, and authorized [Session Logging](session-logging.md) history.
- **Strict anti-auto-memory rule:** Aperture explicitly rejects aggressive auto-memory that silently promotes momentary corrections or conversational remarks into permanent hidden rules.
  - **Standing rules and personalization** enter the external **GitHub Knowledge Repo** (the operator's final harness layer and curated *"encyclopedia of user interests and behaviors"*) or the **Core Harness** *only deliberately*—via explicit promotion, approved Steering Card, or PR.
  - **Everything else** (prior posts, working briefs, recent domain terminology—for instance, recognizing that a term like *"island"* currently refers to a software architecture area rather than geography) is strictly **recency-weighted contextual ramp-in**, never silent authority.
- **Idle-capacity Knowledge Distillation:** When `decision.ask` flags a post, Steering Card answer, or worker note as contextually valuable, Gateway enqueues it for a low-priority **Knowledge Distiller** job that runs on spare worker pool capacity. The Distiller updates concise topic briefs in Gateway's **Internal Working Wiki** (local-only Git, diffable and trivially `git revert`-able, continuously indexed for fast ramp-up) and periodically nominates mature, enduring preferences for deliberate promotion into the external GitHub Knowledge Repo.

---

## 8. Anti-Graveyard Sweeps & Operator Dashboard

- **Scheduled Moderator Sweeps:** Periodic `decision.ask`-gated sweeps scan threads where agents already replied to catch unharvested action items before they rot—auto-closing quiet `Discuss` threads after knowledge checks, bundling quiet `Plan` threads into a single periodic Sweep Steering Card, and flagging stalled `Autopilot` items.
- **Prioritized Slow-Chat Inbox (Web Workbench):**
  - **At-a-Glance Health Strip:** Active worker pool (`busy / max`), Agenda counts (`Autopilot` vs. `Plan`), fleet health & squawk indicator, and pending Steering Card badge.
  - **Primary Inbox View:** Prioritized queue of **Steering Cards** to answer sequentially (submitting one advances cleanly to the next and resumes the worker), paired with **Completed Thread Replies** offering 1-click **Mode Toggle**, **Preempt**, **Follow-Up**, and **Resolve/Archive**.
  - **Global Agenda & Routines View:** Unified priority DAG, active Routine schedules/state machines, and linked execution attachments.
  - **Fleet Topology & Live Drill-Down:** Direct link into the existing [Control Plane Observatory](control-plane-and-ui.md) and [Ownership & Topology](ownership-and-topology.md) views whenever raw session inspection or claim settlement is needed.

---

## Non-Goals & Operational Boundaries

- **Not a multi-tenant team forum:** Single-operator system by design; external collaboration enters through external forge/messaging sources as bounded signals and action items.
- **Not an automatic external issue mirror:** External repository trackers never auto-populate the Global Agenda.
- **Zero fifth host daemon & zero LLM inside Gateway Hub:** `decision.ask` and Moderators run on containerized AHP Hosts using existing Vault auth; Gateway Hub stays deterministic.
- **No silent mutations to GitHub repos:** Neither raw operational state nor auto-memory writes directly to the operator's Knowledge or Harness repositories.

## See Also

- [Aperture Gateway: Named Tunnel Hub, Four-Tier Storage & Whole-System Backups](gateway.md)
- [Aperture Service-API-First Control Plane, Web Observatory & Client Surfaces](control-plane-and-ui.md)
- [Aperture Ownership, Claims & Fleet Topology](ownership-and-topology.md)
- [Aperture Search: Stateless Hybrid Search Satellite](search.md)
- [Aperture Session Logging](session-logging.md)
- [Aperture Chronicle](chronicle.md)
