# Phase 9 — Slow Chat Forum, Steering Cards, Global Agenda & Automated Routines

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [Slow Chat: Forum, Steering Cards, Global Agenda & Routines](../../visions/forum-and-agenda.md) · [Control Plane & UI](../../visions/control-plane-and-ui.md) · [Search](../../visions/search.md)

## Current Status

- **Shipped:** Gateway-served Web Workbench (`/ui/`), live AHP WebSocket chat pane, schema-derived `gateway mcp`, and stateless hybrid BM25 + semantic Search satellite.
- **Next:** Build the single-operator Slow Chat control plane on top of Phases 6–8, delivering lean autonomous v1 first and deferring optional enhancements cleanly.

---

## Deliverable Slices

### 9.1 — Forum Threads, Execution Contracts, Modes & Steering Cards (v1 Core)
- Add unified **Thread** records, typed inputs (`reply`, `steer`, `approval`, `external evidence`), versioned execution contracts (`executionRevision`, `artifactRevision`), and Thread execution modes (`Discuss`, `Plan`, `Autopilot`) to Gateway's Tier 1 store and `gateway-control/1` / `gateway mcp`.
- Implement source-side sanitized **Execution Attachments** stored in Tier 2 Object Store (honoring Session Logging content exclusions) and quiet-until-ready status chips.
- Implement first-class **Steering Cards** (`forum_emit_steering_card`) supporting both worker-blocking cards (bound to `executionRevision` + `artifactRevision`, suspending the worker via `sessions.stop` and queueing resume through the bounded scheduler) and standalone cards (bound to `proposalRevision` for sweeps, Routine graduation, and Knowledge promotion).

Forum mutations accept an optional `idempotencyKey`, scoped to the calling principal and operation. Retry with the same key and request to recover the original mutation. If a steer or downgrade reports pending quiescence, the old worker is still bound; retry the request to confirm suspension. A repeated worker-blocking emission without a key retries suspension for the existing pending card. Approvals, attachments, and verification require both the execution and artifact revisions. New contracts require active or idle worker Sessions and do not clear outstanding custody.

To page Thread history, pass `nextCursors` from `forum.threads.get` as `historyCursors` in the next call. A `null` cursor skips that completed history. History includes attachment references, not their contents. The Thread owner or an admin can use `forum.threads.getAttachment` to read the sanitized content from Tier 2 or the Forum snapshot if Tier 2 is unavailable.

The Hub persists accepted worker resume requests in its Forum store for the scheduler. An answer is not applied until its handoff succeeds. Standalone actions require a registered Gateway handler that reads current proposal and target revisions and commits against those revisions, using the card ID to deduplicate retries. If the Forum schema is incompatible, the Hub keeps its other operations available and reports the Forum error in diagnostics.

If the Session or Host changes after worker suspension, re-emit the pending card to confirm suspension again before answering it. If a new artifact invalidates a pending card, answer handoff, or queued resume, Gateway parks the Thread and attempts to stop the old Session. If the Host cannot confirm suspension, retry the attachment with the same key or request the same mode. The Thread becomes runnable once Gateway confirms suspension.

Worker-blocking card emissions must include `sessionId`, `expectedExecutionRevision`, and `expectedArtifactRevision`. Standalone answers apply only if the entire set of target revisions still matches Gateway state.

`forum.steeringCards.list` returns `{ cards, nextCursor }`. Keep the same filters and pass `nextCursor` as `cursor` for the next page. An unanswered card or a pending handoff keeps the Thread awaiting operator action.

Superseding a worker revision retires its pending card handoffs without erasing their answers. A stale standalone answer stays in history but no longer keeps the Thread awaiting operator action.

Steer, admission, and verification leave the Thread awaiting operator action if a card or answer handoff is still outstanding. Before suspending or resuming a Session, the Host checks the command against the current Gateway writer and Session revision.

Plan contracts are read-only. The current Host cannot enforce read-only permissions on an active Session, so Gateway admits Plan contracts without a worker and rejects writable Venue policies. A worker fenced by a downgrade or superseding revision cannot resume with the old grant, even after its Session is no longer active on the Thread. Use a fresh Session for a new Autopilot execution.

Downgrading queued Autopilot work to Plan parks it even when no worker is bound. Admit a new read-only Plan contract before the Thread can queue again.

Verification settles custody only after the worker is quiescent and claims are reconciled with an explicit zero count. If the count is unknown or the worker remains bound, the Thread reports a verified deliverable with unresolved custody.

### 9.2 — Deterministic Gateway Scheduler, Global Agenda DAG & Budget Governance
- Implement Gateway's deterministic Global Agenda DAG scheduler over admitted Thread execution contracts: explicit `dependsOn` edges, parent child-success predicates, Venue exclusivity locks, WIP backpressure caps, eligibility-checked **Preempt**, and soft affinity + trusted-provenance `excludeAuthor` separation of duties.
- Implement pre-dispatch spend reservations across `(threadLineage, routine, fleet)` (covering routing, retries, and child threads), separate non-LLM caps, provider outage circuit breakers, and quota-pressure load shedding.
- Ensure external forge issues stay external until explicitly admitted into a Thread.

For `excludeAuthor` work, an administrator records verified `agendaProvenance`
on the authoring session (`lineageId`, `threadId`, and current `prHeadSha`) and
records `lineageId` on reviewer sessions through `sessions.updateStatus`.
Record the reviewer's `agentPrincipal`. Review completion must authenticate
as that principal, which must differ from the author's principal and session
owner. The operator account that owns both sessions cannot submit the review. Admit
the review with `authorSessionId` and offer worker session IDs to dispatch.
The authenticated reviewer submits the `assignmentId`, `reviewerSessionId`,
and reviewed `prHeadSha` to complete the review. If the completion response
is lost, the same reviewer can resend that evidence after the session closes.
If the head changes before verification, cancel the stale assignment and
admit a new review.

For other assignments, send both `assignmentId` and `workerId` when reporting
completion. An operator can set `operatorOverride: true` to cancel, supersede,
or park an item without those IDs. Before releasing the Agenda Venue locks,
the Gateway detaches the completed worker's Venues and confirms the Host
closed the session. New work needs a fresh session; preempted work resumes
in its original session.

To admit work, supply exactly one stable `itemId` or `idempotencyKey`, and use
the same value on retries. Admit the execution contract in Forum first.
Agenda checks the Forum mode and execution revision again before dispatch.
It waits for the prerequisite Threads to verify their current contracts and
enforces the admitted Forum budget and child-success predicate. A zero-dollar
contract can run zero-cost non-model work only.
Dispatch binds the selected session to that same Forum revision, so Forum
mode changes and Steering Cards can suspend the worker. A worker waiting on
a Steering Card does not resume until Forum applies the answer for its
current execution and artifact revisions.
Once the Host confirms retirement, Agenda clears the matching Forum worker
but keeps the historical binding. The Thread can then admit a new contract.
Plan work stays queued until the Host can enforce read-only access.
For `agenda.dispatchNext`, send a fresh
`idempotencyKey` for each new dispatch and reuse it with the same worker list
on retries. If a Hub loses the resume acknowledgement, its successor waits
for the Host to confirm suspension before allowing a new attempt. The original
budget reservation stays in place; use a new dispatch key once suspension is
confirmed. Gateway records the assignment before binding the worker to it.
If binding is interrupted, retry the same dispatch key; Gateway can finish
that binding without creating another assignment. A parent does not reserve spend, a worker, or Venue
locks until its child-success predicate is met. Set `requiresLlm: false` for
work that can run during a model-provider outage; by default, zero-cost work
is treated as non-LLM work.

Resume preempted Agenda work through the scheduler, not `sessions.resume`.
Stop running Agenda work through preemption or Agenda completion, not
`sessions.stop`. Dispatch requires a worker whose Host control service is
connected. If the Hub loses a suspension acknowledgement, its successor
confirms suspension with the Host before releasing the worker's Venue locks.
Use `agenda.complete` rather than `sessions.close` for a live assignment.
To verify Forum work, pass the `artifactRevision` you evaluated. If the
artifact changes before retirement finishes, evaluate the new revision before
retrying verification.
During a rollout, the scheduler keeps the suspended item's reservation and
checks eligibility before the worker resumes.
The Web Workbench uses Agenda for Stop, Resume, and Close on assigned sessions.
Stop pauses the assignment without settling its reservation. Resume checks
current eligibility and reacquires the Venue locks. Close cancels the assignment.
If retirement stops a worker but a dirty claim blocks closure, send
`recoverForSettlement: true` to `sessions.resume` to settle the claim. This
requires the original assignment to still hold its slot and Venue locks.
Deadline retirement waits while that recovery is active and claims still
need settlement.

Only `outcome: "confirmed"` can refund unused spend. Other outcomes retain at
least the reservation, including any known spend above it.
Model routing for a Thread uses the lineage and routine in its admitted Agenda
work, or the Thread ID as the lineage when there is no admission. Only routing
without a Thread uses the shared `gateway-router` lineage.
Routing also counts toward the current Forum execution budget, even before
Agenda admits its first item. A zero-dollar Forum contract blocks model routing.

An authenticated administrator or monitoring client can report provider
outages with `agenda.provider.reportHealth` and quota pressure with
`agenda.quota.setPressure`. After the provider cooldown, call
`agenda.provider.claimProbe` to reserve a single recovery probe. Run the probe
outside the Hub and report the result with its `probeId` before it expires.
The circuit stays open until an observer confirms recovery.
Model-bound `router.route` calls reserve the default model estimate of $1
through Agenda when that store is configured. Without exact provider usage,
Agenda keeps the estimate. Deterministic routing does not reserve spend.
Scheduled Moderator sweeps cannot use reserved operator headroom. Moderator
sweeps and Knowledge Distillation use the higher of the Agenda and external
quota-pressure levels.

### 9.3 — Stateless `decision.ask` Router, Sharded Moderators & Knowledge Distillation
- Deploy the stateless Copilot SDK **`decision.ask` Router** on an AHP Host container (invoked strictly for natural-language ambiguity; zero deterministic state or budget decisions routed through LLM).
- Deploy sharded/rolling domain **Moderators** as Agenda proposers (with Gateway remaining sole transactional commit and dispatch authority) plus scheduled anti-graveyard sweeps (`Discuss` auto-archive after knowledge check, batched `Plan` Sweep Steering Cards, stalled `Autopilot` surfacing).
- Wire low-priority idle-capacity **Knowledge Distiller** jobs updating Gateway's Tier 3 Internal Working Wiki (indexed by Aperture Search for recency-weighted contextual ramp-in—strictly rejecting silent auto-memory—and nominating mature rules for deliberate promotion to the external GitHub Knowledge Repo via Steering Card).

On builds without a Forum/Agenda transaction backend, `moderator.propose` returns `unsupported-mutation` instead of queuing a task. A configured backend must validate the target and check `expectedRevision` in the same transaction as the change.

The bundled Host uses its Vault-authenticated Copilot SDK's stateless decision API. It does not create a chat session. If the installed SDK lacks that API, routing returns `decision-unavailable`. Gateway persists promotion nominations by default; operators can list them with `distiller.listNominations`. A nomination does not write to the external Knowledge Repo.

The writable Gateway scans for quiet or stalled threads at startup and then hourly when a thread backend is available. Operators can read the latest saved Plan sweep card with `moderator.getPlanSweepCard`. At elevated or critical quota pressure, both scheduled and manual sweeps defer knowledge checks but still report stalled `Autopilot` threads. The sweep archives a valuable `Discuss` thread only after Gateway saves its distillation job. A successor Gateway reads saved jobs and processes them when there is spare capacity. An RPC caller can ask Gateway to apply stricter quota pressure but cannot override its current level.

Send `candidateThreadIds` with a `triage-overlap` request so the Host can identify a duplicate. For `knowledge-gate`, the Host selects a shared topic key from the existing topics and a suggested key. The Working Wiki retains the source threads used to decide when a topic is ready for promotion review.

### 9.4 — Automated Routines, 4-State Evaluators & Prioritized Slow-Chat Inbox UI
- Implement Gateway-owned **Automated Routines** (typed state machines, stable logical occurrence IDs, idempotency, fresh AHP session per occurrence, graceful Forum-to-Routine graduation) and deterministic **four-state programmatic evaluators** (`pass`, `fail`, `not-yet`, `cannot-verify`) executing strictly on new evidence.
- Add **Forum Lenses** (`Operator Inbox`, `Automated / Routines`, `Global Agenda`, `Fleet Topology`) to the Web Workbench with a cheap paginated Inbox projection (measured local p95 latency target at stated fleet load, consistent snapshot reload on cursor gap, zero runtime dependency on Grafana/telemetry) and sequential Steering Card triage.

---

## Deferred Past Autonomous v1 (Explicitly Gated on Proven Need)

- `pgvector` semantic indexing inside Tier 1 (v1 uses Tier 1 FTS + Aperture Search satellite), separate S3 object-store container, always-on WAL PITR / automated HA failover, Effort-lead child-thread proposal delegation, and immutable pre-task context-seed pools (revisited only if benchmarks beat fresh-session + prompt-cache after invalidation overhead).

---

## Exit & Verification Gates

- Unit and containerized tests cover revision invalidation & writer stop on mode downgrade, stale Steering Card rejection, 4-state evaluator non-looping guarantees, lineage budget non-oversubscription under concurrent dispatch, `excludeAuthor` provenance enforcement, and paginated Inbox snapshot reload—all within PR CI (≤ 5 min) and zero-flake SLAs.
