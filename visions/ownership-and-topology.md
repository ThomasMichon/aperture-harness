# Aperture Ownership, Claims & Fleet Topology Vision

Aperture agents dynamically allocate real, stateful infrastructure—Git worktrees, OCI containers, Codespaces, branches, and pull requests—across a multi-machine fleet. Because detaching a Venue removes only tool visibility from an agent session and **never** erases the real-world side effects left behind, Aperture models **ownership and obligations** centrally in `gateway-state` and surfaces the entire **Machine → Container → Session → Venue / Resource** graph in a crisp, at-a-glance **Topology** view.

> **Status:** Vision-first requirements and visual design proposals. Workbench UX and schema surfaces remain intentionally iterative during spike validation; requirements here govern subsequent implementation slices.

---

## 1. Central Ownership & Claim Graph (`gateway-state`)

### Core Principle: Thread Custody ≠ Session Execution Lease ≠ Attachment

| Concept | Meaning | Lifecycle |
|---|---|---|
| **Attachment (Live Tendril)** | An active AHP tool projection (`session/activeClientSet`) connecting a Host Session to a Venue. | Deliberate attach/detach; self-heals via desired-state reconciliation (`venues.renew` + backoff reconnect) while attached. |
| **Execution Lease (Session)** | Short-lived, revocable permission for a specific Worker Session to operate on an attached Venue or task slice. | Ends when the Venue detaches or the Session retires/suspends; never inherited automatically by another session. |
| **Ownership Claim (Thread Custody)** | Durable custody of an allocated resource (worktree, container, Codespace, branch, PR) held centrally by the owning **Thread** (or standalone session when run outside a Thread). | Persists **even after the Venue detaches and the Worker Session retires**. Archiving a Thread or superseding its `executionRevision` never erases open custody; settled only when the resource is verified clean/released, merged/closed, or explicitly transferred. |

### Worktree Settlement, Clean Disposal & Out-of-Worktree Caches

Repo/worktree-only Venues are lightweight and **immediately disposable upon detach** whenever verified clean. When work allocates a Git worktree (via `venues.provision` or an explicit claim), Gateway records durable custody `Thread --owns--> Worktree` alongside the active session's execution lease:

1. **Verified Clean Worktree (`clean` — Losing Nothing Unique):**
   - Verified **after stopping Venue-owned writers** against the exact paths and refs teardown would remove: zero staged, unstaged, or untracked changes; zero in-progress Git operations (`rebase`, `merge`, `cherry-pick`); zero unknown ignored files outside declared disposable paths; and zero local branch tips, detached `HEAD` commits, or stashes stranded by teardown relative to the **intended** upstream or an approved durable recovery ref (accounting cleanly for unfetched tracking refs and squash merges—never treating "the object exists locally" or "PR says merged" alone as proof).
   - Eligible for immediate, automatic teardown upon Venue detach (`git worktree remove` + branch cleanup without pruning shared refs, stashes, or remotes as incidental cleanup).
2. **Dirty, Ahead, or Unverified Worktree (`requires-settlement`):**
   - Has uncommitted edits, unknown ignored/untracked files, in-progress Git operations, unverified/unpushed commits (including exact local commits that would be lost after an upstream squash merge), or unreachable upstream verification.
   - **Preserved safely across Venue detach and Session retirement:** the Venue still detaches and the idle Worker Session may retire cleanly, while Gateway keeps the Thread's custody claim visibly open (`detached · dirty · owned by <thread>`). The next eligible worker (or operator) receives the custody record, reattaches a Venue, commits/pushes/opens a PR or explicitly discards, detaches, and settles the claim.
3. **Out-of-Worktree Reproducible Caches:**
   - Reproducible dependency/build caches live **outside** disposable worktrees under separate disk quotas and eviction policies—scoped by platform, toolchain, and trust boundary, defaulting to verified dependency inputs rather than arbitrary writable build outputs. Unknown files inside directories such as `node_modules` or `target/` are never treated as blindly disposable merely because of directory name.
4. **Explicit Custody Transfer (`claims.transfer`):**
   - Ownership of a dirty worktree, container, or open PR can be transferred atomically between Threads or sessions with an audit trail—never silently orphaned.

### Ephemeral Session Lifecycle: Active, Suspended, and Aggressively Retired

Because durable custody lives on the **Thread** and sanitized session history flows into Gateway's master [Session Logging](session-logging.md) store, Worker Sessions are intentionally cheap and ephemeral (**retire the worker, not the work**):

| Action | Gateway RPC | Resulting State | Live Venues | Transcripts & Thread Custody | Resumable? |
|---|---|---|---|---|---|
| **Stop / Suspend** | `sessions.stop` | `suspended` | Gracefully detached (releasing active runtime adapters; saved Venue descriptors `(repoKey, ref)` or preserved dirty-worktree claim IDs retained so `sessions.resume` can reattach dirty Venues or reconstruct disposed clean Venues) | Preserved on Host `/state`; durable custody remains on the **Thread** in `gateway-state`; **excluded** from immediate terminal idle retirement | **Yes** — via `sessions.resume` |
| **Resume** | `sessions.resume` | `active` | Automatically reattaches preserved Venues or transparently re-provisions clean worktree Venues from saved `(repoKey, ref)` descriptors (or explicit `venueIds`) | Restored live on Host + Venue projections | Already live |
| **Close / Retire** | `sessions.close` | `closed` (terminal) | All Venues deliberately detached | **Execution closes promptly without blocking on Thread custody:** live process exits immediately; durable custody (open PR, preserved dirty worktree, pending Steering Card) stays tracked on the **Thread** for the next eligible worker | **No** — follow-ups route to a fresh session |

- **Aggressive idle retirement at a true quiet boundary (excluding `suspended` sessions):** For **non-suspended** idle sessions, once all Venues are **deliberately detached** (never merely transiently disconnected) and the session reaches a **true quiet boundary** (an AHP idle event with no queued continuation turn), Gateway aggressively closes/retires the idle session so no zombie agent processes sit waiting indefinitely. Intentionally `suspended` sessions remain resumable until explicitly resumed, closed, or expired by an explicit suspension TTL.
- **Reclaim Host `/state` only after log accounting:** Closing execution never waits for search indexing or [Chronicle](chronicle.md) digests. On quiescence, Gateway records the session's terminal source generation and position and retains protected Host `/state` only until that boundary is covered by a durable sanitized batch (that survives the cleanup being attempted), Gateway receipt, or explicit policy omission—reporting any unrecoverable gap if retention expires during prolonged disconnect.
- **Fast fresh-session ramp-in:** A concise, durable **Thread handback** (decisions, pending work, custody pointers, and artifact references) lets the next worker take over cleanly, enriched by semantic search and distilled Working Wiki briefs without making search indexing a fragile handoff prerequisite.
- **Friendly Aperture Codenames & 1-Click ID Copy:** Newly instantiated sessions and provisioned worktrees receive public-safe Aperture-themed codenames (`<adjective>-<noun>-<4-digits>`, such as `cobalt-portal-7804`) alongside exact IDs, with 1-click Copy pills across the Workbench and Topology views.
- **Stateless Client UX & View-Never-Mutates:** Clicking or viewing any session, tab, or Topology node must **never** mutate server state (for example, viewing a `suspended` or `closed` session never silently resumes or reattaches it). Client UI state—selected view/session and unsent live-edited prompt drafts—is cached locally across `F5` refreshes (strictly excluding auth tokens).
- **Continuity Across Version Updates:** When Switchframe upgrades or restarts the Gateway, AHP Host, or Worktree Allocator, active sessions are automatically rehydrated from durable Host `/state` and active Venue attachments are automatically reconciled back to `connected` without operator intervention.

### Central Graph Entities & Edges

- **Nodes:**
  - **Machines** (highest-level grouping: workstations, DevBoxes, Linux CDEs) and an explicit **Cloud / External** boundary for **Codespaces**, remote SaaS, and GitHub PRs.
  - **Threads (Durable Custody Owners)** surfaced independently of active worker sessions so dirty worktrees, provisioned compute, and open PRs keep an explicit visible owner even after ephemeral sessions retire.
  - **Containers** nested inside their hosting Machine (e.g., `aperture-gateway`, `aperture-ahp-host`, sidecar/service containers).
  - **Agent Sessions** nested inside their owning AHP Host Container (or legacy Bridge), linked to the Thread they currently serve.
  - **Venues & Resources** nested inside their Machine or Cloud boundary:
    - Dynamic Git worktrees (color-coded by repo family, annotated with branch & clean/dirty settlement status)
    - Bare-machine Venues (`~/`, singleton repo checkouts)
    - Containerized Venues & supporting service sidecars
    - External **Codespaces** and open **Pull Requests**
- **Edges ("Tendrils"):**
  - **Solid glowing tendril (`connected`):** Live attached AHP Venue with healthy heartbeat (Session → Venue).
  - **Dashed amber tendril (`reconnecting` / `degraded`):** Desired-state attachment actively reconciling after a transport drop.
  - **Dotted/muted ownership tether (`owned-detached`):** Durable Thread custody over a detached resource still carrying an unsettled ownership claim (Thread → dirty worktree or open PR, visible with zero active sessions).

---

## 2. Visual Design Proposals for the Fleet Topology View

All three designs share a single visual grammar:
- **Subtle deterministic color coding:** Each repository family (or session when toggled) receives a muted accent hue so cross-machine connections read instantly without visual noise.
- **Hover / click focus isolation:** Hovering any Session, Machine, or Repo illuminates its connected tendrils and owned resources while softly dimming unrelated nodes—preventing "line spaghetti" at scale.
- **Zero-prompt localhost UX:** The Workbench binds to the user's authenticated local Gateway connector over same-origin `127.0.0.1` (protected by `Host`/`Origin`/CSRF/CSP `frame-ancestors 'none'`, never requiring a manual bearer-token prompt on refresh).

### Design A — Spatial Machine Swimlanes + Curved SVG Tendrils (Architecture Map)

Machines appear as spacious outer frames; Containers and Bare-Machine Venues nest cleanly inside each Machine; Codespaces & PRs occupy a distinct dashed **Cloud / External** lane on the far right. Curved cubic-Bezier SVG tendrils arc between Sessions and their Venues/Resources.

```text
+-----------------------------------+      +------------------------------------+      + - - - - - - - - - - - - +
|  MACHINE: linux-cde-2             |      |  MACHINE: workstation-1            |      |  CLOUD / EXTERNAL       |
|  +-----------------------------+  |      |  +------------------------------+  |      |                         |
|  | CONTAINER: ahp-host         |  |      |  | WORKTREES (.aperture-wt)     |  |      |  [Codespace: dev-env-1] |
|  |  (*) Session A (repo-1) ========+========> [repo-1 · feat/auth · clean] |  |      |       ^                 |
|  |  (*) Session B (repo-2) ----+--+--+   |  | [repo-2 · fix/ui · DIRTY!]   |  |      |       | (solid tendril) |
|  +-----------------------------+  |  |   |  +------------------------------+  |      |       |                 |
|  +-----------------------------+  |  +------> [repo-2 · fix/ui · DIRTY!] <----+------+-------+                 |
|  | CONTAINER: aperture-gateway |  |      |  +------------------------------+  |      |  [PR: org/repo-2#418]   |
|  +-----------------------------+  |      |  | BARE-MACHINE VENUES          |  |      |   (dotted claim tether) |
|                                   |      |  | [~/ home · static]           |  |      + - - - - - - - - - - - - +
+-----------------------------------+      +------------------------------------+
  Legend:  ==== solid = live connected   ---- dashed = reconnecting   .... dotted = detached but owned (unsettled)
```

- **Strengths:** Immediate spatial intuition ("what runs where, which containers live on which box, what sits outside in Codespaces").
- **Best for:** Small-to-medium fleets (2–8 machines, 1–15 active sessions).

### Design B — Split Machine Tree + Center Tendril Rail (High-Density Matrix)

Splits compute hosts on the **left** (collapsible `Machine → Container → Session` tree) and workspaces/resources on the **right** (collapsible `Machine / Cloud → Bare Venues / Worktrees / Codespaces` tree), joined through a dedicated **center SVG tendril gutter**.

```text
  HOST COMPUTE (Machines -> Containers -> Sessions)        TENDRILS         VENUES & OWNED RESOURCES
  ------------------------------------------------     ----------------     ---------------------------------------
  v [Machine] linux-cde-2                                                   v [Machine] workstation-1
    v [Container] ahp-host                                                    [wt] repo-1 (feat/auth) [clean]
      (*) Session A: Auth refactor   ● connected       ================>      [wt] repo-2 (fix/ui)    [DIRTY · owned]
      (*) Session B: UI polish       ● connected       =======+========>      [dir] ~/ (bare home)    [static]
                                                              |             v [Cloud / External]
  v [Machine] devbox-win-2                                    +-------->      [codespace] odsp-web-cs-4
    v [Container] ahp-host-win                                                [PR] org/repo-2#418     [open · owned]
      (*) Session C: Standby         ○ idle            ················>      [wt] repo-1 (old-spike) [DIRTY · detached]
```

- **Strengths:** Zero overlapping boxes, crisp vertical alignment, effortless scanning of 20–50+ sessions and dirty-worktree obligations, trivial keyboard navigation.
- **Best for:** Power-user daily driver view and high-density fleet supervision.

### Design C — Session-Centric Focus Orbit (Inspector Overlay)

Clicking any Session (or Machine) zooms into a clean 3-column focus diagram: **Host Lineage** on the left (`Machine → Container → Session`), **Live Attached Venues** on the right (solid tendrils with health + tool counts + `Detach`), and **Detached-but-Owned Obligations** directly below (amber cards with `Reattach to Settle` / `Release Clean` actions)—with a single toggle back to Design A or B.

```text
                                 +--------------------------------+
  [Machine: linux-cde-2]         |  LIVE ATTACHED VENUES          |
     └─ [Container: ahp-host]    |   ====> repo-1 (worktree) [●]  |
           └─ (★) Session A  ----+   ====> repo-2 (worktree) [●]  |
                  |              |   ====> ~/ (bare-machine) [●]  |
                  |              +--------------------------------+
                  v  (detached ownership claims)
         +----------------------------------------+
         |  UNSETTLED OBLIGATIONS (1)             |
         |  [!] repo-3 · feat/spike · 3 modified  |
         |      [Reattach to Settle]  [Inspect]   |
         +----------------------------------------+
```

- **Strengths:** Makes the ownership/settlement contract actionable right next to the chat session without leaving the workspace.

### Recommended Evolution Path

Adopt **Design B (Split Machine Tree + Center Tendril Rail)** as the default **Topology** tab (scales cleanly and shows every machine, container, Thread owner, active session, bare venue, Codespace, and ownership tether without layout collisions), paired with **Design C's inline Obligation Drawer** on both **Forum Threads** (so unsettled dirty worktrees and open PRs remain actionable after ephemeral sessions retire) and active chat sessions—and optionally offer **Design A** as a toggleable spatial canvas once the central claim API (`claims.list`, `claims.release`, `claims.transfer`, dirty/ahead Git probe) lands in `gateway-control/1`.
