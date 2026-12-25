# Aperture Ownership, Claims & Fleet Topology Vision

Aperture agents dynamically allocate real, stateful infrastructure—Git worktrees, OCI containers, Codespaces, branches, and pull requests—across a multi-machine fleet. Because detaching a Venue removes only tool visibility from an agent session and **never** erases the real-world side effects left behind, Aperture models **ownership and obligations** centrally in `gateway-state` and surfaces the entire **Machine → Container → Session → Venue / Resource** graph in a crisp, at-a-glance **Topology** view.

> **Status:** Vision-first requirements and visual design proposals. Workbench UX and schema surfaces remain intentionally iterative during spike validation; requirements here govern subsequent implementation slices.

---

## 1. Central Ownership & Claim Graph (`gateway-state`)

### Core Principle: Attachment ≠ Ownership

| Concept | Meaning | Lifecycle |
|---|---|---|
| **Attachment (Live Tendril)** | An active AHP tool projection (`session/activeClientSet`) connecting a Host Session to a Venue. | Deliberate attach/detach; self-heals via desired-state reconciliation (`venues.renew` + backoff reconnect) while attached. |
| **Ownership Claim (Obligation)** | Durable custody of an allocated resource (worktree, container, Codespace, branch, PR) created for or claimed by a Session. | Persists **even after the Venue detaches**. Settled only when the resource is cleanly released, merged/closed, or explicitly transferred. |

### Worktree Settlement Rules

When an agent session allocates a Git worktree (via `venues.provision` or an explicit claim), Gateway records an ownership edge `Session --owns--> Worktree`:

1. **Unmodified / Clean Worktree (`clean`):**
   - Zero uncommitted changes (`git status --porcelain` empty) and zero unpushed commits beyond its base ref.
   - Eligible for automatic, zero-friction teardown (`git worktree remove` + branch cleanup) when the session closes or releases its claim (`claims.release`).
2. **Modified / Dirty or Ahead Worktree (`requires-settlement`):**
   - Has uncommitted edits, untracked files, or unpushed/unmerged commits.
   - **Blocks** silent worktree deletion and blocks marking the owning session finalized/closed-clean.
   - If the agent already detached the Venue, the ownership claim remains visibly open (`detached · dirty · owned by <session>`). To close out cleanly, the agent (or operator) must **reattach the Venue → commit/push/open PR or explicitly discard → detach → release claim**.
3. **Explicit Custody Transfer (`claims.transfer`):**
   - During handoff or operator intervention, ownership of a dirty worktree, container, or open PR can be transferred atomically to another session with an audit trail—never silently orphaned.

### Session Lifecycle: Active, Stopped (Suspended), Resumed, and Closed

Because sessions hold both durable transcripts (on the AHP Host) and durable resource ownership claims (in `gateway-state`), Aperture separates **pausing execution** from **ending a session**:

| Action | Gateway RPC | Resulting State | Live Venues | Transcripts & Claims | Resumable? |
|---|---|---|---|---|---|
| **Stop / Suspend** | `sessions.stop` | `suspended` | Gracefully detached (releasing active runtime adapters; previously attached Venue IDs saved for one-click restore) | **Preserved** on Host `/state` and in `gateway-state` | **Yes** — via `sessions.resume` |
| **Resume** | `sessions.resume` | `active` | Automatically reattached from saved Venue list (or explicit `venueIds`) | Restored live on Host + Venue projections | Already live |
| **Close / Finalize** | `sessions.close` | `closed` (terminal) | Detached cleanly | **Gated on settled claims:** refuses if any claim is `dirty`/`ahead`/`requires-settlement` unless explicitly forced with a reason; releases clean claims | **No** — archived read-only |

- **When is a session "over"?** A session is over **only** when explicitly closed (`sessions.close`) with all ownership claims settled (or transferred via `claims.transfer`). Stopping a running agent (`sessions.stop`) suspends it safely without destroying work or losing resume capability.
- **Friendly Aperture Codenames & 1-Click ID Copy:** Newly instantiated sessions and provisioned worktrees receive public-safe Aperture-themed codenames (`<adjective>-<noun>-<4-digits>`, such as `cobalt-portal-7804`) alongside exact IDs, with 1-click Copy pills across the Workbench and Topology views.
- **Stateless Client UX & View-Never-Mutates:** Clicking or viewing any session, tab, or Topology node must **never** mutate server state (for example, viewing a `suspended` or `closed` session never silently resumes or reattaches it). Client UI state—selected view/session and unsent live-edited prompt drafts—is cached locally across `F5` refreshes (strictly excluding auth tokens).
- **Continuity Across Version Updates:** When Switchframe upgrades or restarts the Gateway, AHP Host, or Worktree Allocator, active sessions are automatically rehydrated from durable Host `/state` and active Venue attachments are automatically reconciled back to `connected` without operator intervention.

### Central Graph Entities & Edges

- **Nodes:**
  - **Machines** (highest-level grouping: workstations, DevBoxes, Linux CDEs) and an explicit **Cloud / External** boundary for **Codespaces**, remote SaaS, and GitHub PRs.
  - **Containers** nested inside their hosting Machine (e.g., `aperture-gateway`, `aperture-ahp-host`, sidecar/service containers).
  - **Agent Sessions** nested inside their owning AHP Host Container (or legacy Bridge).
  - **Venues & Resources** nested inside their Machine or Cloud boundary:
    - Dynamic Git worktrees (color-coded by repo family, annotated with branch & clean/dirty settlement status)
    - Bare-machine Venues (`~/`, singleton repo checkouts)
    - Containerized Venues & supporting service sidecars
    - External **Codespaces** and open **Pull Requests**
- **Edges ("Tendrils"):**
  - **Solid glowing tendril (`connected`):** Live attached AHP Venue with healthy heartbeat.
  - **Dashed amber tendril (`reconnecting` / `degraded`):** Desired-state attachment actively reconciling after a transport drop.
  - **Dotted/muted ownership tether (`owned-detached`):** Detached resource still carrying an unsettled ownership claim (e.g., dirty worktree or open PR requiring close-out).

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

Adopt **Design B (Split Machine Tree + Center Tendril Rail)** as the default **Topology** tab (scales cleanly and shows every machine, container, bare venue, Codespace, and ownership tether without layout collisions), paired with **Design C's inline Obligation Drawer** on each active chat session—and optionally offer **Design A** as a toggleable spatial canvas once the central claim API (`claims.list`, `claims.release`, `claims.transfer`, dirty/ahead Git probe) lands in `gateway-control/1`.
