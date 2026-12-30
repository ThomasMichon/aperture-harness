# Aperture Multi-Forge Repositories, Working Sets & PRs-as-Conversations

An Aperture agent session can attach on demand to **any** Git repository across **Azure DevOps (ADO)**, **GitHub** (personal, Enterprise Managed Users / EMU with SAML, or GitHub Enterprise Server / GHE), and self-hosted **Gitea / Forgejo**—maintaining a compact **working-set short-list** of frequent, favorite, and project-related repositories while managing every pull request through a **centralized PRs-as-conversations state manager and forge normalizer** instead of per-forge CLI workarounds.

> **Status:** Vision seed designed to guide iterative architecture and delivery by Aperture agent teams across `gateway-state`, `gateway-control/1`, Aperture Vault, Venue Allocators, and the Web Workbench.

---

## 1. Preserving the Repository Normalization Substrate

Heterogeneous engineering fleets span multiple forges, identity providers, clone topologies, and review policies. Aperture preserves a single **repository normalization layer** as the substrate beneath every agent, Venue, and UI surface so higher-level workflows never branch on forge-specific URL grammars, CLI flags, or ambient auth state.

### Canonical Repository Descriptor

Every repository—whether pre-declared in a project or resolved ad hoc from an operator prompt—normalizes to one canonical shape stored in `gateway-state` (carrying `schemaVersion` and preserving unknown fields per `visions/README.md`):

| Field | Semantics |
|---|---|
| `repoKey` | Deterministic canonical key: `<forge>:<instance>/<namespace>/<repo>`, where `<instance>` encodes normalized `host[:port][/basePath]` (for example `github:github.com/example-org/app`, `ado:dev.azure.com/example-org/example-proj/web`, `gitea:gitea.example.net:3000/git/team/service`) so distinct self-hosted instances on different ports or sub-paths never collide. |
| `forgeKind` | Explicit adapter family: `github` (personal, EMU, GHE), `ado`, or `gitea` (Gitea / Forgejo). |
| `instance` | Normalized forge instance identity (`host[:port][/basePath]`, omitting only the scheme's default port—such as `443` for `https:` or `22` for `ssh:`—and retaining all non-default ports; never inferred ambiguously from bare `owner/repo` when multiple instances exist). |
| `cloneUrl` | Canonical HTTPS or SSH clone URL with zero embedded credentials. |
| `defaultBranch` | Authoritative integration branch (for example `main` or `dev`). |
| `accountBinding` | Explicit **Aperture Vault** credential binding resolved via deterministic precedence (`repoKey` > `<forge>:<instance>/<owner>/*` > `<forge>:<instance>` > default), keeping long-lived reusable secrets confined host-side while projecting short-lived, scope-bound credentials over authenticated Gateway streams to containerized forge adapters and worktree operations (`visions/vault.md`). |
| `locus` & `delegate` | Where work runs (`worktree-root`, `singleton-repo`, `static-dir`, `container-template`, `codespace`) and whether an external venue owns mutations. |
| `prProfile` | Normalized review, merge-strategy, required-check, attribution, and self-merge/consent policy derived from layered config and live forge policy inspection. |

Blueprint source lookup and the Forge registry use the same repository identity. Normalization removes a clone suffix only from GitHub and Gitea remotes. Azure DevOps remotes, canonical keys, and descriptors preserve `.git` as part of the repository name.
Only fleet-wide administrators can register repositories or change their visibility, Vault binding, or merge policy.

### Zero Ambient Auth Switching

Global CLI account switches (`gh auth switch`, ambient PAT env vars, or cross-account SSH key collisions) break concurrent multi-repo sessions. Every Git and forge API call resolves its scoped, short-lived credential strictly per `repoKey` through **Aperture Vault** (`visions/vault.md`), isolating GitHub personal, GitHub EMU/SAML, GHE, ADO, and Gitea identities even when one session attaches repositories from multiple forges simultaneously.

---

## 2. Blueprint-Authorized Attachment, On-Demand Onboarding & Working Sets

Requiring operators to hand-register every repository's boilerplate slows down work; conversely, letting agents silently expand tracked repository scope or scan hundreds of repos every turn creates sprawl and unintended mutations. Aperture separates **source authorization** from **fast on-demand resolution**:

### Tier 1 — Blueprint-Authorized Commissioning vs. Explicit Scope Expansion

1. **Declared Blueprint repositories (one-call commissioning):** Repositories already declared in the operator's Knowledge Repo Blueprint ([Gantry](gantry.md)) carry an approved `repoKey`, Vault `accountBinding`, and role (`primary`, `library`, `harness`, `reference`, `managed-worktree`, or `isolated-container`). Any agent can commission a Venue for a declared repository in **one tool call** (`repos.resolve` / `venues.provision`), returning a resumable operation if compute is still converging.
2. **Undeclared repositories (explicit scope expansion):** Forge normalization scaffolding across GitHub, ADO, and Gitea makes wiring a new repository lightweight, **but a recognized forge URL, available Vault credential, or Working Set entry is never automatic authority to expand tracked repository scope**. When asked to work in an undeclared repository, the agent normalizes its canonical `repoKey` and obtains one explicit operator decision approving the repository's account binding and role—recording the Blueprint amendment and reconciling Gateway—before provisioning writable Venues.
3. **Clean on-demand anchor & isolated worktree:** Once authorized, if the anchor clone does not yet exist on the selected machine's configured source root, the allocator performs a clean, credential-scoped bare/anchor clone on demand, creates an isolated Aperture-codenamed Git worktree (`visions/ownership-and-topology.md`), launches its zero-inference Venue adapter, and attaches its prefixed tools (`<prefix>_*`) to the session.

### Tier 2 — Dynamic "Short-List" Working Set (Frequent, Favorite & Project-Scoped)

Gateway maintains a compact, fast-access **Working Set** (`workingSet` / `projects` in `gateway-state`, layered cleanly over Switchframe's 4-layer config):

- **Favorites (`pinned`):** Operator-pinned repositories that stay immediately available in the Web Workbench picker, CLI completion, and agent discovery regardless of recency.
- **Frequent / Recent (`recencyScore`):** Automatically promoted based on active attachments, commits, and PR activity across sessions—decaying cleanly so stale repos fall back to the on-demand long tail without manual pruning.
- **Projects & Directional Related-Repo Graphs:** Named **Projects** group related repositories across forges (for example, a product repository on ADO, a control harness on GitHub, and a deployment mirror on Gitea) with explicit directional roles (`primary`, `library`, `harness`, `reference`), locus metadata, cross-repo sequencing rules, and short narrative docs—bringing `related repo` and `projects` topology natively into `gateway-control/1`.

---

## 3. Centralized State Manager & Normalizer for PRs-as-Conversations

Managing pull requests directly through raw per-forge tools (`gh`, `az repos pr`, Gitea REST) forces every agent to re-implement pagination, thread matching, policy interpretation, rate-limit backoff, and polling loops—and makes multi-agent handoffs brittle.

Aperture models **Pull Requests as first-class normalized conversations** managed centrally by Gateway (`gateway-state` + stateless Forge Adapter satellites behind `gateway-control/1`):

### Core Principle: One Conversation Schema Across Every Forge

| Normalized Concept | GitHub (Personal / EMU / GHE) | Azure DevOps (ADO) | Gitea / Forgejo |
|---|---|---|---|
| **Canonical ID (`prId`)** | `github:<instance>:<owner>/<repo>#<n>` | `ado:<instance>:<org>/<proj>/<repo>#<n>` | `gitea:<instance>:<owner>/<repo>#<n>` |
| **Conversation Stream** | PR issue comments + review summaries + inline diff review threads | PR discussion threads + file/line comment threads | Issue comments + pull review inline comments |
| **Thread Resolution** | GraphQL thread `isResolved` | Thread `status` (`active`, `fixed`, `wontFix`, `closed`, `pending`) | Review/comment resolved status (or normalized fallback) |
| **Verdicts & Gates** | Branch protection / rulesets, required status checks, `reviewDecision` | Branch policies, required reviewers, build validation, work-item links | Branch protection, required approvals, commit statuses |
| **Merge Execution** | Squash / merge / rebase via REST/GraphQL | Complete PR with completion options & auto-complete | Merge API with configured style |

### Unified `prs.*` Control Plane Operations (`gateway-control/1`, MCP, CLI & Web UI)

Every agent, MCP tool, CLI command, and Web Workbench view speaks one forge-agnostic API:

- **`prs.open` / `prs.update`:** Create or revise a PR from an owned worktree branch, automatically applying canonical AI-attribution and sanitization checks, linking the PR into `gateway-state`, and recording a durable `pr` ownership claim (`visions/ownership-and-topology.md`) bound to the owning **Thread** (surviving ephemeral Worker Session retirement). New agent creates require verified worktree custody for the exact repository and source branch. Fleet administrators can explicitly open a PR on a manually managed branch that no other Thread claims. Generic claim upserts and releases cannot change Forge-managed claims. Even forced session closure leaves an open PR claim intact. An incomplete update response must not replace the recorded revision or its checks, even when it reports a terminal state.
- **`prs.list` / `prs.get`:** Read normalized PR snapshots (metadata, head/base SHA, mergeability, required check rollup, normalized review verdicts, unresolved thread count, and owning Thread/claim) without redundant forge API calls. Malformed reviewer lists or votes must not replace the last valid review state.
- **`prs.threads` / `prs.reply` / `prs.resolve`:** Read and participate in inline and top-level review conversations uniformly—distinguishing human/maintainer feedback from automated review bots, preserving exact file/line anchors, and supporting deterministic thread resolution. Native resolution must confirm both the requested thread and its new state.
- **`prs.review`:** Submit structured review verdicts (`approve`, `comment`, `request-changes`) with inline comments (enforcing no self-approval and target-repo review gates).
- **`prs.wait`:** A read-only cursor-based (`sinceCursor`) wait for recorded comments, review submissions, check state transitions, and merge or close events. Use a separate write-authorized operation (`prs.waitReconcile`) when polling the forge can update snapshots or settle claims. Gateway coalesces upstream work to protect forge rate limits.
- **`prs.merge`:** Honor normalized merge gates (`self-merge`, `consent-gated`, `human-only`, required CI, unresolved blocking threads). Never bypass required CI or human-only gates. Safe-Start recovery blocks agent merges, including requests already preparing a forge write. Inspection and replay of unfinished creates remain available. Settle the linked `pr` ownership claim and notify the owning Thread (and any active session) only after confirming that the targeted PR merged or closed.

### Web Workbench & Topology Integration

- **PRs-as-Conversations Drawer:** Any PR owned by or linked to a session renders in the Web Workbench as a clean conversation view alongside the agent chat—showing normalized checks, unresolved threads, and forge badge (`GitHub`, `ADO`, `Gitea`) without forcing the operator to juggle tabs across three forges.
- **Cloud / External Topology Lane:** Open PR claims appear in the Topology **Cloud / External** lane (`visions/ownership-and-topology.md`) with live ownership tethers back to their authoring sessions and worktrees.

---

## 4. Operational Invariants & Security Boundaries

1. **Forge adapters stay stateless & replaceable:** GitHub, ADO, and Gitea normalizers run as stateless container modules/satellites against Gateway; authoritative normalized PR state, cursors, and claims live strictly in `gateway-state`.
2. **Public vs. private isolation:** Cross-links between repositories are bidirectional only when both destinations share the same visibility/trust boundary. The same restriction applies to web and REST API links, including links in rendered markup. Resolve relative links against the PR page on the publishing forge, including any mount path, and check the URL the reader's browser will open. An explicit default port does not change a link's visibility. If the checker cannot finish within its scan limit, do not publish. Private links, internal IDs, credentials, and enterprise context must not appear in public forge artifacts.
3. **Read-only inspection never mutates forge or ownership state:** Viewing a repo in the Working Set or inspecting a PR conversation in the Web Workbench never triggers writes, approvals, check reruns, or claim mutations.
4. **Honest partial availability:** If a Vault binding for one forge (for example an EMU/SAML org or private Gitea host) is unconfigured or expired, only operations targeting that binding fail with an explicit actionable auth error—all other forges and repos keep working uninterrupted. An unavailable credential provider reports an error to the affected requester without ending other subscribers' waits.
5. **Required checks respect their source:** If a forge requires a check from a specific integration, a result from another source cannot satisfy it. The check remains pending until the required integration reports.
6. **Create retries preserve later PR changes:** If the forge returns success without a native PR number, creation is unconfirmed. Retry with the same idempotency key to find the original PR without creating a duplicate. A retry can attach the original Thread to an unowned, open PR and restore a missing per-PR policy override. It does not replace a newer snapshot, move existing ownership, replace an existing override, or reactivate a settled claim. Backup recovery compares the live PR with the archived create state and head, even if replay returns a newer snapshot. Without an archived baseline, the operator must review the unconfirmed create before unattended work resumes.
7. **Reviews preserve the reviewed revision:** A recovered review retains the commit reported by the forge or recorded when the review was first submitted. An unchanged Azure DevOps vote retains its recorded commit on refresh. If neither source identifies the revision, do not assign the review to the current PR head.

---

## 5. Suggested Self-Driving Delivery Slices

This vision is intentionally partitioned into independent, testable slices an Aperture agent team can design, implement, and ship incrementally:

1. **Slice 1 — Multi-Forge Repo Descriptor, Working-Set Short-List & Projects (`gateway-state` + `gateway-control/1`):** Add canonical `repos` / `workingSet` / `projects` collections, `repos.resolve`, `workingSet.list`/`pin`/`unpin`, and `projects.*` RPCs with schema compatibility fixtures (`N-1`/`N+1`/`v2`).
2. **Slice 2 — Per-Forge Vault Bindings & On-Demand Clone/Worktree Attachment:** Extend Aperture Vault + Worktree Allocator to resolve per-repo credentials for GitHub (personal/EMU/GHE), ADO, and Gitea and clone missing anchors on demand into confined source roots.
3. **Slice 3 — Normalized PR Conversation Schema & GitHub Adapter (`prs.*`):** Implement canonical PR state, `prs.open`/`get`/`list`/`threads`/`reply`/`resolve`/`review`/`merge`, and the first GitHub (personal/EMU/GHE) adapter with ownership-claim linkage.
4. **Slice 4 — Azure DevOps (ADO) & Gitea Adapters:** Plug ADO and Gitea adapters into the same normalized PR contract and test suite without changing caller-facing `prs.*` schemas.
5. **Slice 5 — Centralized Event/Wait Hub (`prs.wait`) & Web Workbench UI:** Add coalesced cursor-based waits, rate-limit protection, Working-Set quick-attach picker, and the PRs-as-Conversations inspector in the Web Workbench.
