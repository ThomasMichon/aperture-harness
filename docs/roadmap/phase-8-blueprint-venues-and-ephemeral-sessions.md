# Phase 8 — Declarative Blueprint, Multi-Forge PRs, Reusable Compute & Ephemeral Sessions

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [Gantry](../../visions/gantry.md) · [AHP Hosts & Venues](../../visions/ahp-hosts-and-venues.md) · [Ownership & Topology](../../visions/ownership-and-topology.md) · [Forges, Repos & PRs](../../visions/forges-repos-and-pull-requests.md)

## Current Status

- **Shipped:** Dynamic multi-repo Worktree Venue Allocator (`venues.provision`), zero-inference prefixed tool projection, `sessions.stop`/`resume`/`close`, and Web Workbench Topology / live chat views.
- **Next:** Separate the Knowledge Repo Blueprint from Gateway allocations, realize multi-forge PRs-as-conversations, add tiered compute provisioning & reuse pools, and move durable custody to Threads so idle sessions retire aggressively.

---

## Deliverable Slices

### 8.1 — Declarative Knowledge Blueprint & One-Call Commissioning
- Define the versioned Blueprint schema inside the operator's Knowledge Repo (master machine inventory, approved Venue Sources/repos with explicit roles and worktree/container policies, OCI image templates, cloud compute profiles, charters, and Routine registrations) reconciled into Gateway without writing dynamic allocations back to Git.
- Implement single-call commissioning (`venue_commission` / `venues.provision` via `gateway mcp`) for declared spaces (returning resumable operations while compute converges) and an explicit operator-approved scope-expansion flow for undeclared repositories (normalizing `repoKey`, Vault `accountBinding`, and role).

### 8.2 — Multi-Forge Repository Normalization & PRs-as-Conversations
- Realize canonical `repoKey` normalization across GitHub, Azure DevOps, and Gitea/Forgejo with per-operation Vault `accountBinding` (zero ambient account switching) and Working Set short-lists (`pinned`, `recencyScore`, named Projects).
- Implement centralized `prs.*` Gateway operations (`open`, `update`, `list`, `get`, `threads`, `reply`, `resolve`, `review`, cursor-based coalesced `wait`, and policy-gated `merge`) with PR custody bound durably to the owning **Thread** and rendered in the Workbench PRs-as-Conversations drawer.

The Hub defaults to `<state-file>.forges.sqlite`. Set `forges.storePath` to reuse an existing forge database. For a Gantry-deployed Hub, set `forges` on the Gateway role and keep the database inside the persistent state mount. Use a registered, case-sensitive Vault binding ID such as `GitHub-Personal` (also accepted as `vault:GitHub-Personal`). Allow the required repository API paths, GitHub GraphQL for discussions, and the forge identity endpoint for approvals and Azure DevOps votes.

`prs.wait` reads recorded events without contacting the forge or modifying Gateway state. The visible Workbench drawer uses it to watch the selected Thread's open pull requests. Authorized writers can use `prs.waitReconcile` to poll the forge, update snapshots, and reconcile claims. Before returning a merge or close event, `prs.waitReconcile` settles any outstanding claim if the stored PR is still merged or closed.

Both wait operations return up to 100 events that match `until`. Use `limit` for a smaller page and pass the returned `cursor` as `sinceCursor` to continue. `hasMore` means another matching page is ready. An empty wait leaves the cursor unchanged.
Gateway commits each PR snapshot and its cursor events in the same transaction. If ownership changes while a forge operation is in flight, subscribers can still observe the committed event, and the current owner can reconcile the claim.
Gateway rejects refresh responses that identify a different PR or report an open PR without a head commit and base branch. Rejected responses do not change snapshots or claims. PR content cannot include credentials or signed object-storage URLs. Public PR content also cannot link to registered non-public repositories. These checks apply to Markdown-escaped text and links.

For GitHub, Gateway combines the checks in the repository's PR profile with required check names from readable base-branch protection and active rulesets. Keep required checks in the local profile if Vault or GitHub does not allow those policy reads.
For Azure DevOps, Gateway uses checks from the iteration that matches the current PR head, plus checks that apply to the whole PR.
Pull requests use the current repository policy plus any explicit policy overrides supplied at creation. Replacing a repository check does not retain the old check unless the PR explicitly requires it.
Malformed responses from a readable GitHub policy endpoint stop the refresh; they do not mean the branch has no required checks.

After GitHub or Gitea accepts an inline review or reply, Gateway keeps the submitted comment locations and blocking flags until a refresh finds the native threads. New replies are nonblocking unless explicitly marked blocking. Azure DevOps team rollup votes do not count toward the required number of individual approvals.

For a Forum-owned pull request, pass the `threadId` returned by `forum.threads.create`, not the current worker's session ID. Replacing or closing a worker session does not affect the Thread's claim. Use `claims.list` with `forumThreadId` to list those claims. The Workbench PR drawer uses the selected worker's Forum Thread to list its PRs; sessions without a Forum binding show their own PRs.

Reopening a PR restores its claim only if the owning Thread is still eligible, including when Gateway detects the reopen during polling. If the previous Thread has closed, supply a new `threadId` to `prs.update`. For an Azure DevOps review that includes multiple writes, supply an `idempotencyKey` and reuse it on retry.

Version 1 Blueprints can still load legacy references such as `vault:github/personal`. Before using a legacy reference for forge authentication, replace it with the actual registered Vault binding ID; Gateway does not guess which account it names.

For repeat-safe PR creation, comments, and reviews, supply an `idempotencyKey`. On a lost response, retry with the same key: Gateway looks for the original write on the forge rather than submitting it again. If Gateway cannot confirm the result, it reports `forge-write-unconfirmed`; do not switch to a new key until you confirm the previous write did not take effect.
Gateway also treats a response without the expected native write ID as unconfirmed. If recovery finds the PR already merged or closed, it does not open a new ownership claim.
An unconfirmed Thread-bound create blocks Thread closure until recovery completes. Retry `prs.open` with the original parameters and the same key, or omit the key again if the first request used no key.
If the forge database cannot open, Gateway reports the failure in full `/healthz` output. Unrelated services remain available, but PR operations and Thread closure fail closed until the forge database is available again after restart or configuration reload.

Gateway uses native resolution for GitHub inline review threads and on Gitea instances that support it. Gateway saves resolution locally for GitHub discussions and for Gitea threads without native resolution. Local resolution requires an active PR claim, permission to manage that claim, and Vault access to the pull request.

### 8.3 — Tiered Compute Provisioning & Managed Container/Codespace Reuse Pools
- Implement Tier A (1-call worktrees & declared OCI containers), Tier B (quota/permission-gated cloud Linux dev-environment drivers), and Tier C (guided programmatic wrappers for interactive cloud VMs recording creation intent, budget, expiry, and provider correlation in Gateway **before** calling billable providers, with crash reconciliation and billing-exception surfacing).
- Add two explicit reuse modes for containers and Codespaces within compatible trust scopes: **Exclusive Commandeer** (stopping prior processes and fencing handles between leases; fresh compute required across incompatible trust/credential scopes) and **Shared Compute / Sub-Venue** (isolated scratch/config, assigned endpoints, attributable process lifetimes, per-operation Vault binding; blocking in-place exclusive upgrade while siblings are attached, running, or hold unsettled dirty custody).

### 8.4 — Thread-Level Custody, True-Clean Worktree Disposal & Aggressive Session Retirement
- Migrate durable ownership claims from Sessions to **Threads** (`Thread --owns--> Resource`, `Session --holds--> revocable execution lease`), adding first-class **Thread** nodes and Thread-level Obligation Drawers to the Fleet Topology UI.
- Implement strict true-clean worktree disposal on detach (stopping Venue writers first; checking staged/untracked/unknown ignored files, in-progress Git ops, stashes, and intended upstream/recovery refs across squash merges) plus out-of-worktree reproducible build/dependency caches under separate quotas.
- Implement aggressive retirement of non-suspended idle sessions at true quiet boundaries once Venues are deliberately detached—protecting Host `/state` only until Session Logging accounts for the terminal record, preserving resumable `(repoKey, ref)` Venue descriptors on `suspended` sessions, and writing a concise durable Thread handback for fresh-session ramp-in.

---

## Exit & Verification Gates

- Unit and containerized tests verify Blueprint scope-expansion gating, Tier C crash-before-handle reconciliation (zero duplicate creates), shared-compute isolation & exclusive-upgrade blocking on sibling dirty custody, true-clean disposal edge cases (squash merge, unknown ignored files, in-progress rebase), and aggressive retirement without losing final Session Logging turns.
