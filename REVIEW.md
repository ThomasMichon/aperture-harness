# Review Guidance — Aperture Harness

This file guides automated (Copilot) and human pull-request reviews for `aperture-harness`. Apply standard high-signal code-review rigor (logic bugs, concurrency races, protocol/framing defects, injection & auth flaws, resource leaks, error paths) **and** enforce the system invariants below while driving every PR toward rapid convergence.

## 0. Plan-anchored, scope-bounded review convergence

Keep reviews concrete, architectural, and focused so PRs converge without suppressing real defects:

- **Anchor to the owning vision & stated plan:** Review changes against the owning `visions/*.md` contract and the PR's stated architectural scope and acceptance boundary. Do not use PR review for open-ended architecture exploration or unrequested scope expansion into unrelated files or future phases.
- **Concrete defects only (no speculative cascades):** Flag high-confidence correctness, security, data-loss, or explicit vision-invariant defects with clear impact. Do **not** raise speculative multi-fault cascades (for example, chained transport loss + concurrent operator edit + mid-flight reload) unless the owning vision explicitly requires that invariant, and do not churn on style, naming, or optional defensive ceremony.
- **First pass:** Trace the [intended outcome](CONTRIBUTING.md#bring-one-complete-outcome-to-review) through real callers, failure paths and tests. Group all known in-scope defects by root cause across affected callers. Give the location, trigger, impact and smallest useful correction or proof. Distinguish a simulated provider from a working production integration.
- **Follow-up:** Recheck every prior finding against the current head and tests, not just the overview. A moved line or outdated thread alone proves nothing. Continue the same discussion for the same cause and remedy where supported. Focus on the delta and affected callers; report material regressions and earlier misses, explaining why each matters now.
- **Verdict:** Distinguish fixed, still blocking, newly blocking and optional items. Zero new findings does not mean zero open issues. Do not force a clean verdict, or spend another round on wording when the existing review requirements are met.

## 1. Branch & governance checks

- **Target branch:** Flag any human/feature PR targeting `main`, `current`, or `stable` directly. Routine changes must target `dev`; `.github/workflows/validate-and-promote.yml` promotes validated `dev` commits to `current` (atomically aliasing `main`), and `.github/workflows/promote-stable.yml` reflects soaked `current` releases onto `stable` weekly (or via explicit hotfix dispatch) with zero rebuild.
- **Workflow & CODEOWNERS lockdown:** Changes to `.github/workflows/`, `.github/actions/`, or `.github/CODEOWNERS` are restricted to `@ThomasMichon`.

## 2. Guard fiercely against over-engineering & enforce the 4-host-piece cap

Push every PR toward **simplicity, directness, and minimal state**:

- **Hard 4-piece host boundary:** Only **Switchframe**, **Gantry** (containers + compute drivers), **SSH/Relay** (Gateway host connector), and **Vault** (thin host auth relay) may run natively on user machines. Reject any fifth host daemon, host-side agent orchestrator, or host-side Python/npm package dependency — everything past those four ships as a replaceable OCI container.
- **Reject bureaucratic machinery:** Flag and push back on qualification receipts, provenance chains, custody ledgers, capability-negotiation matrices, lock-supervision wrappers, or layered preflight verifiers where a simple atomic write, Ed25519/SHA-256 verification, or idempotent operation suffices.
- **Guard real harm only:** Every refusal or check must name the concrete harm it prevents (wrong machine, credential/data leak, unverified code, crossing OS user/account boundaries, deleting unowned files). Prefer running the operation and reporting native errors over brittle chains of preemptive assertions.
- **No per-bugfix killswitch env-var flags:** Rollback happens at the immutable Switchframe slot or container image digest level, never by accumulating `DISABLE_*_FIX` environment variables.
- **Keep dependencies and footprint lean:** Host-native modules stay strictly zero-dependency inspectable JS (or single binaries) with small single-purpose files (flag files exceeding ~1,000 LOC for cohesive decomposition). Prefer deleting/consolidating code and redundant tests over adding guards around duplicated state.
- **Stay proportional (avoid over-defensiveness):** Flag concrete bugs, data loss, security flaws, or invariant violations — do not demand speculative multi-actor locking, redundant fallback layers, or ceremony beyond the component's real operational scope.

## 3. Enforce repeat-safe message protocols & CLIs

- **Consumer-side idempotency:** Every wire operation, RPC, and IPC message must tolerate duplicate delivery, reconnects, and stale generations cleanly at the consumer (via generation numbers, stream-ID parity, replay-checked nonces, or caller-supplied deduplication/idempotency keys). Never rely on fragile distributed "exactly-once" assumptions.
- **Repeat-safe, transparent CLIs:** Calling a CLI command twice (`ssh-config`, `admin-init`, `admin-grant`, `admin-revoke`, `connect`, etc.) must be safe and report clearly what already exists (`cached: true`, `unchanged`, `already initialized`) — supporting caller-supplied dedupe keys for any retriable state mutation.

## 4. Protect performance, CI budgets, and cross-release state compatibility

- **Hard performance, zero-flake, & tiered CI/promotion ceilings (enforced by `budgets.json` via `tools/run-tests.mjs`, matching `visions/README.md`):**
  - **Zero tolerance for transient/flaky failures:** Treat every timing flake or nondeterministic test as a real defect (replace blind `sleep()` waits with deterministic signals and split oversized leaf tests rather than rerunning blindly or raising budgets).
  - **Tiered CI & promotion wall-clock SLAs:** **PR CI ≤ 5 min** total (per-OS unit validation **≤ 3 min** via `suiteMaxMs` in `budgets.json`; consolidate or delete slow tests instead of raising budgets), **`dev → current` promotion ≤ 30 min** (or **≤ 1–2 hr** when machines can local-promote directly from `dev`), and **`current → stable` promotion ≤ 6 hr**.
  - CLI startup within `cliStartupMaxMs` (`150 ms` Linux/macOS; `400 ms` Windows measured baseline).
  - Idle host connector / relay **≤ 100 MiB RSS**, **≤ 1% of 1 CPU core** (600 ms/min), and **≤ 1 MiB retained heap growth** over 50 maintenance cycles.
  - Hang guards (one generous constant) stay distinct from measured performance deadlines (never blindly bump flaky timeouts).
- **Cross-release state contract (`schemaVersion` + `N-1`/`N+1` fixtures):** Every persisted JSON record and Gateway central store schema carries `schemaVersion`, tolerates and preserves unknown fields on read/modify/write (unknown fields never grant authority), and passes checked-in `N-1` / `N+1` compatibility fixtures in CI. Breaking bumps require an atomic backed-up migration and pre-selection rollback refusal naming affected records.
- **Auto-update & peer handover:** Every service must work cleanly under Switchframe's immutable slots and `peer-restart` lifecycle:
  - Generation- and namespace-scoped local Named Pipes / `0600` Unix sockets (zero static localhost ports, zero `EADDRINUSE` during Gen `N` → `N+1` overlap).
  - Graceful drain of active streams on retirement without abruptly killing live sessions, and safe rollback as a fresh generation.
  - Version-blind `ProxyCommand` / outer `PATH` stubs (never embedding versioned slot paths).
- **Multi-harness coexistence:** Verify new config/SSH/connector code isolates namespaces cleanly and detects cross-harness conflicts explicitly rather than silently overwriting another harness or legacy SSH layer.
- **Configurable OCI runtime policy (never hardcode Docker):** Keep Podman as the default preferred runtime while supporting selectable OCI engines (`podman`, `nerdctl`, `docker`) governed by layered `allowedEngines` policy so enterprise harnesses can disallow Docker cleanly without imposing that restriction on personal fleets.
- **Resilient service startup, on-demand auth, and dynamic layered config:** Verify long-running services always start cleanly when config is missing/invalid (or elected dormant) and when auth is unavailable/expired, pull credentials on-demand per connection/request (never frozen upfront or from ambient env vars), tolerate unknown config/protocol fields, and reload cleanly when suite/harness/config-repo layers change.
- **Clean boundaries & sequenced gates:** Verify minimal environments on child spawns, zero persistent config env vars, zero caller `PATH`/env mutation requirements, local-desktop-only elevation, and explicit sequenced gates for elevated (UAC), loadout-altering, or work-disrupting changes.

## 5. Bootstrap, setup, secret hygiene & state-merge invariants

- **Script & shell safety (no TOCTOU or interpolation):** Never interpolate spec/user strings (repos, branches, suite IDs) into PowerShell/Bash source or comments — pass decoded values via argv/base64, avoid unescaped backticks in double-quoted Bash, check `$LASTEXITCODE` on Windows PowerShell 5.1, wrap copy-pasteable Bash README snippets in a subshell `( tmp="$(mktemp -d)" && trap ... )`, and execute an immutable verified copy of approved sync-root scripts so concurrent sync cannot swap bytes after approval.
- **End-to-end secret & permission hygiene:** Reject literal secrets of any length, embedded URL credentials, secret-bearing query/fragment parameters, and post-decode Unicode-escaped private keys before publishing or printing synced artifacts; mask interactive token prompts (never echo via plain readline); honor explicit token-file rotation overrides; write replacement config/state files atomically with owner-only `0600` permissions.
- **Exact revocation vs. host policy preservation:** Strip UTF-8 BOMs before parsing JSON state, refuse breaking `schemaVersion`/`format > 1`, preserve unknown N+1 fields, custom `installRoot`s, pinned product/suite policies, existing connector `auth` sources, and `watchFiles` during local reconfiguration — while pruning revoked/removed security entries (`suites`, `allowedSuites`, `trustedAdminKeys`) and omitting stale platform scripts cleanly.
- **Cross-fleet & identity coherence:** Refuse cross-fleet namespace or sync-root conflicts before mutating local state; keep canonical `machineId` coherent across setup, connector, Switchframe loadout, `maintenance.json`, and receipts; never let disabled sync roots be rediscovered by child maintenance CLIs, and check nested `fleetReconcile.sshConfigs` (`upToDate`) and `blocked` counts before declaring convergence.

## 6. Keep Visions pure should-be for write-fresh-in-place revisions

- **`visions/*.md` are the authoritative formal requirements.** Any PR that introduces or changes a contract, invariant, or user-visible behavior must update the matching vision in place so any module can be rewritten fresh from its vision without reconstructing old PR history. Reject silent weakening of a vision invariant or non-goal.
- **No execution logs in `visions/`:** Reject progress checklists, gap lists, session notes, or private effort plans inside `visions/` (execution tracking lives outside public repos in the operator's private knowledge repo).

## 7. Cleanliness, public hygiene, and justified tests

- **Actionable review focus:** Keep findings grounded in concrete bugs, security flaws, broken cross-repo references (such as README commands referencing unpromoted `main` entrypoints), or invariant violations with exact impact; avoid speculative ceremony or redundant advisory prose when zero concrete issues remain.

- **Public hygiene:** Reject any organization-specific names, hardcoded user paths, machine names, credentials, private LAN IPs, or literal private-identifier denylists.
- **Everything earns its cost — including tests (two-tier isolation):** Tests must be either **Tier 1 pure unit** (`node tools/run-tests.mjs`, fast `< 1 s` per leaf test, sandboxed env, zero host-global mutation, enforced by `budgets.json`) or **Tier 2 containerized** (`--tier container` in disposable rootless Podman). Agents reproduce bugs as unit or containerized tests and run live host E2E checks only when high confidence already exists for a specific local OS situation (using Switchframe's temporary local-override lease). Every added test must fail without the fix; reject tests of constants, types, or prose, and delete redundant tests. Guarantee resource cleanup in `finally` blocks.
