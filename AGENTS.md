# Aperture Harness — Development Guide

Aperture Harness is a Switchframe-managed suite of composable tools, services, and plugins (starting with **Aperture Gateway**) designed for container-first, multi-machine agent fleets.

## Core principles

1. **Simplicity over ceremony.** Keep modules small, inspectable, and zero-dependency where practical. Never build qualification-receipt chains, provenance ledgers, custody frameworks, or multi-step preflight ceremonies when a clean atomic write, signature check, or idempotent handler solves the problem directly.
2. **Repeat-safe, idempotent protocols & CLIs.**
   - **Message protocols:** Consumers own duplicate handling and stale-generation tolerance (using generation numbers, nonces, or caller-supplied deduplication keys) so retries across disconnects, sleep, or updates stay safe without lock-step coordination.
   - **CLIs:** Re-running a command reports existing state honestly (`alreadyRunning`, `cached: true`, `unchanged`, or returns the matching result for a caller-supplied dedupe key) instead of duplicating entries or failing mysteriously.
3. **Performance & low overhead.** Respect Switchframe's ceilings (≤ 1 min prepare, < 1 s warm `envHash`, ≤ 5 s switchover, ~0% idle CPU, low file counts for Defender friendliness). Prefer containerized services with thin host connectors, zero static localhost ports (per-user Named Pipe / `0600` Unix socket), and bounded memory/concurrency.
4. **Switchframe auto-update compatibility.**
   - All services must support Switchframe `suite-v1` `peer-restart` handover: generation-scoped local IPC pipes/sockets, graceful drain of open streams, honest peer heartbeats, and safe rollback as a fresh generation.
   - Never assume hardcoded version paths, global `PATH` mutations, inherited `SSH_*`/`COPILOT_*` env vars, or persistent config env vars.
   - Multiple harnesses must coexist cleanly on one machine via isolated namespaces (`60-aperture-gw-<ns>.conf`) and explicit conflict detection.
5. **Public hygiene & portability.** Keep every file organization-neutral, with zero hardcoded user paths, machine names, credentials, private LAN IPs, or literal private-identifier denylists.
6. **Formal requirements live in pure should-be `visions/`.** Keep `visions/*.md` accurate, timeless, and implementation-neutral so any module can be rewritten fresh in place from its vision. Revise visions in place when behavior or invariants change; never commit execution logs, gap lists, or personal effort tracking into public repos.

## Workflow & validation

- **Plan & self-review before opening a PR:** Before starting a non-trivial slice, verify the design against the owning `visions/*.md` and write a crisp plan with explicit invariants and acceptance boundaries. Perform a local self-review (and rubber-duck check for non-trivial changes) before pushing so PR review stays anchored and converges in **1–2 cycles** rather than burning budget on open-ended revision rounds.
- All pull requests target **`dev`** (squash-merged). `.github/workflows/validate-and-promote.yml` promotes validated `dev` commits to **`current`** (atomically aliasing `main`), and `.github/workflows/promote-stable.yml` reflects soaked `current` releases onto **`stable`** weekly (or via explicit hotfix dispatch) with zero second build.
- Sole Maintainer: `@ThomasMichon`. Changes under `.github/workflows/`, `.github/actions/`, and `.github/CODEOWNERS` are restricted to `@ThomasMichon`.
- **Two-tier test isolation & host E2E rule:**
  - **Tier 1 (`node tools/run-tests.mjs`, default):** Pure in-process unit tests in a sandboxed per-run environment reporting exact leaf-test wall times against `budgets.json` (never touching host globals).
  - **Tier 2 (`node tools/run-tests.mjs --tier container`):** Integration tests inside disposable rootless Podman containers (repo mounted read-only; zero writes to host checkout or user state).
  - **Host E2E:** Reproduce issues as Tier 1 or Tier 2 test cases by default. Run live host E2E checks only when you already have high confidence a local change works and must verify a specific local OS situation, using Switchframe's temporary local-override lease pointing at the local worktree.
  - **Web UX Playwright validation:** Every web UI build-out or layout change (`modules/gateway/web-ui.mjs` or any future browser surface) **must** be followed by Playwright UX layout & alignment verification (`node tools/test-ui-layout.mjs`) across desktop (`1440×900`, `1280×800`), narrow (`1024×768`), and mobile (`390×844`) viewports in Firefox and Chromium/Edge, verifying zero horizontal overflow, zero viewport/container clipping, zero button text overflow, and zero button occlusion—plus visual inspection of captured screenshots when adding or restructuring UI panels.
- **Copilot Code Review & sole-maintainer merge rule (`dev`):** Wait for all required CI checks and Copilot Code Review, and fix every concrete issue Copilot flags. Because Copilot Code Review only reads static diffs and cannot observe live GitHub Actions runs or Windows-native runtime behavior (such as `cmd.exe` batch quoting, async `taskkill`, NTFS ACLs, or OpenSSH), it may return `COMMENTED` (`Needs a closer look`) with **0 open issues**. Once **all required CI checks pass** and **0 concrete issues remain**, the sole maintainer (or an authorized agent using the maintainer's account) may squash-merge via the repository's configured `dev branch policy: maintainer review (sole maintainer bypass)` ruleset (`gh pr merge --squash --admin --delete-branch`). Never bypass failing CI or unresolved concrete review findings.
- Validate locally before pushing:
  ```bash
  node tools/run-tests.mjs
  ```
