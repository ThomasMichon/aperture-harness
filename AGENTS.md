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

- All pull requests target **`dev`** (squash-merged). **`main`** is promoted automatically by `.github/workflows/validate-and-promote.yml` using Switchframe's `promote` contract so registered machines pull updates automatically.
- Sole Maintainer: `@ThomasMichon`. Changes under `.github/workflows/`, `.github/actions/`, and `.github/CODEOWNERS` are restricted to `@ThomasMichon`.
- Validate locally before pushing:
  ```bash
  node tools/hygiene-lint.mjs
  node tools/test-gateway.mjs
  node tools/test-ssh-and-broker.mjs
  node tools/test-containers.mjs
  node tools/test-citadel.mjs
  ```
