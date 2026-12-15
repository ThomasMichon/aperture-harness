# Review Guidance — Aperture Harness

This file guides automated (Copilot) and human pull-request reviews for `aperture-harness`. Apply standard high-signal code-review rigor (logic bugs, concurrency races, protocol/framing defects, injection & auth flaws, resource leaks, error paths) **and** enforce the system invariants below with a strong hand.

## 1. Branch & governance checks

- **Target branch:** Flag any human/feature PR targeting `main` directly. Routine changes must target `dev`; `main` holds promoted Switchframe `suite-v1` footprints generated automatically by `.github/workflows/validate-and-promote.yml`.
- **Workflow & CODEOWNERS lockdown:** Changes to `.github/workflows/`, `.github/actions/`, or `.github/CODEOWNERS` are restricted to `@ThomasMichon`.

## 2. Guard fiercely against over-engineering

Push every PR toward **simplicity, directness, and minimal state**:

- **Reject bureaucratic machinery:** Flag and push back on qualification receipts, provenance chains, custody ledgers, capability-negotiation matrices, lock-supervision wrappers, or layered preflight verifiers where a simple atomic write, Ed25519/SHA-256 verification, or idempotent operation suffices.
- **Keep dependencies and footprint lean:** Prefer zero external runtime dependencies (or locked prebuilt wheels/tarballs when genuinely required), inspectable source, and small single-purpose modules. Avoid speculative abstractions with a single caller.
- **Prefer removing fragile state over guarding it:** If an edge case exists because two components duplicate state or hold static ports, push to eliminate the duplication rather than adding repair/reconciliation layers.
- **Stay proportional (avoid over-defensiveness):** Flag concrete bugs, data loss, security flaws, or invariant violations — do not demand speculative multi-actor locking, redundant fallback layers, or ceremony beyond the component's real operational scope.

## 3. Enforce repeat-safe message protocols & CLIs

- **Consumer-side idempotency:** Every wire operation, RPC, and IPC message must tolerate duplicate delivery, reconnects, and stale generations cleanly at the consumer (via generation numbers, stream-ID parity, replay-checked nonces, or caller-supplied deduplication/idempotency keys). Never rely on fragile distributed "exactly-once" assumptions.
- **Repeat-safe, transparent CLIs:** Calling a CLI command twice (`ssh-config`, `admin-init`, `admin-grant`, `admin-revoke`, `connect`, etc.) must be safe and report clearly what already exists (`cached: true`, `unchanged`, `already initialized`) — supporting caller-supplied dedupe keys for any retriable state mutation.

## 4. Protect performance and Switchframe auto-update compatibility

- **Auto-update & peer handover:** Every service must work cleanly under Switchframe's immutable slots and `peer-restart` lifecycle:
  - Generation- and namespace-scoped local Named Pipes / `0600` Unix sockets (zero static localhost ports, zero `EADDRINUSE` during Gen `N` → `N+1` overlap).
  - Graceful drain of active streams on retirement without abruptly killing live sessions, and safe rollback as a fresh generation.
  - Version-blind `ProxyCommand` / outer `PATH` stubs (never embedding versioned slot paths).
- **Multi-harness coexistence:** Verify new config/SSH/connector code isolates namespaces cleanly and detects cross-harness conflicts explicitly rather than silently overwriting another harness or legacy SSH layer.
- **Performance & hygiene:** Flag tight polling loops (keep idle CPU ~0%), unbounded buffers/maps, unchunked large transfers, slow per-item shell-outs, or anything threatening Switchframe's ≤ 1 min prepare / < 5 s switchover ceilings.
- **Configurable OCI runtime policy (never hardcode Docker):** Keep Podman as the default preferred runtime while supporting selectable OCI engines (`podman`, `nerdctl`, `docker`) governed by layered `allowedEngines` policy so enterprise harnesses can disallow Docker cleanly without imposing that restriction on personal fleets.
- **Resilient service startup, on-demand auth, and dynamic layered config:** Verify long-running services always start cleanly when config is missing/invalid (or elected dormant) and when auth is unavailable/expired, pull credentials on-demand per connection/request (never frozen upfront or from ambient env vars), tolerate unknown config/protocol fields, and reload cleanly when suite/harness/config-repo layers change.
- **Clean boundaries & sequenced gates:** Verify minimal environments on child spawns, zero persistent config env vars, zero caller `PATH`/env mutation requirements, local-desktop-only elevation, and explicit sequenced gates for elevated (UAC), loadout-altering, or work-disrupting changes.

## 5. Keep Visions pure should-be for write-fresh-in-place revisions

- **`visions/*.md` are the authoritative formal requirements.** Any PR that introduces or changes a contract, invariant, or user-visible behavior must update the matching vision in place so any module can be rewritten fresh from its vision without reconstructing old PR history.
- **No execution logs in `visions/`:** Reject progress checklists, gap lists, session notes, or private effort plans inside `visions/` (execution tracking lives outside public repos in the operator's private knowledge repo).

## 6. Cleanliness, public hygiene, and focused tests

- **Public hygiene:** Reject any organization-specific names, hardcoded user paths, machine names, credentials, private LAN IPs, or literal private-identifier denylists.
- **Focused regression tests:** Require targeted tests covering new behavior, security boundaries, and fixed bugs (without padding coverage on trivial getters/constants), with guaranteed resource cleanup in `finally` blocks.
