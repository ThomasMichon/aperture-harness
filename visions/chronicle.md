# Aperture Chronicle: Stateless Session Digest, Ramp-Up & Quota Satellite

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md).

An operator or agent can read compact session digests, factual takeover briefings, time-windowed activity summaries, and usage or quota snapshots without pulling raw transcripts into the context window.

## Architecture & Boundaries

- **Stateless replaceable OCI satellite:** Runs as a read-only rootless container (`--read-only`, `--tmpfs /tmp`, `--userns=keep-id`) registered on Aperture Gateway as `(service: "chronicle", role: "provider", generation)`. Persists zero durable local state; rolling back or upgrading is replacing an immutable image digest.
- **Gateway-backed digests & ramp-up briefings:** Reads fleet sessions, tasks, handoffs, machines, and tracked assets from `gateway-state`. For historical turns, excerpts, and usage, consumes bounded, authorized results from [Session Logging](session-logging.md). Chronicle renders those sources into human-facing artifacts. It never tails or mounts raw session roots, writes the historical archive, or maintains a second query index.
- **Redaction at the rendering boundary:** Scrubs credential-shaped strings before returning summaries and briefings, including text from fleet state. This is a second check on output, not a substitute for source-side scrubbing in Session Logging. Reports missing or incomplete evidence rather than reconstructing omitted content.
- **Honest quota snapshots:** Queries explicitly configured quota providers (`static`, read-only `file`, or HTTPS-only `http` endpoints authenticated on demand via Aperture Vault). Presents observed usage from Session Logging separately from provider quota. Always reports `status: "unavailable"` when quota evidence is absent or unreachable—never substituting `0` for unavailable quota.
- **Zero-downtime overlapping handover:** Watches config/token files, publishes a freshness-bounded `/tmp/aperture-satellite-ready.json` registration receipt once live on Gateway, and drains in-flight requests cleanly on `SIGTERM`.

## Cross-Release State Contract

Chronicle configuration (`chronicle.json`) carries explicit `schemaVersion: 1`, tolerates and preserves unknown fields, and is verified in CI against checked-in `N-1`, `N+1`, and breaking `v2` compatibility fixtures.
