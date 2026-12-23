# Aperture Chronicle: Stateless Session Digest, Ramp-Up & Quota Satellite

An operator or agent can collate compact session digests, generate factual takeover ramp-up briefings, prepare time-windowed activity logs, and inspect usage/quota snapshots—without host-side logging daemons, local SQLite mirrors, or raw transcript dumps flooding an agent's context window.

## Architecture & Boundaries

- **Stateless replaceable OCI satellite:** Runs as a read-only rootless container (`--read-only`, `--tmpfs /tmp`, `--userns=keep-id`) registered on Aperture Gateway as `(service: "chronicle", role: "provider", generation)`. Persists zero durable local state; rolling back or upgrading is replacing an immutable image digest.
- **Gateway-backed digests & ramp-up briefings:** Reads authoritative fleet sessions, tasks, handoffs, machines, and tracked assets directly from Gateway's central `gateway-state` Hub, optionally enriched with bounded read-only scans of mounted session JSONL roots (enforcing symlink/path containment and byte/line caps).
- **Redaction by default:** Automatically scrubs credential-shaped strings (Bearer tokens, PATs, PEM blocks, Authorization headers) before returning digests, briefings, or logs.
- **Honest quota snapshots:** Queries explicitly configured quota providers (`static`, read-only `file`, or HTTPS-only `http` endpoints authenticated on demand via Aperture Vault) alongside Gateway session usage metadata. Always reports `status: "unavailable"` when evidence is absent or unreachable—never substituting `0` for unavailable quota.
- **Zero-downtime overlapping handover:** Watches config/token files, publishes a freshness-bounded `/tmp/aperture-satellite-ready.json` registration receipt once live on Gateway, and drains in-flight requests cleanly on `SIGTERM`.

## Cross-Release State Contract

Chronicle configuration (`chronicle.json`) carries explicit `schemaVersion: 1`, tolerates and preserves unknown fields, and is verified in CI against checked-in `N-1`, `N+1`, and breaking `v2` compatibility fixtures.
