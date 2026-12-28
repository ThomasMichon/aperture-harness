# Phase 6 — Telemetry Sinks, Session Logging & Release Health

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [Telemetry](../../visions/telemetry.md) · [Session Logging](../../visions/session-logging.md) · [Chronicle](../../visions/chronicle.md)

## Current Status

- **Shipped:** Daily rate-limited `promote-stable.yml` cadence (`min_interval_hours=24`, age-based `min_soak_hours=1`), rootless-Podman `N-1 → N → N+1 → rollback to N` Gateway/Web-UX/multi-venue gauntlet, fleet `squawkSummary` + `gantry maintain promotion-check`, and fail-closed `stable-squawk` GitHub issue gating.
- **Next:** Implement the three-sink operational telemetry pipeline and compressed incremental session logging catalog.

---

## Deliverable Slices

### 6.1 — Local-First Operational Telemetry & Portable Sync-Root ZIP Archives
- Add a zero-dependency rolling NDJSON journal in owner-only host state outside slots (allowlisted typed events/fields only; zero secrets, prompts, or transcripts; ≤ 0.25% CPU / 16 MiB RAM / 64 MiB disk per device).
- Add single-writer rolling compressed ZIP archive emission under `<syncRoot>/telemetry/<machineId>/<writerId>/` with versioned manifests, integrity verification, and on-demand CLI/agent query without a live Gateway.

### 6.2 — Gateway OTLP Telemetry Pod (`VictoriaMetrics` + `VictoriaLogs` + `Grafana`)
- Extend Gantry's Gateway pod spec with optional containerized OTLP receiver, single-node **VictoriaMetrics** (metrics, 90d retention), single-node **VictoriaLogs** (events, 30d retention, 10 GiB fleet budget), and authenticated **Grafana** dashboards.
- Ship host/container telemetry batches + bounded local backfill over the existing authenticated Gateway Connector stream (zero fifth host daemon; high-cardinality orchestration IDs kept strictly in events, never metric labels).
- Feed candidate-bound pilot health verdicts from Gateway telemetry directly into the automated `stable-squawk` promotion check.

### 6.3 — Incremental Compressed Session Logging (`Zstd` + SQLite/FTS5)
- Implement crash-safe source cursors on enrolled AHP Host runtimes reading new complete turns briefly in memory, scrubbing credentials/private identifiers, omitting raw tool args/outputs/attachments by default, and sealing bounded **Zstd** delta batches (≥ 3:1 target compression on representative text fixtures).
- Implement Gateway's single-writer compactor persisting immutable Zstd blobs + normalized **SQLite/FTS5** analytical catalog (90d / 10 GiB retention, commit-before-reclaim, explicit gap reporting, terminal source-boundary tracking for aggressive session retirement).
- Expose scoped, read-only SQL/FTS queries and bounded JSONL/Parquet exports via `gateway` CLI and `gateway mcp`, and re-point [Chronicle](../../visions/chronicle.md) to consume paged evidence from this surface.

---

## Exit & Verification Gates

- Unit tests cover allowlist scrubbing, zero-secret rejection, cursor crash/replay deduplication, Zstd ≥ 3:1 compression fixture, retention eviction, and `N-1`/`N+1`/`v2` schema contracts (`< 1 s` per leaf test).
- Containerized Tier 2 gauntlet validates live OTLP ingest, sync-root ZIP sealing/reading without Gateway, and end-to-end Session Logging ingest → FTS5 query → gap reporting within PR CI (≤ 5 min) and promotion SLAs.
