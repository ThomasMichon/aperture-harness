# Aperture Session Logging: Incremental Capture & Fleet Analytics

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md).

## Purpose & Intent

An operator or authorized agent can query session history across workstations, devboxes, Codespaces, and containers without gathering transcript trees, starting a logging daemon, or opening every source machine. Records are compressed by default and retained independently of the workload that produced them. The session runtime still owns live state and resume; Gateway's session logging service owns historical, sanitized evidence and its query indexes.

## 1. Incremental Ingest: Read Raw Briefly, Persist Only Sanitized Deltas

- **Read at the source:** An enrolled runtime or its trusted adapter reads new complete turn and event records from explicitly scoped session sources. Follow the owning session runtime, not every Window or attached Venue. Read only new data; never repeatedly copy session directories, checkpoints, assets, or arbitrary paths. Raw input is read only into bounded memory for parsing and scrubbing, never staged to disk by the logger or sent over the network.
- **Crash-safe progress:** One reader owns each source cursor. A cursor identifies the source generation and the last complete record durably accounted for in a sealed batch or as an explicit omission. An interrupted write leaves the previous cursor recoverable. Resume from that point, wait for partial records, and recognize rotation or truncation without treating reused offsets as the same records. Retry by stable session and event identities, not timestamps or device paths; report unrecoverable gaps.
- **Metadata by default; content by policy:** Enroll sources explicitly and keep only allowed structured metadata such as opaque session and request identities, event types, outcomes, timing, model, and usage. Policy may authorize selected text. At the producer, omit tool arguments and output, attachments, environment data, and arbitrary binary or encoded fields. Scrub credentials and private identifiers from permitted excerpts; drop text or fields the policy cannot classify safely. No raw or unverified content enters a queue, index, archive, or export. Gateway verifies the admitted shape and scope before accepting a batch.
- **One ingest path:** Seal sanitized deltas into bounded **Zstandard (Zstd)** batches outside slots and ephemeral container layers. The authenticated Gateway receiver acknowledges a batch after durable acceptance and repeats that acknowledgement on retry. Receipt is not query visibility. A producer retains unacknowledged batches within its age and byte budgets and retries after sleep or disconnect. If it outlives its budget or loses its volume, report the affected range as incomplete. No cloud client, shared sync database, fleet-wide source mount, or extra host daemon is required.

## 2. Compaction: One Gateway Writer, Indexed Historical Reads

Use **SQLite with FTS5** for the Gateway-owned analytical catalog on durable storage. Its single writer makes incremental commits, uniqueness, retention, and full-text index updates one transactional boundary, while keeping historical reads independent of ingestion. Normalized session, turn, usage, and timing rows support fast time-window and per-model SQL. Store accepted text in immutable **Zstd** blobs and index only approved excerpts with FTS5, without keeping a second plaintext corpus. This keeps interactive searches current without rebuilding columnar files after each batch. **Parquet** is a bounded export format for larger scans in tools such as DuckDB, not the live source of truth.

- **Retry is not another event:** Deduplicate event rows by source and logical event identity, including across resumes and replays. Deduplicate identical sanitized payloads by content hash only within the same access and retention scope. Separate events retain their own identity and timestamps even when they share bytes.
- **Commit before reclaim:** The compactor consumes sealed batches in bounded background work. It makes blobs durable before publishing their catalog references, commits rows and index updates atomically, and reclaims consumed batches only after that commit. A restart can repeat the work without duplicating events, usage, or billing. A query reports the indexed range and known gaps, not merely the last successful ingest.
- **Compression is measurable:** Qualify at least **3:1** payload compression against sanitized, uncompressed JSON on a representative text-heavy fixture. Report the actual ratio and total bytes including indexes and metadata separately; short or high-entropy batches need not meet the fixture ratio. Compression never substitutes for byte limits.

## Query, Retention & Ownership

- **One read surface:** Gateway exposes scoped, read-only SQL and full-text queries through the existing CLI and MCP surfaces. Restrict queries by fleet and session access, time, work, and result size; never give agent queries shell, extension-loading, or filesystem access. Authorized exports provide selected JSONL or Parquet snapshots under the same content policy. [Chronicle](chronicle.md) consumes paged evidence through this surface to produce digests and ramp-up briefings; it neither ingests nor maintains a second index.
- **Honest analytics:** Support turn and model-request counts, token usage, duration and latency distributions, and cost by model, time window, and source. Keep provider-reported charges distinct from estimates; label the pricing basis and units and report missing usage or pricing as unknown, never zero. Sampling and redaction omissions are visible so aggregates do not imply complete coverage.
- **Bound every stage:** Default producer retries to **72 hours or 64 MiB per device**, and Gateway landing batches to **24 hours or 1 GiB per fleet**. Apply both limits, including scratch space. At capacity, Gateway defers new receipts rather than silently evicting accepted work; expired unindexed batches leave a reported gap. Default indexed retention to **90 days or 10 GiB per fleet**, including blobs and indexes. Expire partitions and their search entries together; reclaim blobs only after their last permitted reference ends. The logger never prunes the runtime's source state and never stalls live sessions to protect its own history.
- **Archival is deliberate:** Operators can keep compressed, encrypted Gateway exports in an approved destination under a separate age and byte limit. Archives are portable read-only data, not live databases and not part of the [telemetry ZIPs](telemetry.md). Expiry and authorized deletion cover rows, text, indexes, and managed archives; restore and late replay must respect those decisions. No archive extends retention by default.
- **Cross-release state:** Cursors, batches, archive manifests, and catalog contracts carry `schemaVersion` and follow the [Aperture cross-release contract](README.md#strict-portability-layered-config-and-cross-release-state-contracts). CI covers both neighbor releases and rejection of a breaking version. A compatibility failure leaves pending safe data readable or recoverable; it never rewrites an unknown format or silently resets the cursor.

## Non-Goals / Boundaries

- **Not a resume store or session replay engine:** [AHP Hosts](ahp-hosts-and-venues.md) and other source runtimes own authoritative transcripts and live resume. A sanitized historical record cannot reconstitute a live session.
- **Not telemetry and not Chronicle:** Operational health and release signals belong to [Telemetry](telemetry.md); human-facing logs, summaries, and quota snapshots belong to [Chronicle](chronicle.md). Session logging supplies authorized historical evidence, not release verdicts or prose.

## See Also

- [Aperture Gateway](gateway.md)
- [Service-API-First Control Plane](control-plane-and-ui.md)
