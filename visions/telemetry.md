# Switchframe & Aperture Telemetry: Local First, Fleet Ready

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md).

## Purpose & Intent

An operator can diagnose a failed update on a freshly installed, offline machine and compare the same signals across a live fleet once it connects. Switchframe, enrolled suites, managed containers, and Aperture services emit structured operational telemetry by default. Collection works without enrollment in an external service. The operator can inspect or disable it, and only configured, authorized destinations receive it.

## Three Sinks, One Operational Record

| Sink | Placement & Responsibility |
|---|---|
| **Local by default** | A rolling newline-delimited JSON journal in owner-only state outside immutable slots keeps recent health events and metric samples. An on-demand local query filters by time, release, component, and severity without a database server, Gateway, sync client, or package install. |
| **Gateway when connected** | Producers batch through the existing authenticated Gateway Connector. A Gateway-hosted OpenTelemetry Collector accepts OTLP and routes metrics to single-node **VictoriaMetrics** and structured events to single-node **VictoriaLogs**. **Grafana** reads both through authenticated fleet-scoped access. The single-node containerized stores give standard metrics and log queries without a broker, object store, or clustered deployment. No collector or observability SDK is required on the host. |
| **Portable backup when configured** | Each machine seals rolling compressed ZIP archives of sanitized records under `<syncRoot>/telemetry/<machineId>/<writerId>/` in the operator's trusted OneDrive or equivalent sync root. An authorized operator or agent can query verified archives on demand without a live Gateway. Archives supplement local and live collection; they do not restore live health or authorize a release. |

On connection, Gateway receives live batches and bounded local backfill without disrupting either. A disconnected host continues collecting within its local budget. The same record keeps its identity across retries, sinks, and archive imports; counts and release decisions must not count replay as new evidence. Grafana and agent queries use the same fleet access rules. The observability stores hold historical evidence, not Gateway's live presence, ownership, or routing state.

## Operational Invariants

- **Four on the host:** Switchframe and suite components record their own signals. They share the existing host substrate and carry container signals through Gantry-managed connections; no fifth daemon, elevated collector, incoming port, or per-container collector is required. A device shares one budget across managed producers, with per-producer quotas and capped metric label cardinality. Container and generation identities belong in events, not in unbounded metric labels.
- **Foreground work wins:** Per managed device, background recording, shipping, and sealing together may use at most **0.25% of one CPU core over any minute**, **16 MiB of additional working memory**, and **64 MiB of local disk**, including queues, indexes, and staging. They stay inside the existing Supervisor, Connector, and CLI ceilings. A producer never waits on a disk or network write. Batch work has bounded concurrency and I/O, yields under pressure, and drops routine samples first. Reserve capacity for rollout failures and report drops or gaps; exhausted capacity must never pass a health gate.
- **Zero secrets, even locally:** Allowlist typed events and fields before writing or sending anything. Collect release and image identities, opaque installation identities, phase, timing, health, and classified failure codes. Never collect prompts, transcripts, environment snapshots, request headers, raw command output, dumps, user paths, or reusable credentials. Strip or reject unknown and unsafe input before admission. Transport credentials come from the existing on-demand authentication path and are never event data.
- **Finite retention:** Keep up to **7 days** locally, **30 days** of events and **90 days** of metrics at Gateway, and **90 days** of archives. Gateway has a **10 GiB** default fleet budget; the default archive budget is **512 MiB** per machine's writer stream. Age and byte limits both apply, including indexes and seal headroom. Prune only owned data: expire it by age, then evict the oldest retained data as needed for space. Report the available window and gaps. An absent or stalled sync client must not grow staging or block collection.
- **No sync conflicts:** Each per-machine stream has one writer with a unique, non-cloned identity and never-reused archive names. Restarts keep that identity; independent installations and reimages get a new one. Publish only complete, immutable ZIPs with versioned manifests and integrity checks. Readers verify contents and bounds, ignore incomplete copies, and never modify archives. Only the stream owner prunes it; explicit maintenance can reclaim expired archives from retired writers. Never sync a shared moving index or live database.
- **Orchestration observability without label explosion:** Slow Chat and scheduling identifiers (`threadId`, `runId`, `sessionId`, `venueId`, `evalId`) belong strictly in allowlisted structured events, never in unbounded metric labels. Track bounded fleet operational signals—queue dwell, time to actionable exception, `outcome-unknown` external effects, evaluator failures, and post-backup recovery holds—so scheduling and migration regressions surface cleanly into `stable-squawk` without making Grafana or live telemetry runtime dependencies of the Inbox or scheduler.
- **Cross-release reads:** Persisted records, archive manifests, and ingestion contracts carry `schemaVersion`. Within a version, `N` reads `N-1` and `N+1`, validated by CI fixtures. Readers ignore unknown fields; compatible rewrites preserve them in already-admitted records without treating them as authority. Live ingest projects only fields it can validate. A breaking change needs an atomic backed-up migration and must refuse incompatible rollback before slot selection; an unreadable record is a gap, not a healthy sample.

## Live-Fleet Squawk & Stable Promotion

Switchframe reports the exact offered and selected revisions and the update result. The service or container owner reports what actually started and passed readiness checks, then emits structured health, error, crash-loop, and rollback outcomes for that release and generation. The Supervisor, Gantry, or a separate pilot observer can report a failure when the candidate cannot start. Selection, silence, and a healthy predecessor never count as evidence that the candidate ran.

**`stable-squawk` is the publisher's automated live-fleet gate.** It evaluates telemetry tied to authenticated pilot identities, the exact promoted `current` revision, and its artifact digests against a declared cohort, observation window, and required role and platform coverage. It sends an authenticated, fresh, candidate-bound pass, fail, or insufficient-evidence verdict to the release workflow, not raw logs. Confirmed crashes, failed readiness, unplanned rollbacks, or error rates above policy hold the candidate. Offline pilots, replayed heartbeats, and lost or stale evidence cannot satisfy coverage; if fresh evidence is unavailable, `stable` stays put.

The publisher advances `stable` only when squawk passes **and** the independent `N-1 → N → N+1 → N` upgrade/rollback gate passes (or the bootstrap check for the first `stable` cut). The weekly cut and qualified hotfixes reflect the exact tested `current` artifacts without rebuilding. Authorized hotfix policy may shorten soak, not turn missing or adverse evidence into a pass. Squawk does not select slots, relax local holds, or roll back machines; those actions stay with the authorized installer or service owner.

## See Also

- [Aperture Gateway](gateway.md)
- [Aperture Container Manager](containers.md)
- [Unified Machine Setup & Maintenance](maintenance.md)
- [Aperture Switchframe Vision](https://github.com/ThomasMichon/aperture-switchframe/blob/main/visions/README.md)
- [Aperture Session Logging](session-logging.md) — separate session history and analytics.
- [Aperture Slow Chat: Forum, Steering Cards, Global Agenda & Automated Routines](forum-and-agenda.md) — orchestration events, bounded SLO signals, and non-dependency boundary.
