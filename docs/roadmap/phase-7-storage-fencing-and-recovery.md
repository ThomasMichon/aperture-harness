# Phase 7 — Four-Tier Gateway Storage, Fencing & Whole-System Backups

Part of the [Aperture Harness Roadmap](../../ROADMAP.md).

**Owning visions:** [Gateway](../../visions/gateway.md) · [Ownership & Topology](../../visions/ownership-and-topology.md)

## Current Status

- **Shipped:** Embedded JSON `gateway-state` authority with `schemaVersion: 1`, `N-1`/`N+1`/`v2` compatibility fixtures, and `rollout.pause` / `rollout.resume`.
- **Next:** Scale Gateway into the operator's resilient four-tier "thinking machine" store with real-world mutation fencing and Home Assistant OS-style whole-system backups.

---

## Deliverable Slices

### 7.1 — Tier 1 PostgreSQL Control Store & Single-Writer Upgrade Drain
- Add a Gantry-managed **PostgreSQL** sibling container inside the Gateway pod as the full-mode Tier 1 relational authority (preserving embedded JSON/SQLite for minimal/bootstrap mode with a clean one-way migration command).
- Implement strict expand-and-contract relational migrations across the `N-1 → N → N+1 → N` rollback window and a bounded single-writer drain during generation `N` → `N+1` cutover so two generations never admit concurrent state writes.
- Enforce safe-start contract handling: compatible additive unknown fields run without pausing (never granting authority); incompatible breaking `schemaVersion` records boot cleanly with ordinary older-serializer writes blocked until explicit, backed-up, version-aware migration or repair.

### 7.2 — Tier 2 Content-Addressed Object Store & Tier 3 Local Working Wiki
- Implement Gateway's content-addressed artifact API (`/api/v1/artifacts`, SHA-256 keying, deduplication, TTL garbage collection) backed by durable volume CAS in v1 (with optional rootless S3-compatible container such as **Garage** deferred past v1).
- Provision Gateway's local-only bare Git **Internal Working Wiki** volume (never synced to GitHub) with atomic commit/diff/`git revert` helpers and read-only indexing by [Aperture Search](../../visions/search.md).

### 7.3 — Resource-Boundary Fencing & External/Forge Write Broker
- Enforce exclusive Venue write boundaries keyed to the actual underlying resource with full process-tree containment, brief SSH disconnect grace without dual writers, and `awaiting-machine` custody holds when hosts remain unreachable.
- Build Gateway's **external/forge write broker** holding write credentials outside autonomous worker reach (restricting worker-callable Venue shells to read-only external credentials), validating grant + `authorityIncarnation` + target revision, persisting intent before send, and holding lost-response writes as `outcome-unknown`.

### 7.4 — Consistent Whole-System Archival Backups & Safe-Start Fresh-Host Restore
- Implement scheduled, encrypted whole-system backup archives packaging a mutually consistent cut of the active Tier 1 backend (`pg_dump` or JSON/SQLite snapshot), packaged & checksum-verified Tier 2 non-regenerable artifact bytes, Tier 3 Working Wiki `git bundle`, retained Session Logging catalog/blobs under deletion policy, and a `schemaVersion` manifest—encrypted via Vault backup key and shipped to configured off-host sinks (sync root / object store / secondary host).
- Implement `gantry gateway restore <archive>`: boots Gateway immediately interactive and repairable under a fresh `authorityIncarnation`, pauses unattended background autonomy behind a Recovery card, fences prior-incarnation writers, reconciles live host disk + forge PR state before resuming external writes, skips missed Routine ticks by default, and displays explicit RPO.

On Linux or WSL, pass `--gateway-config <path>` with the new host's authentication and listener settings to deploy the restored JSON-backed Hub as an OCI container. Gantry mounts the restored state directory and reports readiness only after the container passes its health check for the restored recovery epoch. Use `--offline` to restore files without deploying the Hub. If multiple hosts must share a monotonic incarnation counter, point `--authority-counter <path>` to the same durable counter on all hosts. Before overwriting a target, drain and close its existing store connections. If file publication was interrupted, rerun restore to recover the previous files before the Hub opens them.

When backing up Session Logging, pass the configured retention period with `--session-log-retention-days <days>` (for example, `0.5` for 12 hours). Backups include sealed batches and their cursors from the spool next to the catalog. If the Working Wiki changes while the backup captures other data, the backup stops without publishing an archive. Restore applies current retention and deletion evidence from `--retention-evidence-file <path>` before replaying pending batches. It rejects malformed inventories and quarantines the catalog when valid evidence is unavailable.

File-backed backups stream raw payloads in encrypted archives up to 32 GiB. Use a file path rather than the in-memory buffer API for large backups. Leave space for private staging files during backup and restore. Both operations check each artifact's size and checksum without loading the entire object into memory. File-backed object-store upload callbacks can read the archive in chunks with `openStream()`. Restore also reads existing version 1 archives.

Overwrite restore retains the incumbent Tier 1 JSON filename and takes its incarnation into account when allocating a new one. Stop the current writer before overwriting. Restore into a new directory if the target uses a custom layout or contains multiple Tier 1 files.

Whole-system backup includes the default Forum SQLite database next to the JSON state file when it exists. Use `--forum-store <path>` to capture a Forum database configured at another path. Restore publishes the Forum snapshot next to the restored Tier 1 state under its default filename, together with the other restored data. It refuses to overwrite a target Forum database if the archive omits it. During recovery, reconnecting hosts cannot automatically restore sessions. The explicit Gateway session resume path remains available for authorized repair.

Whole-system backup also captures the default Routines and Inbox SQLite database when it exists. Use `--routines-store-path <path>` for a database configured elsewhere. Restore keeps its routine recovery pause and Inbox data. Use `routines.recovery.status` to inspect the work that must be reconciled before scheduling resumes.

Whole-system backup includes the default Forge SQLite database when it exists. Use `--forge-store-path <path>` if Gateway configures another location. Restore writes the forge database next to the restored Tier 1 JSON file as `<state-file>.forges.sqlite`, preserving PR snapshots, cursor events, and retry checkpoints. Gantry uses the restored path while retaining the current Vault binding configuration.

Safe-Start recovery checks archived open pull requests against live forge state, even when no Gateway task refers to them. Use the repository key and pull request number from `externalRefs` when supplying forge probe results.

An unfinished PR create also blocks unattended recovery. Retry `prs.open` against the restored Hub with the original request and idempotency key, then run recovery reconciliation again. Use the resulting numbered reference to provide live forge state and head SHA. The saved create result alone does not verify either. If you cannot reconcile the create, inspect its recovery delta and explicitly override that delta when resuming Gateway.

Whole-system backup includes the default Agenda database next to JSON state. If Gateway uses a different path, give `gantry gateway backup` the `--agenda-store-path <path>` option. Backup refuses to omit Agenda when sessions have recorded assignments. Restore publishes Agenda beside the restored state with its reservations, Venue locks, and dispatch records intact. You can inspect Agenda during recovery, but it cannot dispatch, preempt, or resume workers until you resume Gateway recovery.

After a restored Hub passes its health check, Gantry records its state binding for that fleet role. Later deployments keep using the restored state directory and Working Wiki, and take authorization policy from the current fleet configuration. If the state directory disappears or its recovery epoch changes, deployment stops rather than starting with empty state. During recovery, automatic Forum sweeps and Wiki distillation stay paused; explicit operator repair remains available. An open pull request, worktree, or repository without a saved head SHA needs operator triage before unattended work resumes.

Sink retention counts only archives that authenticate with an available backup key. It leaves archives with missing keys or invalid authentication untouched and never prunes the requested output of the current backup. Directory sinks accept only byte-identical retries against an existing archive ID when no key is available.

---

## Exit & Verification Gates

- Real crash-and-rollback tests verify single-writer drain and `N-1 → N → N+1 → N` schema compatibility after writes.
- Automated fresh-host restore drill in containerized CI restores a populated archive into a brand-new Gateway pod (verifying independent Vault key access, checksummed Tier 2 bytes, safe-start pause of unattended routines, and reconciliation against mock forge/disk deltas).
