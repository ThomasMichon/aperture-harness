# Aperture Search: Stateless Hybrid Search Satellite

An operator or agent can run fast lexical, semantic, similarity, and topic-cluster queries across mounted repositories, knowledge corpora, and Gateway-tracked fleet state—without installing host-side Python venvs, local vector databases, or a fifth host daemon.

## Architecture & Boundaries

- **Stateless replaceable OCI satellite:** Runs as a read-only rootless container (`--read-only`, `--tmpfs /tmp`, `--userns=keep-id`) registered on Aperture Gateway as `(service: "search", role: "provider", generation)`. Persists zero durable local state; rolling back or upgrading is replacing an immutable image digest.
- **Zero-dependency hybrid retrieval:** Combines a built-in pure-ESM **BM25** lexical inverted index (code-identifier aware tokenization across `camelCase`, `snake_case`, and `kebab-case`) with a pluggable vector/semantic index fused via **Reciprocal Rank Fusion (RRF)**.
- **Pluggable embeddings with on-demand auth:** Supports `none` (lexical-only), `hash-ngram` (deterministic zero-dependency local projection vectors for offline hybrid ranking, similarity, and clustering), `http` (OpenAI-compatible `/v1/embeddings` endpoint with HTTPS-only enforcement and on-demand Aperture Vault token acquisition), or programmatic/command embedders. Never reads ambient environment secrets.
- **Read-only corpus mounts + Gateway state indexing:** Indexes explicitly configured read-only corpus directories (enforcing symlink/path containment, binary-file skipping, and byte/file bounds) alongside live Gateway central state metadata (tracked assets, sessions, tasks, and handoffs).
- **Zero-downtime overlapping handover:** Watches config/token files, publishes a freshness-bounded `/tmp/aperture-satellite-ready.json` registration receipt once live on Gateway, and drains in-flight queries cleanly on `SIGTERM`.

## Cross-Release State Contract

Search configuration (`search.json`) carries explicit `schemaVersion: 1`, tolerates and preserves unknown fields, and is verified in CI against checked-in `N-1`, `N+1`, and breaking `v2` compatibility fixtures.
