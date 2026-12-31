---
name: diagnosing-aperture-harness
description: 'Diagnoses Aperture Harness runtime, service readiness, or Switchframe slot failures without editing installed files.'
---

Start with the failing operation and its target. Use the [command index](../../references/command-index.md) to find the owning tool.

## Read-only diagnosis

1. Inspect `switchframe status --json`. Find `suites["aperture-harness"]`; record the selected commit, revision, and generation. Check the last reconcile, pending gates, and live readiness of peers in that generation. Before recommending rollback, verify that a prior slot is available and that applicable state compatibility checks permit it.
2. Read `aperture maintain status` for queued or failed work. Use `gateway status` (or `gateway status --all` for multiple namespaces) for connector health and the configured hub's `/healthz` endpoint for hub health. Use `vault status` for the relay. A ready standby peer does not prove its upstream connection works.
3. Check the affected service's recent startup logs for `safe-start` or `schema-warning`. If writes are paused for incompatible state, preserve the state and report which records need version-aware recovery. For a candidate release, check `gantry maintain promotion-check --candidate <promoted-sha>` and applicable `stable-squawk` notices. Missing fleet evidence is not a clean bill of health.

## Separate repair, reporting, and source work

- **Repair:** Only with authorization, use `switchframe check` to apply the configured update, `switchframe rollback` to select an eligible prior slot, or `aperture maintain` for approved maintenance. Follow the owning command's gates and verify the original operation afterward. Never patch an immutable slot, override a safety gate, or rewrite incompatible state.
- **Report:** Give the failing command, affected component, selected revision and generation, observed evidence, and next safe action. Sanitize paths, credentials, and logs before sharing; diagnosis does not authorize filing an issue.
- **Source work:** Only when assigned, use a separate source worktree and follow the repository's `AGENTS.md`, `CONTRIBUTING.md`, and `visions/README.md`.
