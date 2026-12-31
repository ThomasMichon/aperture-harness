# Contributing to Aperture Harness

## Branch model

- **`dev`** is the default integration branch for all pull requests.
- **`main`** holds promoted, verified Switchframe `suite-v1` release footprints. Do not push unpromoted changes directly to `main`.

## Bring one complete outcome to review

Before implementing a non-trivial change, follow the planning and self-review rules in [AGENTS.md](AGENTS.md). Name the consumer, intended behavior, design choice, invariant and acceptance test. Keep the implementation, caller wiring, focused tests and affected docs together. Split at independently useful, testable and revertible boundaries, not at every helper or local fix. Keep unfinished wiring local or in draft.

Self-review the proposed diff against [REVIEW.md](REVIEW.md). Trace a real entry point through success and a plausible failure. For example, a passing test with an injected provider does not prove the default Gateway can perform the operation. For a fix, run the same reproducer before and after. Use in-process fakes for logic and the appropriate test tier for real boundaries. Explain the result, tradeoff, what was simulated and what remains unverified in the PR description. Scale the evidence to the change; no new form or raw logs are needed.

On follow-up, read all open threads, not just the overview. Reply with the revision and evidence or explain a disagreement. Check sibling callers and batch related fixes before pushing. If a problem recurs, revisit the design. Zero new findings is not zero open issues; the review and CI rules in [AGENTS.md](AGENTS.md) still apply.

## Validation before opening a pull request

Run the default tier locally. It includes hygiene lint and the Gateway and SSH/broker suites:

```bash
node tools/run-tests.mjs
```

Run `node tools/run-tests.mjs --tier container` for the routine, Inbox, and Thread custody integration tests. The default unit tier does not run those suites' live Hubs, Git worktrees, or spawned processes.

When modifying web UI markup or styles (`modules/gateway/web-ui.mjs`), also run Playwright UX alignment verification across desktop, narrow, and mobile viewports (Firefox + Chromium/Edge):

```bash
node tools/test-ui-layout.mjs
```

## Public repository hygiene

Keep all code, documentation, tests, and fixtures organization-neutral and portable:
- No hardcoded local user paths, machine names, credentials, tokens, or private infrastructure references.
- Use RFC 5737 (`192.0.2.0/24`) and `example.org` / `example.invalid` placeholders in tests and examples.
