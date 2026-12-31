---
name: checking-aperture-release
description: 'Checks whether a merged Aperture Harness dev PR reached current, main, stable, or the locally active Switchframe slot.'
---

Use read-only checks. Given a PR number and target track, verify that the PR merged into `dev` in `ThomasMichon/aperture-harness` and record its merge commit SHA, not the feature branch SHA. Use the public repository account for GitHub lookups.

1. Resolve the requested track tip to a commit. `current` and `main` should agree; report any mismatch. Check `stable` separately. Read the promoted tip's `Source-Dev-SHA` trailer (`git show -s --format='%(trailers:key=Source-Dev-SHA,valueonly)' <track-tip>`) and verify ancestry with `git merge-base --is-ancestor <merge-sha> <source-dev-sha>`. Promotion makes a new commit, so do not compare the PR merge SHA directly with the track tip. A promotion that leaves the release files unchanged may advance `refs/aperture/last-promoted-dev` without making a new release commit; report that separately from artifact evidence.
2. In `switchframe status --json`, compare `suites["aperture-harness"].installed.commit` with the verified release commit. If they differ, use the installed commit's promotion trailer to check whether that older or pinned slot already includes the PR. Do not treat `installed.revision` as a Git commit, or assume a local override without a commit matches a published release. Check readiness for the selected generation where applicable.
3. Report each track and the local result separately: **merged, pending promotion** if the track predates the merge; **promoted, pending rollout** if the track includes it but the requested release is not active on the machine; **live** if the selected slot includes it and the relevant peers are ready in that generation. Report unknown evidence or unhealthy peers explicitly. A newer release can be pending rollout while the change itself is already live.

Include the verified SHAs and any evidence gaps. Do not change tracks, trigger an update, or roll back during a release check.
