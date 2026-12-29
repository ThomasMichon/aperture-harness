import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, chownSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createVenueProcessBoundary } from '../modules/ahp/process-boundary.mjs';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';

test('[os-boundary] container process-group termination', async () => {
  const boundary = createVenueProcessBoundary({ venueId: 'venue-proc-container-test' });
  const child = boundary.spawnContained(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
  try {
    assert.ok(boundary.getLivePids().includes(child.pid));
    await boundary.terminateAll({ graceMs: 1000 });
    assert.deepEqual(boundary.getLivePids(), []);
  } finally {
    await boundary.terminateAll({ graceMs: 1000 });
  }
});

test('[os-boundary] worker Git can provision from a supervisor-owned source with scoped trust', async () => {
  const root = mkdtempSync(join(process.env.APERTURE_CONTAINER_FIXTURE_ROOT, 'venue-supervisor-'));
  const anchor = join(root, 'anchor');
  const workerIdentity = { uid: 65534, gid: 65534 };
  let allocator;
  try {
    chmodSync(root, 0o755);
    const git = (...args) => execFileSync('git', args, { stdio: 'pipe' });
    git('init', '-q', anchor);
    writeFileSync(join(anchor, 'README.md'), '# Example\n');
    git('-C', anchor, 'add', 'README.md');
    git('-C', anchor, 'config', 'core.logAllRefUpdates', 'true');
    git('-C', anchor, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'Initial commit');
    for (const dir of ['.git', '.git/refs/heads', '.git/logs/refs/heads']) {
      const path = join(anchor, dir);
      chownSync(path, process.getuid(), workerIdentity.gid);
      chmodSync(path, 0o775);
    }
    allocator = createWorktreeAllocator({
      worktreesRoot: join(root, 'worktrees'), hostFenceDir: join(root, 'locks'), workerIdentity,
      sources: [{ sourceId: 'test', repo: 'example/repo', path: anchor, kind: 'worktree-root' }],
      launchVenue: async () => ({ tools: [], async dispose() {} }),
    });
    const result = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'test' });
    assert.equal(result.ok, true, result.message);
    assert.ok(existsSync(join(result.workspace, 'README.md')));
    assert.ok(existsSync(join(anchor, '.git', 'logs', 'refs', 'heads', result.branch)));
  } finally {
    await allocator?.disposeAll();
    rmSync(root, { recursive: true, force: true });
  }
});
