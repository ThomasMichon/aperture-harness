import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createVenueProcessBoundary } from '../modules/ahp/process-boundary.mjs';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';
import { createWorkspaceFileTools } from '../modules/ahp/workspace-file-tools.mjs';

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

test('[os-boundary] projected file operations use inherited descriptors and reject symlink components', async () => {
  const root = mkdtempSync(join(process.env.APERTURE_CONTAINER_FIXTURE_ROOT, 'venue-files-'));
  const workerIdentity = { uid: 65534, gid: 65534 };
  let files;
  try {
    chownSync(root, workerIdentity.uid, workerIdentity.gid);
    const normal = join(root, 'regular');
    mkdirSync(normal);
    chownSync(normal, workerIdentity.uid, workerIdentity.gid);
    symlinkSync('regular', join(root, 'linked'));
    files = createWorkspaceFileTools(root, {
      workerIdentity,
      spawnContained(executable, args, options) { return spawn(executable, args, { ...options, ...workerIdentity }); },
    });
    await files.execute('create', { path: 'regular/note.txt', file_text: 'one\ntwo' });
    assert.equal(await files.execute('view', { path: 'regular/note.txt', view_range: [2, -1] }), 'two');
    await assert.rejects(files.execute('edit', { path: 'linked/note.txt', old_str: 'one', new_str: 'changed' }), /operation failed/u);
    await assert.rejects(files.execute('create', { path: 'linked/new.txt', file_text: 'example' }), /operation failed/u);
    symlinkSync('note.txt', join(normal, 'link.txt'));
    await assert.rejects(files.execute('view', { path: 'regular/link.txt' }), /operation failed/u);
    await files.execute('edit', { path: 'regular/note.txt', old_str: 'one', new_str: 'updated' });
    assert.equal(readFileSync(join(normal, 'note.txt'), 'utf8'), 'updated\ntwo');
    assert.equal(existsSync(join(normal, 'new.txt')), false);
  } finally {
    files?.close();
    rmSync(root, { recursive: true, force: true });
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
