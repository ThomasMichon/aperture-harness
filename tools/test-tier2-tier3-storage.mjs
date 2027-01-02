import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { buildDefaultGatewayHubConfig } from '../modules/gantry/fleet.mjs';
import { createArtifactApiHandler, openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { openWorkingWiki } from '../modules/gateway/working-wiki.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 7.2 Tier 2 Content-Addressed Object Store & Tier 3 Local Working Wiki', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('[os-boundary] Tier 2 CAS enforces SHA-256 dedup, scope isolation, backup export pins, TTL GC, and checksum verification', () => {
    const dir = makeTmp('tier2-cas-');
    let clock = Date.parse('2026-12-28T12:00:00.000Z');
    const store = openArtifactStore(join(dir, 'cas'), { nowMs: () => clock });
    try {
      const payload = Buffer.from('Gateway execution attachment payload bytes', 'utf8');
      const p1 = store.put(payload, { scopeKey: 'fleet-a', mediaType: 'text/plain', retentionClass: 'non-regenerable' });
      const p2 = store.put(payload, { scopeKey: 'fleet-a', mediaType: 'application/json', retentionClass: 'cache', ttlSec: 30 });
      assert.equal(p1.deduplicated, false);
      assert.equal(p2.deduplicated, true);
      assert.equal(p2.retentionClass, 'non-regenerable', 'Deduplicated put must return persisted durability class');
      assert.equal(p2.mediaType, 'text/plain', 'Deduplicated put must return persisted mediaType');
      assert.equal(p2.expiresAt, null, 'Deduplicated put must return persisted non-expiring TTL');
      assert.equal(p1.sha256, p2.sha256);
      assert.equal(store.stats().blobs, 1, 'Identical uploads must deduplicate to 1 CAS blob');

      // Scope isolation: fleet-b cannot read fleet-a's artifact until fleet-b also references it.
      assert.equal(store.get(p1.sha256, { scopeKey: 'fleet-b' }), null);

      // Cache object with 60s TTL; backup pin excludes cache by default and pins non-regenerable objects.
      const cacheObj = store.put(Buffer.from('rebuildable-cache'), {
        scopeKey: 'fleet-a',
        retentionClass: 'cache',
        ttlSec: 60,
      });
      const pin = store.pinForBackup('backup-cut-1', { scopeKey: 'fleet-a', includeCache: false });
      assert.deepEqual(pin.hashes, [p1.sha256]);

      // Even if fleet-a deletes p1 while pinned by backup export, blob bytes survive until unpin + GC!
      const pinRetry = store.pinForBackup('backup-cut-1', { scopeKey: 'fleet-a', includeCache: false });
      assert.equal(pinRetry.reusedCut, true);
      assert.deepEqual(pinRetry.hashes, [p1.sha256]);
      const delPinned = store.remove(p1.sha256, { scopeKey: 'fleet-a' });
      assert.equal(delPinned.deleted, true);
      assert.equal(delPinned.blobReclaimed, false, 'Pinned blob must NOT be unlinked during active backup export');

      // Advance clock past cache TTL: GC reclaims expired cache blob while keeping pinned blob intact.
      clock += 120_000;
      const gc1 = store.runGc();
      assert.equal(gc1.expiredRefs, 1);
      assert.deepEqual(gc1.reclaimedHashes, [cacheObj.sha256]);
      assert.equal(store.stats().blobs, 1);

      // Unpin backup export -> next GC reclaims the unreferenced blob cleanly.
      store.unpin('backup-cut-1');
      const gc2 = store.runGc();
      assert.deepEqual(gc2.reclaimedHashes, [p1.sha256]);
      assert.equal(store.stats().blobs, 0);

      // Bit-rot / tampering check fails closed on read and verifyAll().
      const fresh = store.put(Buffer.from('immutable-bytes'), { scopeKey: 'fleet-a' });
      assert.equal(store.verifyAll().ok, true);
      const blobFile = join(dir, 'cas', 'blobs', fresh.sha256.slice(0, 2), fresh.sha256.slice(2, 4), fresh.sha256);
      writeFileSync(blobFile, 'corrupted-bytes');
      assert.throws(() => store.get(fresh.sha256, { scopeKey: 'fleet-a' }), /checksum mismatch/iu);
      assert.equal(store.verifyAll().ok, false);
    } finally {
      store.close();
    }
  });

  test('[os-boundary] Tier 2 /api/v1/artifacts HTTP handler supports POST, HEAD, GET, DELETE, and admin GC', async () => {
    const dir = makeTmp('tier2-http-');
    const store = openArtifactStore(join(dir, 'cas'));
    const handler = createArtifactApiHandler(store, {
      authenticate: (req) => {
        if (req.headers['x-test-role'] === 'admin') return { scopeKey: 'fleet-http', admin: true, canWrite: true };
        if (req.headers['x-test-role'] === 'user') return { scopeKey: 'fleet-http', admin: false, canWrite: true };
        return null;
      },
    });
    const server = http.createServer((req, res) => { handler(req, res); });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      const unauth = await fetch(`${base}/api/v1/artifacts`, { method: 'POST', body: 'hi' });
      assert.equal(unauth.status, 401);

      const up = await fetch(`${base}/api/v1/artifacts?retention=non-regenerable`, {
        method: 'POST',
        headers: { 'x-test-role': 'user', 'content-type': 'text/plain' },
        body: 'artifact-http-body',
      });
      assert.equal(up.status, 201);
      const meta = await up.json();
      assert.equal(meta.ok, true);

      const head = await fetch(`${base}/api/v1/artifacts/${meta.sha256}`, {
        method: 'HEAD',
        headers: { 'x-test-role': 'user' },
      });
      assert.equal(head.status, 200);
      assert.equal(head.headers.get('etag'), `"${meta.sha256}"`);

      const dl = await fetch(`${base}/api/v1/artifacts/${meta.sha256}`, {
        headers: { 'x-test-role': 'user' },
      });
      assert.equal(dl.status, 200);
      assert.equal(await dl.text(), 'artifact-http-body');

      const gcDenied = await fetch(`${base}/api/v1/artifacts/gc`, {
        method: 'POST',
        headers: { 'x-test-role': 'user' },
      });
      assert.equal(gcDenied.status, 403);

      const gcOk = await fetch(`${base}/api/v1/artifacts/gc`, {
        method: 'POST',
        headers: { 'x-test-role': 'admin' },
      });
      assert.equal(gcOk.status, 200);

      const del = await fetch(`${base}/api/v1/artifacts/${meta.sha256}`, {
        method: 'DELETE',
        headers: { 'x-test-role': 'user' },
      });
      assert.equal(del.status, 200);
    } finally {
      await new Promise(r => server.close(r));
      store.close();
    }

    // Live Gateway Hub integration: verify createGatewayHub mounts /api/v1/artifacts cleanly.
    const hubDir = makeTmp('tier2-hub-');
    const collidingDigest = createHash('sha256').update('a+b', 'utf8').digest('hex').slice(0, 32);
    const hub = createGatewayHub({
      artifactStoreDir: join(hubDir, 'cas'),
      statePolicy: { writeRoles: ['user', 'admin'] },
      verifyAuth: async ({ auth }) => {
        if (auth?.token === 'tok-scope-a') return { ok: true, principal: 'op-1', scopeKey: 'tenant-a', roles: ['user'] };
        if (auth?.token === 'tok-readonly-a') return { ok: true, principal: 'op-1', scopeKey: 'tenant-a', roles: ['readonly'] };
        if (auth?.token === 'tok-scope-b') return { ok: true, principal: 'op-1', scopeKey: 'tenant-b', roles: ['user'] };
        if (auth?.token === 'tok-plus') return { ok: true, principal: 'a+b', roles: ['user'] };
        if (auth?.token === 'tok-literal') return { ok: true, principal: `principal:${collidingDigest}`, roles: ['user'] };
        return { ok: false };
      },
    });
    const addr = await hub.listen(0, '127.0.0.1');
    try {
      const hubUp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-scope-a', 'content-type': 'text/plain' },
        body: 'via-gateway-hub',
      });
      assert.equal(hubUp.status, 201);
      const hubMeta = await hubUp.json();
      const hubGet = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${hubMeta.sha256}`, {
        headers: { authorization: 'Bearer tok-scope-a' },
      });
      assert.equal(hubGet.status, 200);
      assert.equal(await hubGet.text(), 'via-gateway-hub');

      // Read-only token in the same scope can GET, but MUST receive 403 on POST and DELETE!
      const roGet = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${hubMeta.sha256}`, {
        headers: { authorization: 'Bearer tok-readonly-a' },
      });
      assert.equal(roGet.status, 200);
      const roPost = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-readonly-a', 'content-type': 'text/plain' },
        body: 'blocked-readonly',
      });
      assert.equal(roPost.status, 403);
      const roDel = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${hubMeta.sha256}`, {
        method: 'DELETE',
        headers: { authorization: 'Bearer tok-readonly-a' },
      });
      assert.equal(roDel.status, 403);

      // Same principal under a different verified scopeKey MUST NOT access tenant-a's artifact.
      const crossScope = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${hubMeta.sha256}`, {
        headers: { authorization: 'Bearer tok-scope-b' },
      });
      assert.equal(crossScope.status, 404);

      // Cross-scope upload of identical bytes must report 201 (deduplicated: false) so another tenant cannot probe content existence.
      const crossUp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-scope-b', 'content-type': 'text/plain' },
        body: 'via-gateway-hub',
      });
      assert.equal(crossUp.status, 201);
      assert.equal((await crossUp.json()).deduplicated, false);

      // Principal 'a+b' and literal 'principal:<digest>' MUST NOT collide in artifact namespace.
      const plusUp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-plus', 'content-type': 'text/plain' },
        body: 'plus-secret',
      });
      assert.equal(plusUp.status, 201);
      const plusMeta = await plusUp.json();
      const literalGet = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${plusMeta.sha256}`, {
        headers: { authorization: 'Bearer tok-literal' },
      });
      assert.equal(literalGet.status, 404);

      // Active HTML/SVG uploads are served strictly as sandboxed downloads (`attachment` + CSP + application/octet-stream).
      const htmlUp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts`, {
        method: 'POST',
        headers: { authorization: 'Bearer tok-scope-a', 'content-type': 'text/html' },
        body: '<script>alert(1)</script>',
      });
      assert.equal(htmlUp.status, 201);
      const htmlMeta = await htmlUp.json();
      const htmlGet = await fetch(`http://127.0.0.1:${addr.port}/api/v1/artifacts/${htmlMeta.sha256}`, {
        headers: { authorization: 'Bearer tok-scope-a' },
      });
      assert.equal(htmlGet.status, 200);
      assert.equal(htmlGet.headers.get('content-type'), 'application/octet-stream');
      assert.match(htmlGet.headers.get('content-disposition') || '', /^attachment;/u);
      assert.match(htmlGet.headers.get('content-security-policy') || '', /default-src 'none'/u);

      // Safe-start schema compatibility: opening a future schemaVersion=2 store succeeds read-only and blocks writes.
      const v2Dir = makeTmp('tier2-v2-');
      const seedStore = openArtifactStore(join(v2Dir, 'cas'));
      seedStore.put(Buffer.from('v1-record'), { scopeKey: 's1' });
      seedStore.close();
      const { DatabaseSync } = await import('node:sqlite');
      const rawDb = new DatabaseSync(join(v2Dir, 'cas', 'artifacts.sqlite'));
      rawDb.prepare("UPDATE meta SET value = '2' WHERE key = 'schemaVersion'").run();
      rawDb.close();
      const roFuture = openArtifactStore(join(v2Dir, 'cas'));
      try {
        assert.equal(roFuture.safeStartReadOnly, true);
        assert.throws(() => roFuture.put(Buffer.from('blocked'), { scopeKey: 's1' }), /safe-start/iu);
      } finally {
        roFuture.close();
      }

      // Gateway deployment config wires artifactStoreDir by default, honors explicit disabling, and mounts volume when enabled.
      const deployCfg = buildDefaultGatewayHubConfig({ state: true });
      assert.equal(deployCfg.artifactStoreDir, '/var/lib/aperture-gateway/artifacts');
      const disabledCfg = buildDefaultGatewayHubConfig({ state: true, artifactStoreDir: false });
      assert.equal(disabledCfg.artifactStoreDir, undefined);
    } finally {
      await hub.close();
    }
  });

  let sharedWiki = null;
  let sharedC1 = null;
  let sharedC2 = null;

  test('[os-boundary] Tier 3 Working Wiki commits atomically in bare Git with optimistic concurrency', () => {
    const dir = makeTmp('tier3-wiki-shared-');
    const repoDir = join(dir, 'working-wiki.git');
    sharedWiki = openWorkingWiki(repoDir);

    sharedC1 = sharedWiki.putPage('topics/brief.md', 'Section A: clean.\n\nSection B: baseline.\n', {
      message: 'Seed gateway storage dossier',
    });
    assert.equal(sharedC1.committed, true);
    assert.equal(sharedWiki.getPage('topics/brief.md').content, 'Section A: clean.\n\nSection B: baseline.\n');

    // Optimistic concurrency rejects stale expectedCommitOid.
    assert.throws(() => sharedWiki.putPage('topics/brief.md', 'stale', {
      expectedCommitOid: '0'.repeat(40),
    }), /conflict/iu);

    sharedC2 = sharedWiki.putPage('topics/brief.md', 'Section A: degraded.\n\nSection B: baseline.\n', { expectedCommitOid: sharedC1.commitOid });
  });

  test('[os-boundary] Tier 3 Working Wiki diffs across commits', () => {
    const c3 = sharedWiki.putPage('topics/brief.md', 'Section A: degraded.\n\nSection B: baseline.\n\nSection C: later valid addition.\n', { expectedCommitOid: sharedC2.commitOid });
    assert.equal(c3.commitOid.length, 40);
    const d = sharedWiki.diff(sharedC1.commitOid, sharedC2.commitOid, { path: 'topics/brief.md' });
    assert.ok(d.includes('-Section A: clean.'));
    assert.ok(d.includes('+Section A: degraded.'));
  });

  test('[os-boundary] Tier 3 Working Wiki 3-way reverts degraded edits while preserving later unrelated edits', () => {
    const rev = sharedWiki.revertCommit(sharedC2.commitOid, { reason: 'distiller degraded section A' });
    assert.equal(rev.reverted, true);
    const afterText = sharedWiki.getPage('topics/brief.md').content;
    assert.ok(afterText.includes('Section A: clean.'), 'Reverted section A must be restored');
    assert.ok(afterText.includes('Section C: later valid addition.'), 'Later unrelated edits must be preserved by 3-way revert');
    assert.equal(sharedWiki.history('topics/brief.md').length, 4, 'Audit history must remain intact after revert');
  });

  test('[os-boundary] Tier 3 Working Wiki exports read-only Search docs, creates verified git bundles, and refuses remotes', () => {
    const dir = makeTmp('tier3-wiki-bundle-');
    const docs = sharedWiki.readIndexableDocuments({ prefix: 'topics' });
    assert.equal(docs.length, 1);
    assert.equal(docs[0].path, 'topics/brief.md');

    const bundleOut = join(dir, 'backup', 'wiki.bundle');
    const bundled = sharedWiki.createBundle(bundleOut);
    assert.equal(bundled.bundled, true);
    assert.equal(existsSync(bundleOut), true);

    // Guardrail: adding an external Git remote (direct, [include], config.worktree, or commondir) must fail closed,
    // and chained symbolic HEAD refs must still resolve recursively to refs/heads/*.
    const includeDir = makeTmp('tier3-wiki-include-');
    const incWiki = openWorkingWiki(join(includeDir, 'wiki.git'));
    writeFileSync(join(includeDir, 'extra.gitconfig'), '[remote "sneaky"]\n\turl = https://example.invalid/sneaky.git\n');
    writeFileSync(join(incWiki.repoDir, 'config'), `${readFileSync(join(incWiki.repoDir, 'config'), 'utf8')}\n[include]\n\tpath = ${join(includeDir, 'extra.gitconfig').replaceAll('\\', '/')}\n`);
    assert.throws(() => incWiki.putPage('topics/other.md', 'nope'), /zero Git remotes/iu);

    const wtCfgDir = makeTmp('tier3-wiki-wtcfg-');
    const wtWiki = openWorkingWiki(join(wtCfgDir, 'wiki.git'));
    spawnSync('git', ['--git-dir', wtWiki.repoDir, 'config', 'core.repositoryformatversion', '1'], { windowsHide: true });
    spawnSync('git', ['--git-dir', wtWiki.repoDir, 'config', 'extensions.worktreeConfig', 'true'], { windowsHide: true });
    writeFileSync(join(wtWiki.repoDir, 'config.worktree'), '[remote "wt-sneaky"]\n\turl = https://example.invalid/wt.git\n');
    assert.throws(() => wtWiki.putPage('topics/other.md', 'nope'), /zero Git remotes/iu);

    const chainDir = makeTmp('tier3-wiki-chain-');
    const chainRepo = join(chainDir, 'wiki.git');
    const seedChain = openWorkingWiki(chainRepo);
    seedChain.putPage('topics/chain.md', '# Chained\n');
    spawnSync('git', ['--git-dir', chainRepo, 'symbolic-ref', 'refs/wiki/current', 'refs/heads/main'], { windowsHide: true });
    spawnSync('git', ['--git-dir', chainRepo, 'symbolic-ref', 'HEAD', 'refs/wiki/current'], { windowsHide: true });
    const reopenedChain = openWorkingWiki(chainRepo);
    assert.equal(reopenedChain.branch, 'refs/heads/main');
    assert.match(reopenedChain.getPage('topics/chain.md').content, /Chained/u);

    spawnSync('git', ['--git-dir', sharedWiki.repoDir, 'remote', 'add', 'origin', 'https://example.invalid/forbidden.git'], { windowsHide: true });
    assert.throws(() => sharedWiki.putPage('topics/other.md', 'nope'), /zero Git remotes/iu);
  });
});
