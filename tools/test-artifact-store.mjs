import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { fileSource } from '../modules/gateway/backup-stream.mjs';

test('[os-boundary] verified file imports check incoming and stored bytes on deduplication', t => {
  const dir = mkdtempSync(join(tmpdir(), 'verified-cas-import-'));
  const root = join(dir, 'cas');
  const store = openArtifactStore(root);
  t.after(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const data = randomBytes(2 * 1024 * 1024 + 7);
  const expected = store.put(data);
  const { sha256 } = expected;
  const existing = join(root, 'blobs', sha256.slice(0, 2), sha256.slice(2, 4), sha256);
  const incoming = join(dir, 'incoming.blob');
  const corrupt = Buffer.from(data);
  corrupt[0] ^= 1;

  const fs = createRequire(import.meta.url)('node:fs');
  const original = { open: fs.openSync, read: fs.readSync, readFile: fs.readFileSync, close: fs.closeSync };
  const tracked = new Set();
  const mocks = [
    t.mock.method(fs, 'openSync', (path, ...args) => {
      const fd = original.open(path, ...args);
      if (path === existing || path === incoming) tracked.add(fd);
      return fd;
    }),
    t.mock.method(fs, 'closeSync', fd => { tracked.delete(fd); original.close(fd); }),
    t.mock.method(fs, 'readSync', (fd, buffer, offset, length, ...args) => {
      if (tracked.has(fd)) assert.ok(length <= 1024 * 1024, `Oversized artifact read: ${length}`);
      return original.read(fd, buffer, offset, length, ...args);
    }),
    t.mock.method(fs, 'readFileSync', (path, ...args) => {
      assert.ok(path !== existing && path !== incoming, 'Verification must not load a whole blob');
      return original.readFile(path, ...args);
    }),
  ];
  syncBuiltinESMExports();
  try {
    writeFileSync(incoming, corrupt);
    assert.throws(() => store.putVerifiedSource(fileSource(incoming), expected), /checksum mismatch/iu);
    assert.equal(store.stat(sha256).refCount, 1);

    writeFileSync(existing, corrupt);
    assert.throws(() => store.putVerifiedSource(fileSource(incoming), expected), /checksum mismatch/iu);
    assert.equal(store.stat(sha256).refCount, 1);

    writeFileSync(incoming, data);
    assert.equal(store.putVerifiedSource(fileSource(incoming), expected).deduplicated, true);
    assert.equal(store.stat(sha256).refCount, 2);
  } finally {
    for (const mock of mocks) mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(readFileSync(existing), data);
});
