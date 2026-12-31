import { existsSync, lstatSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertSafeDatabasePaths } from './forum-store.mjs';

const require = createRequire(import.meta.url);

export function withExistingCompanionReader(source, read, makeError, unavailableCode) {
  if (!source) return read(null);
  const path = resolve(source);
  assertSafeDatabasePaths(path, makeError);
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const stat = lstatSync(path + suffix, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) {
      throw makeError('unsafe-path', 'SQLite requires regular, unlinked storage files');
    }
  }
  const original = lstatSync(path, { throwIfNoEntry: false, bigint: true });
  if (!original) return read(null);
  const wal = () => lstatSync(`${path}-wal`, { throwIfNoEntry: false })?.size;
  const journal = () => existsSync(`${path}-journal`);
  const hasWal = Boolean(wal());
  if (journal() || (hasWal && !existsSync(`${path}-shm`))) {
    throw makeError(unavailableCode, 'Companion store requires writer recovery before it can be read');
  }
  const uri = pathToFileURL(path);
  if (!hasWal) uri.searchParams.set('immutable', '1');
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(uri, { readOnly: true });
  try {
    const result = read(db);
    if (!hasWal) {
      const current = lstatSync(path, { throwIfNoEntry: false, bigint: true });
      if (!current || current.dev !== original.dev || current.ino !== original.ino
        || current.mtimeNs !== original.mtimeNs || current.size !== original.size || wal() || journal()) {
        throw makeError(unavailableCode, 'Companion store changed while reading; retry the read');
      }
    }
    return result;
  } finally { db.close(); }
}
