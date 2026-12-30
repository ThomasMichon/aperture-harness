import { closeSync, existsSync, lstatSync, mkdirSync, openSync, realpathSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const AUTHORITY_RESTORE_GUARD_FILENAME = '.authority-restore.sqlite';

export function holdAuthorityRestoreGuard(directory, { restore = false } = {}) {
  const path = join(directory, AUTHORITY_RESTORE_GUARD_FILENAME);
  try { closeSync(openSync(path, 'wx', 0o600)); }
  catch (err) { if (err.code !== 'EEXIST') throw err; }
  for (const candidate of [path, `${path}-journal`]) {
    const identity = lstatSync(candidate, { throwIfNoEntry: false });
    if (identity && (!identity.isFile() || identity.nlink !== 1)) throw new Error('Unsafe authority restore guard path');
  }

  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout = 0');
    if (db.prepare('PRAGMA journal_mode').get().journal_mode !== 'delete') {
      throw new Error('Authority restore guard requires rollback journaling');
    }
    // A rollback-mode reader holds a shared lock until close, even on an empty database.
    // Restore excludes all such handles without keeping a handle on a file it must rename.
    if (restore) db.exec('BEGIN EXCLUSIVE');
    else {
      db.exec('BEGIN');
      db.prepare('SELECT COUNT(*) FROM sqlite_schema').get();
      if (existsSync(join(directory, '.restore-transition.json'))) {
        throw new Error('Incomplete restore transition; recover before opening Gateway authority');
      }
    }
    return db;
  } catch (err) {
    db.close();
    if (err.errcode === 5 || err.errcode === 6) {
      throw new Error(restore ? 'Cannot restore while incumbent Gateway authority handles are open; stop the Gateway first'
        : 'Gateway authority is unavailable during restore', { cause: err });
    }
    throw err;
  }
}

export function withAuthorityDatabase(dbPath, open) {
  if (dbPath === ':memory:') return open(() => {});
  const absolute = resolve(dbPath);
  const parent = dirname(absolute);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const identity = lstatSync(absolute, { throwIfNoEntry: false });
  if (identity && (!identity.isFile() || identity.nlink !== 1)) throw new Error('Unsafe authority database path');
  const guard = holdAuthorityRestoreGuard(realpathSync(parent));
  try { return open(() => guard.close()); }
  catch (err) {
    guard.close();
    throw err;
  }
}
