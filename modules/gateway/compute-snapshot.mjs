import { closeSync, existsSync, lstatSync, openSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { assertSafeDatabasePaths } from './forum-store.mjs';

export const COMPUTE_POOL_SCHEMA_VERSION = 1;
const requiredTables = ['compute_profiles', 'compute_intents', 'compute_instances', 'compute_leases', 'subvenue_custody'];
const require = createRequire(import.meta.url);

function checkComputeDatabase(db) {
  const version = db.prepare("SELECT value FROM meta WHERE key = 'schemaVersion'").get()?.value;
  if (String(version) !== String(COMPUTE_POOL_SCHEMA_VERSION)) throw new Error('Unsupported compute SQLite schema version');
  const tables = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all().map(row => row.name));
  const integrity = db.prepare('PRAGMA quick_check').all();
  if (requiredTables.some(name => !tables.has(name)) || integrity.length !== 1 || integrity[0].quick_check !== 'ok') {
    throw new Error('Compute SQLite snapshot failed its integrity check');
  }
}

export function openComputeSnapshotSource(path) {
  path = resolve(path);
  assertSafeDatabasePaths(path);
  if (!lstatSync(path).isFile()) throw new Error('Compute SQLite source must be a regular file');
  const { DatabaseSync } = require('node:sqlite');
  return new DatabaseSync(path, { readOnly: true });
}

export function validateComputeSnapshot(path) {
  const db = openComputeSnapshotSource(path);
  try { checkComputeDatabase(db); } finally { db.close(); }
}

export function snapshotComputeConnection(db, target) {
  target = resolve(target);
  assertSafeDatabasePaths(target);
  const fd = openSync(target, 'wx', 0o600);
  try {
    closeSync(fd);
    db.prepare('VACUUM INTO ?').run(target);
    validateComputeSnapshot(target);
  } catch (err) {
    rmSync(target, { force: true });
    throw err;
  }
  return true;
}

export function snapshotComputeDatabase(source, target) {
  source = resolve(source);
  assertSafeDatabasePaths(source);
  if (!existsSync(source)) return false;
  const db = openComputeSnapshotSource(source);
  try { return snapshotComputeConnection(db, target); } finally { db.close(); }
}
