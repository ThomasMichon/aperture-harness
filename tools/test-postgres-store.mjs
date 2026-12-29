import assert from 'node:assert/strict';
import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  buildPostgresRunArgs, buildPostgresSiblingSpec, computePostgresConfigHash,
} from '../modules/gantry/postgres.mjs';
import {
  applyRelationalMigrations, validateMigrationPlan,
} from '../modules/gateway/pg-migrations.mjs';
import {
  createSqliteExecutor, migrateEmbeddedJsonToRelationalStore, openRelationalGatewayStore,
} from '../modules/gateway/pg-state-store.mjs';
import { createPgWireClient, parsePgConnectionUrl } from '../modules/gateway/pg-wire.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function frameServerMsg(typeChar, payload = Buffer.alloc(0)) {
  const out = Buffer.allocUnsafe(1 + 4 + payload.length);
  out[0] = typeChar.charCodeAt(0);
  out.writeInt32BE(4 + payload.length, 1);
  if (payload.length) payload.copy(out, 5);
  return out;
}

function encodeCString(s) {
  return Buffer.concat([Buffer.from(s, 'utf8'), Buffer.from([0])]);
}

function buildRowDesc(cols) {
  const parts = [Buffer.allocUnsafe(2)];
  parts[0].writeInt16BE(cols.length, 0);
  for (const col of cols) {
    const meta = Buffer.alloc(18);
    meta.writeInt32BE(col.typeOid || 25, 6);
    parts.push(encodeCString(col.name), meta);
  }
  return frameServerMsg('T', Buffer.concat(parts));
}

function buildDataRow(vals) {
  const parts = [Buffer.allocUnsafe(2)];
  parts[0].writeInt16BE(vals.length, 0);
  for (const v of vals) {
    const lenBuf = Buffer.allocUnsafe(4);
    if (v === null || v === undefined) {
      lenBuf.writeInt32BE(-1, 0);
      parts.push(lenBuf);
    } else {
      const b = Buffer.from(String(v), 'utf8');
      lenBuf.writeInt32BE(b.length, 0);
      parts.push(lenBuf, b);
    }
  }
  return frameServerMsg('D', Buffer.concat(parts));
}

/**
 * Minimal real-TCP PostgreSQL Wire Protocol v3.0 test server supporting authentic SCRAM-SHA-256
 * SASL handshake, Simple Query, Extended Query (Parse/Bind/Describe/Execute/Sync), and advisory locks.
 */
function startMockPgServer({ expectedPassword = 'pg-test-secret-value' } = {}) {
  // Model real PostgreSQL session-level reentrant advisory locks:
  // lockOwners: key -> { sessionId, count }, automatically released on socket disconnect.
  const lockOwners = new Map();
  let nextSessionId = 1;
  const server = net.createServer((sock) => {
    const sessionId = nextSessionId++;
    let buf = Buffer.alloc(0);
    let startupDone = false;
    let scram = null;
    let pendingSql = '';
    let pendingParams = [];

    sock.on('close', () => {
      for (const [k, owner] of lockOwners.entries()) {
        if (owner.sessionId === sessionId) lockOwners.delete(k);
      }
    });

    const salt = randomBytes(16);
    const iter = 4096;
    const saltedPwd = pbkdf2Sync(expectedPassword, salt, iter, 32, 'sha256');
    const clientKey = createHmac('sha256', saltedPwd).update('Client Key').digest();
    const storedKey = createHash('sha256').update(clientKey).digest();
    const serverKey = createHmac('sha256', saltedPwd).update('Server Key').digest();

    function sendReady() {
      sock.write(frameServerMsg('Z', Buffer.from('I', 'ascii')));
    }

    function sendError(msg, code = '42000') {
      const payload = Buffer.concat([
        Buffer.from('S', 'ascii'), encodeCString('ERROR'),
        Buffer.from('C', 'ascii'), encodeCString(code),
        Buffer.from('M', 'ascii'), encodeCString(msg),
        Buffer.from([0]),
      ]);
      sock.write(frameServerMsg('E', payload));
    }

    function handleQuery(sql, params) {
      if (sql.includes('pg_try_advisory_lock')) {
        const key = String(params[0] ?? '0');
        const existing = lockOwners.get(key);
        let ok = false;
        if (!existing) {
          lockOwners.set(key, { sessionId, count: 1 });
          ok = true;
        } else if (existing.sessionId === sessionId) {
          existing.count += 1;
          ok = true;
        }
        sock.write(Buffer.concat([
          buildRowDesc([{ name: 'locked', typeOid: 16 }]),
          buildDataRow([ok ? 't' : 'f']),
          frameServerMsg('C', encodeCString('SELECT 1')),
        ]));
        return;
      }
      if (sql.includes('pg_advisory_unlock')) {
        const key = String(params[0] ?? '0');
        const existing = lockOwners.get(key);
        let ok = false;
        if (existing && existing.sessionId === sessionId) {
          existing.count -= 1;
          if (existing.count <= 0) lockOwners.delete(key);
          ok = true;
        }
        sock.write(Buffer.concat([
          buildRowDesc([{ name: 'unlocked', typeOid: 16 }]),
          buildDataRow([ok ? 't' : 'f']),
          frameServerMsg('C', encodeCString('SELECT 1')),
        ]));
        return;
      }
      if (sql.includes('SELECT $1::text AS echo')) {
        sock.write(Buffer.concat([
          buildRowDesc([{ name: 'echo', typeOid: 25 }, { name: 'n', typeOid: 23 }]),
          buildDataRow([params[0] ?? null, params[1] ?? '0']),
          frameServerMsg('C', encodeCString('SELECT 1')),
        ]));
        return;
      }
      if (sql.includes('TRIGGER_ERR')) {
        sendError('forced test error', 'P0001');
        return;
      }
      sock.write(frameServerMsg('C', encodeCString('OK')));
    }

    sock.on('data', (chunk) => {
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      while (true) {
        if (!startupDone) {
          if (buf.length < 4) return;
          const len = buf.readInt32BE(0);
          if (buf.length < len) return;
          buf = buf.subarray(len);
          startupDone = true;
          // Challenge client with AuthenticationSASL (SCRAM-SHA-256)
          const p = Buffer.allocUnsafe(4);
          p.writeInt32BE(10, 0);
          sock.write(frameServerMsg('R', Buffer.concat([p, encodeCString('SCRAM-SHA-256'), Buffer.from([0])])));
          continue;
        }
        if (buf.length < 5) return;
        const type = String.fromCharCode(buf[0]);
        const len = buf.readInt32BE(1);
        if (buf.length < 1 + len) return;
        const payload = buf.subarray(5, 1 + len);
        buf = buf.subarray(1 + len);

        if (type === 'p') {
          if (!scram) {
            const z = payload.indexOf(0);
            const clientFirstLen = payload.readInt32BE(z + 1);
            const clientFirst = payload.subarray(z + 5, z + 5 + clientFirstLen).toString('utf8');
            const bare = clientFirst.replace(/^n,,/u, '');
            const cNonce = bare.match(/r=([^,]+)/u)[1];
            const sNonce = `${cNonce}${randomBytes(12).toString('base64')}`;
            const serverFirst = `r=${sNonce},s=${salt.toString('base64')},i=${iter}`;
            scram = { bare, serverFirst, sNonce };
            const code = Buffer.allocUnsafe(4);
            code.writeInt32BE(11, 0);
            sock.write(frameServerMsg('R', Buffer.concat([code, Buffer.from(serverFirst, 'utf8')])));
          } else {
            const clientFinal = payload.toString('utf8');
            const withoutProof = clientFinal.replace(/,p=.*$/u, '');
            const proofB64 = clientFinal.match(/,p=(.*)$/u)[1];
            const authMsg = `${scram.bare},${scram.serverFirst},${withoutProof}`;
            const clientSig = createHmac('sha256', storedKey).update(authMsg).digest();
            const proofBuf = Buffer.from(proofB64, 'base64');
            const recoveredKey = Buffer.allocUnsafe(proofBuf.length);
            for (let i = 0; i < proofBuf.length; i++) recoveredKey[i] = proofBuf[i] ^ clientSig[i];
            const recoveredStored = createHash('sha256').update(recoveredKey).digest();
            if (!recoveredStored.equals(storedKey)) {
              sendError('password authentication failed', '28P01');
              sock.end();
              return;
            }
            const serverSig = createHmac('sha256', serverKey).update(authMsg).digest().toString('base64');
            const c12 = Buffer.allocUnsafe(4); c12.writeInt32BE(12, 0);
            const c0 = Buffer.allocUnsafe(4); c0.writeInt32BE(0, 0);
            sock.write(Buffer.concat([
              frameServerMsg('R', Buffer.concat([c12, Buffer.from(`v=${serverSig}`, 'utf8')])),
              frameServerMsg('R', c0),
            ]));
            sendReady();
          }
        } else if (type === 'Q') {
          const sql = payload.subarray(0, payload.length - 1).toString('utf8');
          handleQuery(sql, []);
          sendReady();
        } else if (type === 'P') {
          const z1 = payload.indexOf(0);
          const z2 = payload.indexOf(0, z1 + 1);
          pendingSql = payload.subarray(z1 + 1, z2).toString('utf8');
          sock.write(frameServerMsg('1'));
        } else if (type === 'B') {
          const z1 = payload.indexOf(0);
          const z2 = payload.indexOf(0, z1 + 1);
          let off = z2 + 1;
          const fmtCount = payload.readInt16BE(off); off += 2 + fmtCount * 2;
          const pCount = payload.readInt16BE(off); off += 2;
          pendingParams = [];
          for (let i = 0; i < pCount; i++) {
            const pLen = payload.readInt32BE(off); off += 4;
            if (pLen < 0) pendingParams.push(null);
            else {
              pendingParams.push(payload.subarray(off, off + pLen).toString('utf8'));
              off += pLen;
            }
          }
          sock.write(frameServerMsg('2'));
        } else if (type === 'D') {
          // Describe handled in Execute response
        } else if (type === 'E') {
          handleQuery(pendingSql, pendingParams);
        } else if (type === 'S') {
          sendReady();
        } else if (type === 'X') {
          sock.end();
        }
      }
    });
  });

  return new Promise((resolveStart) => {
    server.listen(0, '127.0.0.1', () => {
      resolveStart({ server, port: server.address().port });
    });
  });
}

describe('Phase 7.1 Tier 1 PostgreSQL control store, expand-and-contract migrations, and single-writer drain', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('zero-dependency PostgreSQL Wire Protocol v3 client authenticates via SCRAM-SHA-256 and runs parameterized queries & advisory locks', async () => {
    const mock = await startMockPgServer({ expectedPassword: 'scram-demo-password' });
    try {
      const parsed = parsePgConnectionUrl(`postgresql://aperture:scram-demo-password@127.0.0.1:${mock.port}/aperture_gw`);
      assert.equal(parsed.displayUrl, `postgresql://aperture@127.0.0.1:${mock.port}/aperture_gw`);
      assert.ok(!parsed.displayUrl.includes('scram-demo-password'), 'displayUrl must never leak credentials');
      const v6Parsed = parsePgConnectionUrl('postgresql://aperture@[::1]:5432/my%20db');
      assert.equal(v6Parsed.host, '::1');
      assert.equal(v6Parsed.database, 'my db');
      assert.equal(v6Parsed.displayUrl, 'postgresql://aperture@[::1]:5432/my db');

      const client = await createPgWireClient({
        host: '127.0.0.1',
        port: mock.port,
        database: 'aperture_gw',
        user: 'aperture',
        password: 'scram-demo-password',
      });
      let client2 = null;
      try {
        client2 = await createPgWireClient({
          host: '127.0.0.1',
          port: mock.port,
          database: 'aperture_gw',
          user: 'aperture',
          password: 'scram-demo-password',
        });
        const res = await client.queryOne('SELECT $1::text AS echo, $2::int AS n', ['hello-pg', 42]);
        assert.equal(res.echo, 'hello-pg');
        assert.equal(res.n, 42);

        // Concurrent transaction-local queries serialize cleanly in FIFO order without interleaving responses.
        const txPair = await client.transaction(async (tx) => Promise.all([
          tx.queryOne('SELECT $1::text AS echo, $2::int AS n', ['first', 1]),
          tx.queryOne('SELECT $1::text AS echo, $2::int AS n', ['second', 2]),
        ]));
        assert.equal(txPair[0].echo, 'first');
        assert.equal(txPair[1].echo, 'second');

        // Session advisory locks are reentrant on the owning session and block competing sessions until fully unlocked!
        assert.equal(await client.tryAdvisoryLock(9991n), true);
        assert.equal(await client.tryAdvisoryLock(9991n), true, 'Same session reentrant lock must succeed');
        assert.equal(await client2.tryAdvisoryLock(9991n), false, 'Second session must fail closed while held');
        assert.equal(await client.unlockAdvisoryLock(9991n), true);
        assert.equal(await client2.tryAdvisoryLock(9991n), false, 'Must remain held until matching second unlock');
        assert.equal(await client.unlockAdvisoryLock(9991n), true);
        assert.equal(await client2.tryAdvisoryLock(9991n), true, 'Second session acquires cleanly after full release');
        assert.equal(await client2.unlockAdvisoryLock(9991n), true);

        await assert.rejects(() => client.query('TRIGGER_ERR'), /forced test error/u);
      } finally {
        if (client2) await client2.close();
        await client.close();
      }
    } finally {
      await new Promise(r => mock.server.close(r));
    }
  });

  test('[os-boundary] expand-and-contract migration validator blocks destructive expand DDL and ungated contract steps', async () => {
    const badExpand = [{
      id: '900_bad',
      schemaVersion: 1,
      phase: 'expand',
      sql: { postgres: 'ALTER TABLE gateway_records DROP COLUMN status;' },
    }];
    assert.throws(() => validateMigrationPlan(badExpand, { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_trunc', schemaVersion: 1, phase: 'expand', sql: { postgres: 'TRUNCATE gateway_records;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_drop_short', schemaVersion: 1, phase: 'expand', sql: { postgres: 'ALTER TABLE gateway_records DROP status;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_rename', schemaVersion: 1, phase: 'expand', sql: { postgres: 'ALTER TABLE gateway_records RENAME TO archived;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_rename_col', schemaVersion: 1, phase: 'expand', sql: { postgres: 'ALTER TABLE gateway_records RENAME status TO old_status;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_comment_drop', schemaVersion: 1, phase: 'expand', sql: { postgres: 'DROP /* migration */ TABLE gateway_records;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_matview', schemaVersion: 1, phase: 'expand', sql: { postgres: 'DROP MATERIALIZED VIEW gateway_active_tasks;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_schema', schemaVersion: 1, phase: 'expand', sql: { postgres: 'DROP SCHEMA public CASCADE;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_quoted_type', schemaVersion: 1, phase: 'expand', sql: { postgres: 'ALTER TABLE gateway_records ALTER COLUMN "legacy value" TYPE INTEGER;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_escape_str_drop',
      schemaVersion: 1,
      phase: 'expand',
      sql: { postgres: "CREATE TABLE marker (label text DEFAULT E'can\\'t /*'); DROP TABLE gateway_records; -- */" },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.throws(() => validateMigrationPlan([{
      id: '900_do_block_drop',
      schemaVersion: 1,
      phase: 'expand',
      sql: { postgres: 'DO $$ BEGIN DROP TABLE gateway_records; END $$;' },
    }], { dialect: 'postgres' }), /forbidden destructive DDL/iu);
    assert.equal(validateMigrationPlan([{
      id: '900_literal_default_ok',
      schemaVersion: 1,
      phase: 'expand',
      sql: { postgres: "ALTER TABLE gateway_records ADD COLUMN status_note TEXT DEFAULT 'DROP TABLE archived';" },
    }], { dialect: 'postgres' }), true);

    const contractStep = [{
      id: '901_contract',
      schemaVersion: 2,
      phase: 'contract',
      sql: { postgres: 'ALTER TABLE gateway_records DROP COLUMN legacy_col;' },
    }];
    assert.throws(() => validateMigrationPlan(contractStep, { dialect: 'postgres' }), /rollback window remains open/iu);
    assert.equal(validateMigrationPlan(contractStep, {
      dialect: 'postgres', allowContract: true, rollbackWindowClosed: true,
    }), true);

    const exec = createSqliteExecutor(':memory:');
    try {
      const m1 = await applyRelationalMigrations(exec);
      assert.ok(m1.newlyApplied.length >= 2);
      const m2 = await applyRelationalMigrations(exec);
      assert.equal(m2.newlyApplied.length, 0, 'Migrations must be idempotent across restarts');
    } finally {
      await exec.close();
    }
  });

  test('[os-boundary] SQLite file handles serialize overlapping transactions and reject stale transaction handles', async () => {
    // Two independent SQLite handles opening the same file must serialize overlapping async transactions without SQLITE_BUSY,
    // and retained `tx` handles must reject any call after COMMIT/ROLLBACK!
    const sharedDir = makeTmp('pg-shared-sqlite-');
    const sharedDb = join(sharedDir, 'shared.sqlite');
    const h1 = createSqliteExecutor(sharedDb);
    const h2 = createSqliteExecutor(sharedDb);
    try {
      await h1.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY)');
      const order = [];
      let leakedTx = null;
      const t1 = h1.transaction(async (tx) => {
        leakedTx = tx;
        order.push('t1-start');
        await tx.query('INSERT INTO items (id) VALUES ($1)', ['a']);
        order.push('t1-end');
      });
      const t2 = h2.transaction(async (tx) => {
        order.push('t2-start');
        await tx.query('INSERT INTO items (id) VALUES ($1)', ['b']);
        order.push('t2-end');
      });
      await Promise.all([t1, t2]);
      await assert.rejects(() => leakedTx.query('SELECT 1'), /after COMMIT or ROLLBACK/iu);
      assert.deepEqual(order, ['t1-start', 't1-end', 't2-start', 't2-end']);
      const rows = await h1.query('SELECT id FROM items ORDER BY id');
      assert.deepEqual(rows.rows.map(r => r.id), ['a', 'b']);
    } finally {
      await h1.close();
      await h2.close();
    }

  });

  test('single-writer drain prevents concurrent generations, supports crash lease takeover, and preserves N-1/N+1 rollback compatibility', async () => {
    const dir = makeTmp('pg-drain-');
    const dbPath = join(dir, 'gateway.sqlite');
    let clock = Date.parse('2026-12-28T12:00:00.000Z');
    const nowMs = () => clock;

    const genN = await openRelationalGatewayStore({
      sqlitePath: dbPath,
      generation: 10,
      writerId: 'gw-gen10',
      leaseTtlMs: 10_000,
      nowMs,
    });

    try {
      assert.equal(genN.authorityIncarnation, 1);
      await genN.putRecord('machines', 'box-a', {
        machineId: 'box-a',
        status: 'online',
        futureAdditiveField: 'preserve-across-rollback',
      });

      // Concurrent generation N+1 MUST be blocked while N is active.
      await assert.rejects(() => openRelationalGatewayStore({
        sqlitePath: dbPath,
        generation: 11,
        writerId: 'gw-gen11',
        leaseTtlMs: 10_000,
        nowMs,
      }), (err) => err.code === 'concurrent-writer');

      // Generation N executes bounded single-writer drain -> refuses new writes, hands off cleanly.
      const drained = await genN.beginDrain({ handoffTargetWriterId: 'gw-gen11' });
      assert.equal(drained.drained, true);
      await assert.rejects(() => genN.putRecord('machines', 'box-a', { status: 'offline' }), (err) => err.code === 'draining');

      // Generation N+1 promotes cleanly under incarnation 2 and writes additive fields.
      const genN1 = await openRelationalGatewayStore({
        sqlitePath: dbPath,
        generation: 11,
        writerId: 'gw-gen11',
        leaseTtlMs: 10_000,
        nowMs,
      });
      try {
        assert.equal(genN1.authorityIncarnation, 2);
        const rec = await genN1.getRecord('machines', 'box-a');
        assert.equal(rec.payload.futureAdditiveField, 'preserve-across-rollback');
        await genN1.putRecord('machines', 'box-a', { status: 'draining', nPlus1Note: 'from-gen11' }, { expectedRevision: 1 });

        // Simulate crash of N+1 without clean drain: advance clock past lease TTL and roll back to N (gen 10).
        clock += 20_000;
        const rollbackN = await openRelationalGatewayStore({
          sqlitePath: dbPath,
          generation: 10,
          writerId: 'gw-gen10-rollback',
          leaseTtlMs: 10_000,
          nowMs,
        });
        try {
          assert.equal(rollbackN.authorityIncarnation, 3);
          // Zombie gen11 attempting a mutation is fenced immediately!
          await assert.rejects(
            () => genN1.putRecord('machines', 'box-a', { status: 'zombie' }),
            (err) => err.code === 'fenced-writer',
          );
          // Rollback generation N reads and updates box-a while preserving N+1's additive unknown field.
          await rollbackN.putRecord('machines', 'box-a', { status: 'online' }, { expectedRevision: 2 });
          const afterRollback = await rollbackN.getRecord('machines', 'box-a');
          assert.equal(afterRollback.payload.status, 'online');
          assert.equal(afterRollback.payload.nPlus1Note, 'from-gen11', 'Additive N+1 unknown fields must survive rollback writes');
        } finally {
          await rollbackN.close();
        }
      } finally {
        await genN1.close();
      }
    } finally {
      await genN.close();
    }
  });

  test('safe-start boots cleanly on breaking schemaVersion records, blocks older serializer writes, and allows explicit backed-up repair', async () => {
    const dir = makeTmp('pg-safestart-');
    const dbPath = join(dir, 'gateway.sqlite');

    // Seed one v1 record and one breaking v2 record using a v2 writer.
    const v2Store = await openRelationalGatewayStore({ sqlitePath: dbPath, supportedVersion: 2, writerId: 'gw-v2' });
    await v2Store.putRecord('machines', 'm-v1', { machineId: 'm-v1', status: 'online' }, { recordSchemaVersion: 1 });
    await v2Store.putRecord('tasks', 't-v2', { title: 'Breaking v2 task', v2Contract: true }, { recordSchemaVersion: 2 });
    await v2Store.close();

    // Boot v1 release against the database containing a v2 record: MUST boot cleanly in safe-start mode!
    const v1Store = await openRelationalGatewayStore({ sqlitePath: dbPath, supportedVersion: 1, writerId: 'gw-v1' });
    try {
      assert.equal(v1Store.safeStartMode, true);
      assert.equal(v1Store.schemaWarnings.length, 1);
      assert.equal(v1Store.schemaWarnings[0].recordId, 't-v2');

      // Compatible v1 records remain fully usable (read + write).
      const mRes = await v1Store.putRecord('machines', 'm-v1', { status: 'draining' }, { expectedRevision: 1 });
      assert.equal(mRes.revision, 2);

      // Incompatible v2 record is readable for inspection, but ordinary v1 serializer writes/deletes are BLOCKED.
      const tRead = await v1Store.getRecord('tasks', 't-v2');
      assert.equal(tRead.incompatible, true);
      await assert.rejects(
        () => v1Store.putRecord('tasks', 't-v2', { title: 'corrupted-by-v1' }),
        (err) => err.code === 'schema-warning-write-blocked',
      );
      await assert.rejects(
        () => v1Store.deleteRecord('tasks', 't-v2'),
        (err) => err.code === 'schema-warning-write-blocked',
      );

      // Explicit operator/repair-agent repair takes a pre-repair backup snapshot and resolves the warning cleanly.
      const rep = await v1Store.repairIncompatibleRecord('tasks', 't-v2', {
        nextPayload: { title: 'Downgraded v1 task', status: 'open' },
        nextSchemaVersion: 1,
        reason: 'operator-verified-downgrade',
      });
      assert.equal(rep.repaired, true);
      assert.ok(rep.backupId.startsWith('bk-'));
      assert.equal(v1Store.safeStartMode, false);
      assert.equal(v1Store.schemaWarnings.length, 0);
    } finally {
      await v1Store.close();
    }
  });

  test('one-way migration imports embedded JSON gateway-state cleanly with backup and verification digest', async () => {
    const dir = makeTmp('pg-migrate-');
    const jsonPath = join(dir, 'gateway-state.json');
    const dbPath = join(dir, 'gateway.sqlite');

    const jsonStore = createGatewayStateStore({ statePath: jsonPath });
    jsonStore.upsertMachine({ machineId: 'box-1', principal: 'op', status: 'online', roles: ['gateway'] });
    jsonStore.upsertSession({ sessionId: 'ses-1', machineId: 'box-1', owner: 'op', status: 'active' });
    jsonStore.createTask({ taskId: 'task-1', title: 'Migrate to Postgres', createdBy: 'op' });
    jsonStore.close();

    const relStore = await openRelationalGatewayStore({ sqlitePath: dbPath, writerId: 'gw-migrator' });
    try {
      const mig = await migrateEmbeddedJsonToRelationalStore({ jsonStatePath: jsonPath, targetStore: relStore });
      assert.equal(mig.migrated, true);
      assert.equal(mig.alreadyImported, false);
      assert.equal(mig.totalImported, 3);
      assert.equal(mig.importedCounts.machines, 1);
      assert.equal(mig.importedCounts.sessions, 1);
      assert.equal(mig.importedCounts.tasks, 1);
      assert.ok(mig.backupId.startsWith('bk-'));
      assert.equal(mig.digestSha256.length, 64);
      assert.equal(mig.verifiedDigestSha256, mig.digestSha256);

      // Re-running migration on the identical snapshot is repeat-safe (does not overwrite or bump revisions).
      const migRepeat = await migrateEmbeddedJsonToRelationalStore({ jsonStatePath: jsonPath, targetStore: relStore });
      assert.equal(migRepeat.alreadyImported, true);

      // Concurrent writes serialize cleanly inside the executor without nested-transaction errors, and promoteToWriter is idempotent.
      const [w1, w2] = await Promise.all([
        relStore.putRecord('machines', 'concurrent-1', { status: 'online' }),
        relStore.putRecord('machines', 'concurrent-2', { status: 'online' }),
      ]);
      assert.equal(w1.revision, 1);
      assert.equal(w2.revision, 1);
      const repromote = await relStore.promoteToWriter();
      assert.equal(repromote.transition, 'renew');

      const sum = await relStore.summary();
      assert.equal(sum.counts.machines, 3);
      assert.equal(sum.counts.sessions, 1);
      assert.equal(sum.counts.tasks, 1);
    } finally {
      await relStore.close();
    }
  });

  test('Gantry PostgreSQL sibling container spec enforces private network, secret-file password, SCRAM-SHA-256, and pg_isready', () => {
    const spec = buildPostgresSiblingSpec({
      containerName: 'aperture-gateway-pg',
      namespace: 'home',
      podName: 'aperture-gateway-pod',
      database: 'aperture_gateway',
      user: 'aperture',
    });
    assert.equal(spec.publishPort, false);
    assert.equal(spec.internalDsnTemplate, 'postgresql://aperture@127.0.0.1:5432/aperture_gateway');
    assert.equal(spec.env.POSTGRES_PASSWORD_FILE, '/run/secrets/pg_password');
    assert.equal(spec.env.POSTGRES_PASSWORD, undefined, 'Plaintext password env var must never be emitted');
    assert.ok(spec.env.POSTGRES_INITDB_ARGS.includes('scram-sha-256'));

    const hashA = computePostgresConfigHash(spec);
    const hashB = computePostgresConfigHash(spec);
    assert.equal(hashA, hashB);

    const runArgs = buildPostgresRunArgs(spec);
    assert.ok(!runArgs.includes('-p') && !runArgs.includes('--publish'), 'PostgreSQL sibling must never publish public host ports');
    assert.ok(runArgs.includes('--pod'));
    assert.ok(runArgs.includes('password_encryption=scram-sha-256'));
  });
});
