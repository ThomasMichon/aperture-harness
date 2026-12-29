// Strict expand-and-contract relational migration engine for Aperture Gateway Tier 1 storage.
// Runs identically against PostgreSQL (full Gateway pod) and SQLite (`node:sqlite` minimal/prototype mode)
// across the `N-1 -> N -> N+1 -> N` rollback window.

export const GATEWAY_RELATIONAL_SCHEMA_VERSION = 1;

// Forbidden destructive DDL inside any expand-phase migration (would break N-1 / N rollback safety).
const FORBIDDEN_EXPAND_DDL_RE = /\b(?:DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|ALTER\s+COLUMN\s+\S+\s+(?:TYPE|SET\s+NOT\s+NULL)|RENAME\s+(?:TABLE|COLUMN))\b/iu;

export const GATEWAY_RELATIONAL_MIGRATIONS = Object.freeze([
  {
    id: '001_v1_control_plane_base',
    schemaVersion: 1,
    phase: 'expand',
    description: 'Create core Gateway Tier 1 control plane tables (meta, records, writer lease, backups, migrations)',
    sql: {
      postgres: `
        CREATE TABLE IF NOT EXISTS gateway_schema_migrations (
          migration_id TEXT PRIMARY KEY,
          schema_version INTEGER NOT NULL,
          phase TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_records (
          collection TEXT NOT NULL,
          record_id TEXT NOT NULL,
          schema_version INTEGER NOT NULL DEFAULT 1,
          revision INTEGER NOT NULL DEFAULT 1,
          status TEXT,
          machine_id TEXT,
          owner TEXT,
          payload JSONB NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (collection, record_id)
        );
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_status ON gateway_records(collection, status);
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_machine ON gateway_records(collection, machine_id);
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_schema ON gateway_records(collection, schema_version);

        CREATE TABLE IF NOT EXISTS gateway_writer_lease (
          slot_id INTEGER PRIMARY KEY CHECK (slot_id = 1),
          writer_id TEXT NOT NULL,
          generation INTEGER NOT NULL,
          authority_incarnation BIGINT NOT NULL DEFAULT 1,
          state TEXT NOT NULL,
          acquired_at TEXT NOT NULL,
          heartbeat_at TEXT NOT NULL,
          lease_expires_at TEXT NOT NULL,
          draining_since TEXT,
          handoff_target_writer_id TEXT
        );

        CREATE TABLE IF NOT EXISTS gateway_backups (
          backup_id TEXT PRIMARY KEY,
          reason TEXT NOT NULL,
          schema_version INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          snapshot JSONB NOT NULL
        );
      `,
      sqlite: `
        CREATE TABLE IF NOT EXISTS gateway_schema_migrations (
          migration_id TEXT PRIMARY KEY,
          schema_version INTEGER NOT NULL,
          phase TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS gateway_records (
          collection TEXT NOT NULL,
          record_id TEXT NOT NULL,
          schema_version INTEGER NOT NULL DEFAULT 1,
          revision INTEGER NOT NULL DEFAULT 1,
          status TEXT,
          machine_id TEXT,
          owner TEXT,
          payload TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (collection, record_id)
        );
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_status ON gateway_records(collection, status);
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_machine ON gateway_records(collection, machine_id);
        CREATE INDEX IF NOT EXISTS idx_gw_records_col_schema ON gateway_records(collection, schema_version);

        CREATE TABLE IF NOT EXISTS gateway_writer_lease (
          slot_id INTEGER PRIMARY KEY CHECK (slot_id = 1),
          writer_id TEXT NOT NULL,
          generation INTEGER NOT NULL,
          authority_incarnation INTEGER NOT NULL DEFAULT 1,
          state TEXT NOT NULL,
          acquired_at TEXT NOT NULL,
          heartbeat_at TEXT NOT NULL,
          lease_expires_at TEXT NOT NULL,
          draining_since TEXT,
          handoff_target_writer_id TEXT
        );

        CREATE TABLE IF NOT EXISTS gateway_backups (
          backup_id TEXT PRIMARY KEY,
          reason TEXT NOT NULL,
          schema_version INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          snapshot TEXT NOT NULL
        );
      `,
    },
  },
  {
    id: '002_v1_expand_incarnation_fence_audit',
    schemaVersion: 1,
    phase: 'expand',
    description: 'Additive incarnation audit table tracking clean single-writer drains and generation handovers',
    sql: {
      postgres: `
        CREATE TABLE IF NOT EXISTS gateway_incarnation_log (
          incarnation BIGINT PRIMARY KEY,
          writer_id TEXT NOT NULL,
          generation INTEGER NOT NULL,
          previous_writer_id TEXT,
          transition_kind TEXT NOT NULL,
          recorded_at TEXT NOT NULL
        );
      `,
      sqlite: `
        CREATE TABLE IF NOT EXISTS gateway_incarnation_log (
          incarnation INTEGER PRIMARY KEY,
          writer_id TEXT NOT NULL,
          generation INTEGER NOT NULL,
          previous_writer_id TEXT,
          transition_kind TEXT NOT NULL,
          recorded_at TEXT NOT NULL
        );
      `,
    },
  },
]);

/**
 * Validates that expand-phase migrations never contain destructive DDL that would break
 * `N-1 -> N -> N+1 -> N` rollback safety, and enforces explicit opt-in for contract steps.
 */
export function validateMigrationPlan(migrations = GATEWAY_RELATIONAL_MIGRATIONS, {
  dialect = 'postgres',
  allowContract = false,
  rollbackWindowClosed = false,
} = {}) {
  const seen = new Set();
  for (const m of migrations) {
    if (!m || typeof m.id !== 'string' || !m.id) throw new Error('Migration missing id');
    if (seen.has(m.id)) throw new Error(`Duplicate migration id: ${m.id}`);
    seen.add(m.id);
    if (m.phase !== 'expand' && m.phase !== 'contract') {
      throw new Error(`Invalid migration phase "${String(m.phase)}" on ${m.id} (expected expand|contract)`);
    }
    const ddl = typeof m.sql === 'string' ? m.sql : m.sql?.[dialect];
    if (typeof ddl !== 'string' || !ddl.trim()) {
      throw new Error(`Migration ${m.id} missing SQL for dialect "${dialect}"`);
    }
    if (m.phase === 'expand' && FORBIDDEN_EXPAND_DDL_RE.test(ddl)) {
      throw new Error(`Expand-phase migration ${m.id} contains forbidden destructive DDL that breaks N-1/N+1 rollback safety`);
    }
    if (m.phase === 'contract' && (!allowContract || !rollbackWindowClosed)) {
      throw new Error(`Contract-phase migration ${m.id} refused while rollback window remains open (requires allowContract && rollbackWindowClosed)`);
    }
  }
  return true;
}

/**
 * Applies pending expand-and-contract migrations idempotently inside transactions.
 * Always checks `validateMigrationPlan` before executing any DDL.
 */
export async function applyRelationalMigrations(executor, {
  migrations = GATEWAY_RELATIONAL_MIGRATIONS,
  allowContract = false,
  rollbackWindowClosed = false,
  nowIso = new Date().toISOString(),
} = {}) {
  const dialect = executor.dialect || 'postgres';
  validateMigrationPlan(migrations, { dialect, allowContract, rollbackWindowClosed });

  // Ensure migration tracking table exists first so fresh and resumed databases behave identically.
  await executor.exec(`
    CREATE TABLE IF NOT EXISTS gateway_schema_migrations (
      migration_id TEXT PRIMARY KEY,
      schema_version INTEGER NOT NULL,
      phase TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = (await executor.query('SELECT migration_id FROM gateway_schema_migrations')).rows;
  const applied = new Set(appliedRows.map(r => r.migration_id));
  const newlyApplied = [];

  for (const m of migrations) {
    if (applied.has(m.id)) continue;
    const ddl = typeof m.sql === 'string' ? m.sql : m.sql[dialect];
    await executor.transaction(async (tx) => {
      await tx.exec(ddl);
      const insertSql = dialect === 'postgres'
        ? 'INSERT INTO gateway_schema_migrations (migration_id, schema_version, phase, applied_at) VALUES ($1, $2, $3, $4)'
        : 'INSERT INTO gateway_schema_migrations (migration_id, schema_version, phase, applied_at) VALUES (?, ?, ?, ?)';
      await tx.query(insertSql, [m.id, m.schemaVersion, m.phase, nowIso]);
    });
    newlyApplied.push(m.id);
  }

  return { dialect, newlyApplied, totalApplied: applied.size + newlyApplied.length };
}
