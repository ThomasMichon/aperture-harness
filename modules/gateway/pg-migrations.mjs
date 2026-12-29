// Strict expand-and-contract relational migration engine for Aperture Gateway Tier 1 storage.
// Runs identically against PostgreSQL (full Gateway pod) and SQLite (`node:sqlite` minimal/prototype mode)
// across the `N-1 -> N -> N+1 -> N` rollback window.

export const GATEWAY_RELATIONAL_SCHEMA_VERSION = 1;
const GATEWAY_MIGRATION_XACT_LOCK_KEY = 4_910_722_831_102n;

// PostgreSQL-aware SQL normalizer for DDL validation:
// - Strips SQL line (`-- ...`) and nested block (`/* ... */`) comments
// - Masks contents of standard single-quoted (`'...'`), PostgreSQL escape (`E'...'` / `e'...'` with `\'`/`\\`),
//   and dollar-quoted (`$$...$$` / `$tag$...$tag$`) string literals as `''` so literal values such as
//   `DEFAULT 'DROP TABLE archived'` never trigger false positives and escaped quotes inside `E'...'` can
//   never hide trailing destructive statements as comments
// - Preserves double-quoted identifiers (`"..."`) intact so quoted-identifier destructive DDL is always caught.
function normalizeSqlForDdlValidation(sql) {
  let out = '';
  let i = 0;
  let blockDepth = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (blockDepth > 0) {
      if (ch === '/' && next === '*') { blockDepth++; i += 2; continue; }
      if (ch === '*' && next === '/') { blockDepth--; i += 2; out += ' '; continue; }
      i++;
      continue;
    }
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < sql.length && sql[i] !== '\n') i++;
      out += ' ';
      continue;
    }
    if (ch === '/' && next === '*') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    // PostgreSQL Unicode/national/bit/hex/escape prefixed string literals: U&'...', E'...', N'...', B'...', X'...'
    if ((ch === 'U' || ch === 'u') && next === '&' && sql[i + 2] === "'" && (i === 0 || !/[A-Za-z0-9_$]/u.test(sql[i - 1]))) {
      i += 3;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") { i += 2; continue; }
        if (sql[i] === "'") { i++; break; }
        i++;
      }
      out += "''";
      continue;
    }
    if ((ch === 'E' || ch === 'e') && next === "'" && (i === 0 || !/[A-Za-z0-9_$]/u.test(sql[i - 1]))) {
      i += 2;
      while (i < sql.length) {
        if (sql[i] === '\\' && i + 1 < sql.length) { i += 2; continue; }
        if (sql[i] === "'" && sql[i + 1] === "'") { i += 2; continue; }
        if (sql[i] === "'") { i++; break; }
        i++;
      }
      out += "''";
      continue;
    }
    // Standard SQL single-quoted string literal: '...'
    if (ch === "'") {
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") { i += 2; continue; }
        if (sql[i] === "'") { i++; break; }
        i++;
      }
      out += "''";
      continue;
    }
    // PostgreSQL dollar-quoted string literal: $$...$$ or $tag$...$tag$
    if (ch === '$') {
      const rest = sql.slice(i);
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/u.exec(rest);
      if (m) {
        const tag = m[0];
        const endIdx = sql.indexOf(tag, i + tag.length);
        i = endIdx === -1 ? sql.length : endIdx + tag.length;
        out += "''";
        continue;
      }
    }
    // Double-quoted SQL identifier: preserve verbatim (handling escaped "" pairs)
    if (ch === '"') {
      out += ch;
      i++;
      while (i < sql.length) {
        out += sql[i];
        if (sql[i] === '"' && sql[i + 1] === '"') {
          out += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === '"') { i++; break; }
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out.replace(/\s+/gu, ' ').trim();
}

// Matches either a double-quoted SQL identifier (preserving spaces and escaped quotes) or an unquoted identifier.
const SQL_IDENT = '(?:"(?:""|[^"])+"|[^\\s,;()]+)';
// Forbidden destructive DDL inside any expand-phase migration (any DROP, TRUNCATE, executable DO block,
// schema move, partition detach, enum/type/domain/index/view/materialized-view/sequence rename, or
// destructive ALTER TABLE DROP/RENAME/TYPE/NOT NULL).
const FORBIDDEN_EXPAND_DDL_RE = new RegExp(
  `\\b(?:DO\\s+(?:LANGUAGE\\s+${SQL_IDENT}\\s+)?''|DO\\s+''|DROP\\s+${SQL_IDENT}|TRUNCATE\\s+(?:TABLE\\s+)?${SQL_IDENT}|ALTER\\s+(?:TYPE|DOMAIN|INDEX|(?:MATERIALIZED\\s+)?VIEW|SEQUENCE)\\s+[\\s\\S]*?\\b(?:RENAME\\b|DROP\\b|SET\\s+SCHEMA\\b|SET\\s+NOT\\s+NULL\\b)|ALTER\\s+TABLE\\s+[\\s\\S]*?\\b(?:SET\\s+SCHEMA\\b|DETACH\\s+PARTITION\\b|DROP\\s+(?:COLUMN\\s+)?(?:IF\\s+EXISTS\\s+)?${SQL_IDENT}|RENAME\\s+(?:TO\\b|COLUMN\\b|CONSTRAINT\\b|${SQL_IDENT}\\s+TO\\b)|ALTER\\s+(?:COLUMN\\s+)?${SQL_IDENT}\\s+(?:(?:SET\\s+DATA\\s+)?TYPE|SET\\s+NOT\\s+NULL)\\b))`,
  'iu',
);

// Detects NULL-valued SQL DEFAULT expressions (e.g., `DEFAULT NULL`, `DEFAULT (NULL)`,
// `DEFAULT ((NULL)::text)`, `DEFAULT CAST(NULL AS TEXT)`).
function isNullSqlDefaultExpression(clause) {
  const m = /\bDEFAULT\s+([\s\S]+)$/iu.exec(clause);
  if (!m) return true;
  // Trim trailing column constraints that may follow the DEFAULT expression.
  let expr = m[1]
    .replace(/\b(?:NOT\s+NULL|NULL|CONSTRAINT\b|PRIMARY\s+KEY\b|UNIQUE\b|CHECK\b|REFERENCES\b|GENERATED\b|COLLATE\b)[\s\S]*$/iu, '')
    .trim();
  const stripOuterParens = (s) => {
    let cur = s.trim();
    while (cur.startsWith('(') && cur.endsWith(')')) {
      let depth = 0;
      let wrapsWhole = true;
      for (let i = 0; i < cur.length; i++) {
        if (cur[i] === '(') depth++;
        else if (cur[i] === ')') {
          depth--;
          if (depth === 0 && i < cur.length - 1) { wrapsWhole = false; break; }
        }
      }
      if (!wrapsWhole) break;
      cur = cur.slice(1, -1).trim();
    }
    return cur;
  };
  expr = stripOuterParens(expr);
  // Handle PostgreSQL `::type` casts wrapping a NULL expression, e.g. `(NULL)::text` or `NULL::integer`.
  const withoutCast = stripOuterParens(expr.replace(/(?:\s*::\s*(?:"(?:""|[^"])+"|[A-Za-z0-9_.\s[\]()]+))+$/u, ''));
  if (/^NULL$/iu.test(withoutCast)) return true;
  const castMatch = /^CAST\s*\(\s*([\s\S]+?)\s+AS\s+[\s\S]+\)$/iu.exec(withoutCast);
  if (castMatch && /^NULL$/iu.test(stripOuterParens(castMatch[1]))) return true;
  return false;
}
// Splits top-level SQL clauses on `,` or `;` while respecting parentheses (e.g. NUMERIC(10,2)) and quoted strings.
function splitTopLevelSqlClauses(sql) {
  const out = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (inSingle) {
      cur += ch;
      if (ch === "'" && next === "'") { cur += next; i++; continue; }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '"' && next === '"') { cur += next; i++; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") { inSingle = true; cur += ch; continue; }
    if (ch === '"') { inDouble = true; cur += ch; continue; }
    if (ch === '(') { depth++; cur += ch; continue; }
    if (ch === ')') { depth = Math.max(0, depth - 1); cur += ch; continue; }
    if (depth === 0 && (ch === ',' || ch === ';')) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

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
  checkContractGate = true,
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
    if (m.phase === 'expand') {
      const stripped = normalizeSqlForDdlValidation(ddl);
      if (FORBIDDEN_EXPAND_DDL_RE.test(stripped)) {
        throw new Error(`Expand-phase migration ${m.id} contains forbidden destructive DDL that breaks N-1/N+1 rollback safety`);
      }
      if (/\bALTER\s+TABLE\b/iu.test(stripped)) {
        for (const clause of splitTopLevelSqlClauses(stripped)) {
          if (/\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:"(?:""|[^"])+"|[^\s,;()]+)/iu.test(clause)
            && !/\bADD\s+(?:CONSTRAINT|PRIMARY\s+KEY|UNIQUE|CHECK|FOREIGN\s+KEY)\b/iu.test(clause)) {
            if (/\bNOT\s+NULL\b/iu.test(clause) && (!/\bDEFAULT\b/iu.test(clause) || isNullSqlDefaultExpression(clause))) {
              throw new Error(`Expand-phase migration ${m.id} adds a NOT NULL column without a backward-compatible non-NULL DEFAULT`);
            }
          }
        }
      }
    }
    if (checkContractGate && m.phase === 'contract' && (!allowContract || !rollbackWindowClosed)) {
      throw new Error(`Contract-phase migration ${m.id} refused while rollback window remains open (requires allowContract && rollbackWindowClosed)`);
    }
  }
  return true;
}

/**
 * Applies pending expand-and-contract migrations idempotently inside transactions.
 * Always validates structural plan safety up front, and gates contract migrations strictly
 * when they are still unapplied so repeat restarts after an applied contract step stay safe!
 */
export async function applyRelationalMigrations(executor, {
  migrations = GATEWAY_RELATIONAL_MIGRATIONS,
  allowContract = false,
  rollbackWindowClosed = false,
  nowIso = new Date().toISOString(),
} = {}) {
  const dialect = executor.dialect || 'postgres';
  validateMigrationPlan(migrations, { dialect, allowContract, rollbackWindowClosed, checkContractGate: false });

  // Serialize migration check + apply across connections inside one locked transaction so
  // concurrent Gateway startups never collide on migration_id.
  return executor.transaction(async (tx) => {
    if (dialect === 'postgres') {
      await tx.query('SELECT pg_advisory_xact_lock($1)', [GATEWAY_MIGRATION_XACT_LOCK_KEY]);
    }
    await tx.exec(`
      CREATE TABLE IF NOT EXISTS gateway_schema_migrations (
        migration_id TEXT PRIMARY KEY,
        schema_version INTEGER NOT NULL,
        phase TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    const appliedRows = (await tx.query('SELECT migration_id FROM gateway_schema_migrations')).rows;
    const applied = new Set(appliedRows.map(r => r.migration_id));
    const newlyApplied = [];

    for (const m of migrations) {
      if (applied.has(m.id)) continue;
      if (m.phase === 'contract' && (!allowContract || !rollbackWindowClosed)) {
        throw new Error(`Contract-phase migration ${m.id} refused while rollback window remains open (requires allowContract && rollbackWindowClosed)`);
      }
      const ddl = typeof m.sql === 'string' ? m.sql : m.sql[dialect];
      await tx.exec(ddl);
      const insertSql = dialect === 'postgres'
        ? 'INSERT INTO gateway_schema_migrations (migration_id, schema_version, phase, applied_at) VALUES ($1, $2, $3, $4) ON CONFLICT (migration_id) DO NOTHING'
        : 'INSERT OR IGNORE INTO gateway_schema_migrations (migration_id, schema_version, phase, applied_at) VALUES (?, ?, ?, ?)';
      await tx.query(insertSql, [m.id, m.schemaVersion, m.phase, nowIso]);
      newlyApplied.push(m.id);
    }

    return { dialect, newlyApplied, totalApplied: applied.size + newlyApplied.length };
  });
}
