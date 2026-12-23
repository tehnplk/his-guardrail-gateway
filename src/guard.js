// SQL guard for POST /sql. Lets an LLM agent run read-only queries while keeping
// sensitive columns (cid, phone, last name) from leaking in raw form.
// Anything the guard cannot prove safe is rejected; the error tells the caller how to rewrite.
import pkg from 'node-sql-parser/build/mariadb.js';

const { Parser } = pkg;
const parser = new Parser();
const OPT = { database: 'MariaDB' };

// Column name rules (lower-cased). Token-based so emp_tel_number, ptt_tel_home, cid_key are caught.
// addressid is an area code, not a personal address.
const SENSITIVE = /(^|_)cid|cid($|_)|(^|_)tel|tel($|_)|phone|mobile|email|passport|addr(?!ess_?id)|lname|last_?name|surname|full_?name|นามสกุล|เบอร์|โทร|ที่อยู่/i;
// Credential columns: never returned, never referenced.
// Harmless-looking names that hold citizen ids or full names in HOSxP databases (found by sampling every table of one).
const SENSITIVE_HOSXP = /^(reference_)?pid$|pttype_?no$|card_?no$|^(father|mother|couple|insid|personal_id|deformed_no)$|^(inform|father|mother|mather|sps)_?name$/i;
export const isSensitive = (name) => SENSITIVE.test(name) || SENSITIVE_HOSXP.test(name);

// Hashes every valid Thai citizen id (13 digits with a correct check digit, dashes allowed) inside a value,
// for ids in free text or in columns no name rule can catch.
export function maskCids(value, hash) {
  if (typeof value !== 'string' && typeof value !== 'number') return value;
  const text = String(value);
  const out = text.replace(/(?<!\d)[0-8]-?\d{4}-?\d{5}-?\d{2}-?\d(?!\d)/g, (m) => {
    const d = m.replace(/-/g, '');
    const sum = [...d.slice(0, 12)].reduce((acc, x, i) => acc + x * (13 - i), 0);
    return (11 - (sum % 11)) % 10 === Number(d[12]) ? hash(d) : m;
  });
  return out === text ? value : out;
}

export const CREDENTIAL = /passw|pasw|pwd|^pass$|secret(?!ary)|token(?!s\b)|api_?key|private_?key/i;

// HOSxP tables that hold staff passwords, tokens or keys.
const BLOCKED_TABLES = new Set([
  'opduser', 'officer', 'officer_password_log', 'web_pwd', 'web_user', 'user_jwt', 'dw_emr_user',
  'dw_hospcode_allow', 'replicate_slave', 'bms_cluster_server', 'cluster_server', 'xe_application',
  'nhso_token', 'iclaim_service_token', 'iclaim_service_member', 'line_token', 'line_token_script',
  'smartq_srm_token', 'client_authen', 'prscrpt_delivery_company', 'ovst_queue_token', 'ftp_schedule',
  'hosxp_marketplace_int_setting', 'atlas_doctor_user', 'atlas_user', 'doctor_token_account',
]);
// Person tables: SELECT * is refused, columns must be listed.
const NO_STAR_TABLES = new Set(['patient', 'person']);
const INFO_SCHEMA_ALLOWED = new Set([
  'tables', 'columns', 'statistics', 'key_column_usage', 'referential_constraints', 'table_constraints', 'views',
]);
const DENY_FUNCS = new Set([
  'LOAD_FILE', 'SLEEP', 'BENCHMARK', 'EXTRACTVALUE', 'UPDATEXML', 'GET_LOCK', 'RELEASE_LOCK',
  'RELEASE_ALL_LOCKS', 'IS_FREE_LOCK', 'IS_USED_LOCK', 'MASTER_POS_WAIT', 'MASTER_GTID_WAIT',
  'SYS_EVAL', 'SYS_EXEC', 'SYS_GET', 'SYS_SET', 'LOAD_DATA', 'JSON_TABLE',
]);
// Second layer on the comment-free, string-free text, in case the parser misses something.
const DENY_TEXT = [
  [/\binto\b/i, 'INTO is not allowed'],
  [new RegExp(`\\b(${[...DENY_FUNCS].join('|')})\\s*\\(`, 'i'), 'function not allowed'],
  [/\bfor\s+update\b|\block\s+in\s+share\s+mode\b|\bprocedure\b/i, 'locking/procedure clause not allowed'],
  [/`?\b(mysql|performance_schema|sys)\b`?\s*\./i, 'system schema not allowed'],
  [/:=/, 'variable assignment not allowed'],
];

export class GuardError extends Error {}
const reject = (msg) => { throw new GuardError(msg); };

// Strips string literals (→ '') and rejects comments. Returns code-only text.
export function lex(sql) {
  let out = '';
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i];
    if (c === "'" || c === '"') {
      let j = i + 1;
      for (; j < sql.length; j++) {
        if (sql[j] === '\\') { j++; continue; }
        if (sql[j] === c) { if (sql[j + 1] === c) { j++; continue; } break; }
      }
      if (j >= sql.length) reject('unterminated string');
      out += "''";
      i = j;
    } else if (c === '`') {
      const j = sql.indexOf('`', i + 1);
      if (j < 0) reject('unterminated identifier');
      out += sql.slice(i, j + 1);
      i = j;
    } else if ((c === '/' && sql[i + 1] === '*') || (c === '-' && sql[i + 1] === '-') || c === '#') {
      reject('comments are not allowed (remove /* */, -- and #)');
    } else if (c === '\0') {
      reject('invalid character');
    } else {
      out += c;
    }
  }
  return out;
}

const lower = (s) => String(s ?? '').replace(/`/g, '').toLowerCase();

function checkTable(db, table, dbName) {
  const d = lower(db);
  const t = lower(table);
  if (d && d !== dbName) {
    if (d === 'information_schema' && INFO_SCHEMA_ALLOWED.has(t)) return;
    reject(`table ${d}.${t} not allowed: only tables in the current database (and information_schema ${[...INFO_SCHEMA_ALLOWED].join(', ')})`);
  }
  if (BLOCKED_TABLES.has(t)) reject(`table ${t} is not allowed (credentials)`);
}

const ID = '(`[^`]+`|[\\w$]+)';
// Each rule returns the [db, table] it touches (table null = whole database).
const SHOW_RULES = [
  [new RegExp(`^show (?:full )?tables(?: (?:from|in) ${ID})?(?: like '')?$`, 'i'), (m) => [m[1], null]],
  [new RegExp(`^show (?:full )?(?:columns|fields) (?:from|in) ${ID}(?:\\.${ID})?(?: (?:from|in) ${ID})?(?: like '')?$`, 'i'),
    (m) => (m[2] ? [m[1], m[2]] : [m[3], m[1]])],
  [new RegExp(`^show (?:index|indexes|keys) (?:from|in) ${ID}(?:\\.${ID})?(?: (?:from|in) ${ID})?$`, 'i'),
    (m) => (m[2] ? [m[1], m[2]] : [m[3], m[1]])],
  [new RegExp(`^show create table ${ID}(?:\\.${ID})?$`, 'i'), (m) => (m[2] ? [m[1], m[2]] : [null, m[1]])],
  [new RegExp(`^(?:describe|desc) ${ID}(?:\\.${ID})?(?: (?:${ID}|''))?$`, 'i'), (m) => (m[2] ? [m[1], m[2]] : [null, m[1]])],
];

function checkShow(code, dbName) {
  const s = code.trim().replace(/\s+/g, ' ');
  for (const [re, get] of SHOW_RULES) {
    const m = s.match(re);
    if (!m) continue;
    const [db, table] = get(m);
    if (table == null) {
      if (db && lower(db) !== dbName) reject('only the current database');
    } else {
      checkTable(db, table, dbName);
    }
    return;
  }
  reject('allowed: SELECT, SHOW [FULL] TABLES [LIKE], SHOW COLUMNS/FIELDS/INDEX FROM t, SHOW CREATE TABLE t, DESCRIBE t, EXPLAIN SELECT');
}

const funcName = (n) => {
  if (typeof n.name === 'string') return n.name.toUpperCase();
  const parts = n.name?.name ?? [];
  return parts.map((p) => p.value).join('.').toUpperCase();
};
const colName = (n) => lower(typeof n.column === 'string' ? n.column : n.column?.expr?.value);
const isSensCol = (n) => n?.type === 'column_ref' && colName(n) !== '*' && isSensitive(colName(n));

const isCount = (n) => n?.type === 'aggr_func' && n.name === 'COUNT';

function checkSelect(sqlText, dbName) {
  let ast;
  try {
    ast = parser.astify(sqlText, OPT);
  } catch (e) {
    reject(`could not parse SQL: ${String(e.message).slice(0, 200)}`);
  }
  if (Array.isArray(ast)) {
    if (ast.length !== 1) reject('exactly one statement');
    [ast] = ast;
  }
  if (ast?.type !== 'select') reject('only SELECT');

  let noStar = false;
  for (const entry of parser.tableList(sqlText, OPT)) {
    const [action, db, table] = entry.split('::');
    if (action !== 'select') reject('only SELECT');
    if (NO_STAR_TABLES.has(lower(table))) noStar = true;
    checkTable(db === 'null' ? null : db, table, dbName);
  }

  const root = ast;
  const rootPlain = !root._next && !root.set_op;
  const aliasSet = new Set();
  if (rootPlain && Array.isArray(root.columns)) {
    for (const item of root.columns) if (item.as && isSensCol(item.expr)) aliasSet.add(lower(item.as));
  }

  const sensitiveAllowed = (node, stack) => {
    const [p1, k1] = stack.at(-1) ?? [];
    const [p2, k2] = stack.at(-2) ?? [];
    // bare column in the outermost SELECT list → masked in the response
    if (k1 === 'expr' && p1 && !p1.type && 'as' in p1 && p2 === root && k2 === 'columns' && rootPlain) return true;
    // COUNT(col) / COUNT(DISTINCT col)
    if (k1 === 'expr' && p2?.type === 'aggr_func' && p2.name === 'COUNT' && k2 === 'args') return true;
    if (p1?.type === 'binary_expr') {
      const other = k1 === 'left' ? p1.right : p1.left;
      // equality join between two sensitive columns (a.cid = b.cid)
      if (['=', '<=>'].includes(p1.operator) && isSensCol(other)) return true;
      if (/^IS( NOT)?$/i.test(p1.operator) && k1 === 'left' && p1.right?.type === 'null') return true;
    }
    // GROUP BY col
    if (k1 === 'columns' && k2 === 'groupby') return true;
    if (k1 === 'groupby') return true;
    // WHERE / JOIN ... ON only filter rows, so the value never reaches the output.
    // Accepted trade-off: a caller can probe values (cid LIKE '1%').
    return stack.some(([, k]) => k === 'where' || k === 'on');
  };

  const walk = (node, stack) => {
    if (Array.isArray(node)) { node.forEach((n) => walk(n, stack)); return; }
    if (!node || typeof node !== 'object') return;

    switch (node.type) {
      case 'select': {
        if (node.into && (node.into.keyword || node.into.expr || node.into.type)) reject('INTO is not allowed');
        if (node.locking_read) reject('locking reads are not allowed');
        for (const item of Array.isArray(node.columns) ? node.columns : []) {
          if (!item.as) continue;
          if (CREDENTIAL.test(lower(item.as))) reject(`alias ${item.as} not allowed`);
          const e = item.expr;
          const okExpr = isSensCol(e) || isCount(e);
          if (isSensitive(lower(item.as)) && !okExpr) {
            reject(`alias ${item.as} looks sensitive; give computed columns a neutral alias`);
          }
        }
        for (const o of Array.isArray(node.orderby) ? node.orderby : []) {
          if (o.expr?.type === 'number' && Array.isArray(node.columns)) {
            const target = node.columns[o.expr.value - 1]?.expr;
            if (isSensCol(target) || (target?.type === 'column_ref' && colName(target) === '*')) {
              reject('ORDER BY on a sensitive column is not allowed');
            }
          }
        }
        break;
      }
      case 'column_ref': {
        const c = colName(node);
        const [p1, k1] = stack.at(-1) ?? [];
        const [p2, k2] = stack.at(-2) ?? [];
        if (c === '*') {
          if (!(k1 === 'expr' && p1 && !p1.type && p2 === root && k2 === 'columns' && rootPlain)) {
            reject('SELECT * is only allowed in the outermost query (use SELECT 1 / explicit columns in subqueries)');
          }
          if (noStar) reject('SELECT * is not allowed on patient/person; list the columns (COUNT(*) is fine)');
          return;
        }
        if (CREDENTIAL.test(c)) reject(`column ${c} is not allowed (credentials)`);
        const sensitive = isSensitive(c) || aliasSet.has(c);
        if (sensitive && !sensitiveAllowed(node, stack)) {
          reject(`sensitive column ${c} may only be selected directly (returned hashed), counted with COUNT(), `
            + 'used freely in WHERE and JOIN ... ON, or used in GROUP BY; '
            + 'functions in the SELECT list, HAVING, ORDER BY, subquery/CTE/UNION output are blocked');
        }
        return;
      }
      case 'function':
      case 'aggr_func': {
        if (DENY_FUNCS.has(funcName(node).split('.').pop())) reject(`function ${funcName(node)} is not allowed`);
        break;
      }
      case 'assign':
        reject('variable assignment not allowed');
        break;
      default:
    }
    for (const [k, v] of Object.entries(node)) {
      if (k === 'loc' || k === 'tableList' || k === 'columnList') continue;
      if (v && typeof v === 'object') walk(v, [...stack, [node, k]]);
    }
  };
  walk(root, []);

  let hasLimit = false;
  for (let s = root; s; s = s._next) if (s.limit?.value?.length) hasLimit = true;

  // Output positions to mask, known from the AST (only when the outer list has no *).
  const cols = Array.isArray(root.columns) ? root.columns : [];
  const star = cols.some((it) => it.expr?.type === 'column_ref' && colName(it.expr) === '*');
  const positions = (test) => (!rootPlain || star ? [] : cols.map((it, i) => (test(it.expr) ? i : -1)).filter((i) => i >= 0));
  return { maskIdx: positions(isSensCol), countIdx: positions(isCount), hasLimit };
}

// Returns { kind: 'select' | 'show' | 'explain', sql, maskIdx, countIdx, hasLimit } or throws GuardError.
// countIdx: COUNT() output positions, plain numbers even when the alias looks sensitive.
export function checkSql(rawSql, dbName) {
  const sql = rawSql.trim().replace(/;\s*$/, '');
  const code = lex(sql);
  if (code.includes(';')) reject('exactly one statement');
  for (const [re, msg] of DENY_TEXT) if (re.test(code)) reject(msg);

  const first = code.trim().split(/\s+/)[0].toLowerCase();
  const db = lower(dbName);
  if (first === 'show' || first === 'describe' || first === 'desc') {
    checkShow(code, db);
    return { kind: 'show', sql, maskIdx: [], countIdx: [] };
  }
  if (first === 'explain') {
    const inner = sql.replace(/^\s*explain\s+/i, '');
    if (!/^(select|with)\b/i.test(inner)) reject('only EXPLAIN SELECT');
    checkSelect(inner, db);
    return { kind: 'explain', sql, maskIdx: [], countIdx: [] };
  }
  if (first === 'select' || first === 'with') {
    return { kind: 'select', sql, ...checkSelect(sql, db) };
  }
  return reject('allowed: SELECT, WITH ... SELECT, SHOW TABLES/COLUMNS/INDEX/CREATE TABLE, DESCRIBE, EXPLAIN SELECT');
}
