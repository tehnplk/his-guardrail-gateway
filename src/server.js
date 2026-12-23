import express from 'express';
import mysql from 'mysql2/promise';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { checkSql, GuardError, isSensitive, maskCids, CREDENTIAL } from './guard.js';

const env = process.env;
const PORT = Number(env.PORT || 3000);
const HOST = env.HOST || '127.0.0.1';
const API_KEY = env.API_KEY ?? '';
const DB_NAME = env.DB_NAME ?? '';
const MAX_ROWS = Number(env.MAX_ROWS || 1000);
const QUERY_TIMEOUT_SEC = Number(env.QUERY_TIMEOUT_SEC || 10);
const RATE_LIMIT_PER_MIN = Number(env.RATE_LIMIT_PER_MIN || 120);
const MAX_SQL_LENGTH = 20000;
const MASK_PEPPER = env.MASK_PEPPER ?? '';

const fail = (msg) => { console.error(msg); process.exit(1); };
if (API_KEY.length < 32 || /change-?me|example|test|password/i.test(API_KEY)) {
  fail('API_KEY must be at least 32 characters and not a sample value');
}
if (!DB_NAME) fail('DB_NAME is not set');
if (MASK_PEPPER.length < 32) fail('MASK_PEPPER must be at least 32 random characters');
// Callers know API_KEY, so using it as the pepper would let them reverse the hashes.
if (MASK_PEPPER === API_KEY) fail('MASK_PEPPER must differ from API_KEY');
if (env.DB_USER === 'root') console.warn('warning: DB_USER is root; use a SELECT-only user');

const pool = mysql.createPool({
  host: env.DB_HOST || '127.0.0.1',
  port: Number(env.DB_PORT || 3306),
  user: env.DB_USER,
  password: env.DB_PASSWORD,
  database: DB_NAME,
  charset: env.DB_CHARSET || 'utf8mb4',
  connectionLimit: 5,
});

// null stays null and '' stays ''; anything else becomes a hash of its string form.
// Keyed on purpose: a plain hash of a 13-digit cid or a phone number is reversed by trying every value.
const hash = (v) => createHmac('sha256', MASK_PEPPER).update(String(v)).digest('hex');
const mask = (v) => (v == null || v === '' ? v : hash(v));

const sha = (s) => createHash('sha256').update(String(s)).digest();
const KEY_HASH = sha(API_KEY);
const keyOk = (k) => typeof k === 'string' && timingSafeEqual(sha(k), KEY_HASH);

// DB errors whose text only names things from the caller's own SQL (no row values).
const SAFE_ERRNO = new Set([1052, 1054, 1055, 1060, 1064, 1066, 1109, 1111, 1140, 1146, 1222, 1241, 1242, 1248, 1305, 1582, 1583, 1584, 1630]);
function dbError(err) {
  if (err.errno === 1969) return [400, { error: 'timeout', message: `query exceeded ${QUERY_TIMEOUT_SEC}s; add WHERE/LIMIT or use indexed columns` }];
  if (err.errno === 1792) return [403, { error: 'read_only', message: 'write statements are not allowed' }];
  if (SAFE_ERRNO.has(err.errno)) {
    const message = String(err.message).split(`${DB_NAME}.`).join('').slice(0, 300);
    return [400, { error: 'sql_error', code: err.code, message }];
  }
  if (['ECONNREFUSED', 'PROTOCOL_CONNECTION_LOST', 'ETIMEDOUT', 'ER_ACCESS_DENIED_ERROR'].includes(err.code)) {
    return [503, { error: 'db_unavailable' }];
  }
  return [400, { error: 'db_error', code: err.code ?? 'UNKNOWN' }];
}

// Streams rows and keeps only the first MAX_ROWS; the rest are read and dropped
// (max_statement_time bounds how long that can take).
function runQuery(conn, sql) {
  return new Promise((resolve, reject) => {
    let fields = [];
    const rows = [];
    let truncated = false;
    const q = conn.connection.query({ sql, rowsAsArray: true, timeout: (QUERY_TIMEOUT_SEC + 5) * 1000 });
    q.on('fields', (f) => { fields = f ?? []; });
    q.on('result', (row) => {
      if (!Array.isArray(row)) return;
      if (rows.length < MAX_ROWS) rows.push(row);
      else truncated = true;
    });
    q.on('error', reject);
    q.on('end', () => resolve({ fields, rows, truncated }));
  });
}

const hits = new Map();
setInterval(() => hits.clear(), 60_000).unref();
function rateLimit(req, res, next) {
  const n = (hits.get(req.ip) ?? 0) + 1;
  hits.set(req.ip, n);
  if (n > RATE_LIMIT_PER_MIN) return res.status(429).json({ error: 'rate_limited', message: 'too many requests; retry in a minute' });
  next();
}

const app = express();
app.disable('x-powered-by');
app.disable('etag');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'",
    'Referrer-Policy': 'no-referrer',
  });
  next();
});
app.use(express.json({ limit: '100kb' }));

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.post('/sql', rateLimit, async (req, res) => {
  if (!keyOk(req.get('x-api-key'))) {
    return res.status(401).json({ error: 'invalid api key' });
  }

  const { sql, params = [] } = req.body ?? {};
  if (typeof sql !== 'string' || !sql.trim()) {
    return res.status(400).json({ error: 'bad_request', message: 'sql must be a non-empty string' });
  }
  if (sql.length > MAX_SQL_LENGTH) {
    return res.status(400).json({ error: 'bad_request', message: `sql longer than ${MAX_SQL_LENGTH} characters` });
  }
  if (!Array.isArray(params) || params.some((p) => p !== null && typeof p === 'object')) {
    return res.status(400).json({ error: 'bad_request', message: 'params must be an array of plain values' });
  }

  // Check exactly the text that will run (params already inlined and escaped).
  let checked;
  try {
    checked = checkSql(params.length ? mysql.format(sql, params) : sql, DB_NAME);
  } catch (err) {
    if (err instanceof GuardError) return res.status(403).json({ error: 'rejected', message: err.message });
    throw err;
  }

  let conn;
  let destroyed = false;
  try {
    conn = await pool.getConnection();
    await conn.query(`SET SESSION max_statement_time = ${QUERY_TIMEOUT_SEC}`);
    await conn.query('START TRANSACTION READ ONLY');
    // No LIMIT: let the server stop after MAX_ROWS + 1 rows instead of streaming millions.
    const runSql = checked.kind === 'select' && !checked.hasLimit ? `${checked.sql} LIMIT ${MAX_ROWS + 1}` : checked.sql;
    const { fields, rows, truncated } = await runQuery(conn, runSql);

    const names = fields.map((f) => f.name);
    const bad = fields.find((f) => CREDENTIAL.test(f.name) || CREDENTIAL.test(f.orgName ?? ''));
    if (bad) {
      return res.status(403).json({ error: 'rejected', message: `result contains credential column ${bad.name}; list columns explicitly` });
    }
    const maskSet = new Set(checked.maskIdx);
    fields.forEach((f, i) => {
      if (checked.countIdx.includes(i)) return;
      if (isSensitive(f.name) || isSensitive(f.orgName ?? '')) maskSet.add(i);
    });

    // Unique keys so duplicate names (a.cid, b.cid) cannot overwrite each other.
    const keys = [];
    const seen = new Map();
    for (const n of names) {
      const c = (seen.get(n) ?? 0) + 1;
      seen.set(n, c);
      keys.push(c === 1 ? n : `${n}_${c}`);
    }
    const out = rows.map((r) => Object.fromEntries(keys.map((k, i) => [k, maskSet.has(i) ? mask(r[i]) : maskCids(r[i], hash)])));

    res.json({
      columns: keys,
      masked: keys.filter((_, i) => maskSet.has(i)),
      maskAlgo: 'hmac-sha256',
      rowCount: out.length,
      truncated,
      maxRows: MAX_ROWS,
      rows: out,
    });
  } catch (err) {
    console.error('query failed:', err.code ?? 'UNKNOWN', err.errno ?? '');
    if (conn && !err.errno) { conn.connection.destroy(); destroyed = true; }
    const [status, body] = dbError(err);
    res.status(status).json(body);
  } finally {
    if (conn && !destroyed) {
      await conn.query('ROLLBACK').catch(() => {});
      conn.release();
    }
  }
});

app.use((req, res) => res.status(404).json({ error: 'not_found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid_json' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'body_too_large' });
  console.error('internal error:', err.code ?? err.name);
  res.status(500).json({ error: 'internal_error' });
});

app.listen(PORT, HOST, () => {
  console.log(`his-guardrail-gateway listening on http://${HOST}:${PORT}`);
});
