# his-guardrail-gateway

Read-only SQL gateway for a hospital information system, built for an LLM agent loop. It checks every query and pseudonymizes personal data in the results.

Supports HOSxP (MariaDB/MySQL) only: the blocked tables and sensitive columns are HOSxP names. Review them in `src/guard.js` before pointing it at another HIS.

```
npm install
copy .env.example .env   # then fill in values (API_KEY and MASK_PEPPER >= 32 chars, DB_NAME required)
npm start                # http://127.0.0.1:3000
npm run dev              # restart on file change
npm test                 # guard tests, no DB needed
```

## Endpoints

- `GET /health` → `{ "status": "ok" }`
- `POST /sql` — one read-only statement

```
POST /sql
x-api-key: <API_KEY>
Content-Type: application/json

{ "sql": "SELECT hn, cid FROM patient WHERE hn = ? LIMIT 5", "params": ["0000001"] }
```

Response `200`:
```
{ "columns": ["hn","cid"], "masked": ["cid"], "maskAlgo": "hmac-sha256",
  "rowCount": 1, "truncated": false, "maxRows": 1000, "rows": [ { "hn": "...", "cid": "<64 hex>" } ] }
```
Duplicate column names get a suffix (`cid`, `cid_2`).

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` / `invalid_json` | body or `params` wrong, malformed JSON |
| 400 | `sql_error` | unknown column/table, syntax, … (message without data values or DB name) |
| 400 | `timeout` | query ran longer than `QUERY_TIMEOUT_SEC` |
| 400 | `db_error` | any other DB error (code only) |
| 401 | | wrong or missing `x-api-key` |
| 403 | `rejected` | blocked by the SQL guard; `message` says what to change |
| 429 | `rate_limited` | more than `RATE_LIMIT_PER_MIN` requests from one IP |
| 503 | `db_unavailable` | DB down |

## What the guard allows (src/guard.js)

- `SELECT` / `WITH … SELECT` (JOIN, GROUP BY, HAVING, subqueries, UNION), `EXPLAIN SELECT`
- `SHOW [FULL] TABLES [LIKE '…']`, `SHOW COLUMNS|FIELDS|INDEX FROM t`, `SHOW CREATE TABLE t`, `DESCRIBE t`
- Only tables of `DB_NAME` (+ `information_schema` tables/columns/statistics/key_column_usage/…)
- No comments (`/* */`, `--`, `#`), no `INTO`, no locking reads, no variables, no `;` chains
- Blocked functions: `LOAD_FILE`, `SLEEP`, `BENCHMARK`, `EXTRACTVALUE`, `UPDATEXML`, `GET_LOCK` …
- Blocked tables: staff password / token tables (`opduser`, `officer`, `web_pwd`, `web_user`, …) and columns named like `password`, `passweb`, `pwd`, `token`, `secret`, `api_key`

### Sensitive columns (returned hashed)

Column name (lower-case) matches `cid` / `tel` as a word part (`cid`, `father_cid`, `cid_key`, `hometel`, `emp_tel_number`, `ptt_tel_home`), or contains `phone`, `mobile`, `email`, `passport`, `addr` (not `addressid`), `lname`, `last_name`, `surname`, `full_name`, `นามสกุล`, `เบอร์`, `โทร`, `ที่อยู่`.
Checked on the result name, the source column (`orgName`) and the query AST, so `cid AS x` is still hashed.

- HOSxP columns that hold citizen ids or full names under other names are included too: `pid`, `pttypeno`, `pttype_no`, `cardno`, `father`, `mother`, `couple`, `insid`, `personal_id`, `deformed_no`, `informname`, `father_name`, `mother_name`, `mathername`, `spsname`.
- Any valid Thai citizen id (13 digits, correct check digit) in any other output value is hashed as well, also inside free text. Phone numbers and names inside free text are not detected.
- `null` stays `null`, `''` stays `''`, anything else → HMAC-SHA256 hex keyed with `MASK_PEPPER`. The same value always gives the same hash, so rows can still be matched, but without the pepper a hash cannot be reversed. Keep the pepper on the server only.
- Sensitive columns may be used freely in `WHERE` and `JOIN … ON` (`cid = '…'`, `lname LIKE '…%'`, functions, ranges, subqueries). This lets a caller probe values; only the output is protected.
- In the output they may only be selected directly in the outer query (returned hashed) or counted (`COUNT(cid)`, `COUNT(DISTINCT cid)`). `GROUP BY` is allowed.
- A returned hash cannot be used in `WHERE` to find the row again. Use `hn` / `vn` / `an` to go back to a row.
- `SELECT *` is rejected when the query touches `patient` or `person`; list the columns.
- Everything else is rejected: functions, arithmetic and comparisons on them in the `SELECT` list (`CONCAT`, `SUBSTRING`, `CAST`, …), `HAVING`, `ORDER BY`, output from subqueries / CTE / UNION, `SELECT *` inside subqueries.
- Give computed columns neutral aliases. An alias like `total_cid` is accepted only on `COUNT()`, which stays a number.

## Limits

- `MAX_ROWS` (1000): a `LIMIT` is added when missing; extra rows are dropped and `truncated: true` is set.
- `QUERY_TIMEOUT_SEC` (10): MariaDB `max_statement_time` per request.
- Listens on `HOST` (default `127.0.0.1`). Starts only with a strong `API_KEY`.

## Not covered by the API

- `hn`, `fname` and `birthday` are returned as they are, and `WHERE` allows probing, so the output is pseudonymized, not anonymous. Give `API_KEY` only to people you trust with the data.
- The guard is a parser-based filter. Always run it with a SELECT-only DB user; the strongest setup is a user that can read only masked views:

```sql
CREATE USER 'hosapi_ro'@'%' IDENTIFIED BY '<random password>';
GRANT SELECT ON `<DB_NAME>`.* TO 'hosapi_ro'@'%';
```

- There is no TLS. Put an HTTPS proxy in front before listening on anything but `127.0.0.1`.
