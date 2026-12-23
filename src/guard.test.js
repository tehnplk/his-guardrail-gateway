import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSql, GuardError, isSensitive, maskCids } from './guard.js';

const check = (sql) => checkSql(sql, 'hos');
const rejects = (sql) => assert.throws(() => check(sql), GuardError, sql);

test('sensitive column names', () => {
  for (const c of ['cid', 'father_cid', 'fathercid', 'lname', 'passport_no', 'hometel', 'informtel', 'mobile_phone_number',
    'addrpart', 'informaddr', 'home_address', 'email',
    'pid', 'PID', 'pttypeno', 'pttype_no', 'cardno', 'father', 'MOTHER', 'informname', 'mathername', 'sps_name']) assert.ok(isSensitive(c), c);
  for (const c of ['hn', 'fname', 'birthday', 'addressid', 'pttype', 'pttypename', 'person_id', 'father_person_id', 'icode', 'name']) assert.ok(!isSensitive(c), c);
});

test('valid citizen ids are hashed in any output value, everything else is untouched', () => {
  const h = (v) => `<${v}>`;
  assert.equal(maskCids('1234567890121', h), '<1234567890121>');
  assert.equal(maskCids(1234567890121, h), '<1234567890121>');
  assert.equal(maskCids('บัตร 1-2345-67890-12-1 โทร', h), 'บัตร <1234567890121> โทร');
  const date = new Date();
  for (const v of ['1234567890123', '12345678901210', '690101123456', '0000001', '', null, 42, date]) assert.equal(maskCids(v, h), v);
});

test('sensitive output columns are masked, also behind an alias or backticks', () => {
  assert.deepEqual(check('select hn, passport_no a, `addrpart` as b, `cid` as c from patient').maskIdx, [1, 2, 3]);
});

test('SELECT * refused when the query touches patient/person', () => {
  for (const sql of ['select * from patient', 'select distinct * from Person', 'select hn, p.* from `patient` p',
    'select * from hos.patient', 'select o.* from ovst o join patient p on p.hn = o.hn', 'explain select * from patient',
    'select * from ovst where hn in (select hn from patient)']) rejects(sql);
  check('select count(*) from patient');
  check('select * from ovst');
  check("select * from ovst where note = 'patient'");
});

test('COUNT with a sensitive-looking alias stays a number', () => {
  const r = check('select cid, count(*) total_cid from patient group by cid');
  assert.deepEqual([r.maskIdx, r.countIdx], [[0], [1]]);
  rejects('select max(hn) total_cid from patient');
});

test('sensitive columns may filter rows, and the output stays masked', () => {
  for (const where of ["cid = '1234567890123'", "lname like 'ท%'", "cid in ('1', '2')", "cid between '1' and '2'",
    "left(cid, 1) = '1' or not (hometel <> '')", "md5(cid) = 'd41d8cd98f00b204e9800998ecf8427e'",
    'cid in (select cid from person)']) {
    assert.deepEqual(check(`select hn, cid as x from patient where ${where}`).maskIdx, [1], where);
  }
  check("select p.hn from patient p join person q on trim(q.cid) = p.cid and q.lname = 'x'");
  check("select x.hn from (select hn from patient where cid = '1') x");
});

test('a sensitive value cannot reach the output unmasked, with or without WHERE', () => {
  for (const sql of [
    "select concat(fname, lname) x from patient where cid = '1'",
    "select left(cid, 1) x from patient where cid = '1'",
    'select md5(cid) x from patient',
    "select cid = '1234567890123' x from patient",
    "select x.a from (select cid a from patient where cid = '1') x",
    "select (select cid from patient where cid = '1') a from ovst",
    "with t as (select informaddr a from patient where cid = '1') select a from t",
    "select hn from patient where cid = '1' union select cid from patient",
    'select hn from patient order by cid',
    "select hn from ovst where hn = (select passweb from ovst)",
  ]) rejects(sql);
});
