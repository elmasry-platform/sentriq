// Standalone execution of the REAL migrations 057 + 202612060002 (+ rollback) against a stub schema (PGlite).
// Not a substitute for pgTAP on the real schema (supabase test db).
import { PGlite } from '@electric-sql/pglite';
import fs from 'fs';
const dir = new URL('../../supabase/migrations/', import.meta.url).pathname;
const rb = new URL('../../supabase/rollbacks/', import.meta.url).pathname;
const stub = fs.readFileSync(new URL('./stub_schema.sql', import.meta.url), 'utf8');
const U = n => `00000000-0000-0000-0000-00000000000${n}`;
let pass = 0, fail = 0;
const t = (name, ok, extra = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'} ${name} ${ok ? '' : extra}`); };
const db = new PGlite();
const throws = async (name, sql, code) => { try { await db.exec(sql); t(name, false, 'did not throw'); } catch (e) { t(name, (e.message || '').includes(code), e.message); } };
await db.exec(stub);
await db.exec(fs.readFileSync(dir + '202611250057_platform_operator_aal2.sql', 'utf8'));
const claims = c => db.exec(`select set_config('request.jwt.claims', ${c === null ? "''" : `'${c}'`}, false)`);
const sub = u => db.exec(`select set_config('request.jwt.claim.sub','${u ?? ''}',false)`);
const q1 = async sql => (await db.query(sql)).rows[0].a;
const aalOk = () => q1('select private.platform_aal_ok() a');
const required = () => q1('select private.platform_aal2_required() a');
const setOn = (on, reason) => db.exec(`update iam.platform_security_settings set enabled=${on}, reason='${reason}' where setting_key='require_aal2'`);
const dropRow = () => db.exec(`set session_replication_role = replica; delete from iam.platform_security_settings; set session_replication_role = origin;`);
const addRow = () => db.exec(`set session_replication_role = replica; insert into iam.platform_security_settings(setting_key,enabled,reason) values('require_aal2',false,'restore'); set session_replication_role = origin;`);
const status = async () => JSON.parse(JSON.stringify((await db.query('select private.platform_aal2_rollout_status() a')).rows[0].a));

// ---- BEFORE (057): missing row fails open
await dropRow();
await claims('{"aal":"aal1"}');
t('BEFORE (057): missing settings row => aal check passes with aal1 (fail-open, the finding)', (await aalOk()) === true);
await addRow();

await db.exec(fs.readFileSync(dir + '202612060002_platform_aal2_readiness.sql', 'utf8'));

// ---- row present, switch OFF: behaviour unchanged (no activation)
await claims('{"aal":"aal1"}');
t('OFF: present row, switch off => ok with aal1 (unchanged, nothing activated)', (await aalOk()) === true);
t('OFF: effective required = false', (await required()) === false);
// ---- missing row now fails closed
await dropRow();
await claims('{"aal":"aal1"}');
t('MISSING ROW: aal1 denied (fail closed)', (await aalOk()) === false);
await claims(null);
t('MISSING ROW: no claims denied', (await aalOk()) === false);
await claims('{"aal":"aal2"}');
t('MISSING ROW: aal2 satisfied => ok', (await aalOk()) === true);
await addRow();

// ---- enrolment guard on switching ON
let s = await status();
t('STATUS: 1 active owner, 0 enrolled, not safe', s.active_owners === 1 && s.active_owners_with_verified_factor === 0 && s.safe_to_enable === false, JSON.stringify(s));
await throws('ENABLE blocked: owner has no factor', `update iam.platform_security_settings set enabled=true, reason='try'`, 'platform_aal2_owner_not_enrolled');
await db.exec(`insert into auth.mfa_factors(user_id,status) values('${U(1)}','unverified')`);
await throws('ENABLE blocked: only an unverified factor', `update iam.platform_security_settings set enabled=true, reason='try'`, 'platform_aal2_owner_not_enrolled');
await db.exec(`insert into iam.platform_operators(user_id,operator_role) values('${U(5)}','owner'); insert into auth.mfa_factors(user_id,status) values('${U(5)}','verified')`);
await throws('ENABLE blocked: second owner enrolled but first is not', `update iam.platform_security_settings set enabled=true, reason='try'`, 'platform_aal2_owner_not_enrolled');
await db.exec(`update auth.mfa_factors set status='verified' where user_id='${U(1)}'`);
t('STATUS: all active owners enrolled => safe_to_enable', (await status()).safe_to_enable === true);
await throws('ENABLE blocked without a new reason (057 rule kept)', `update iam.platform_security_settings set enabled=true, reason='restore'`, 'platform_security_setting_reason_required');
await setOn(true, 'owners enrolled');
t('ENABLED: effective required = true', (await required()) === true);
await claims('{"aal":"aal2"}'); t('ON: aal2 satisfied => ok', (await aalOk()) === true);
await claims('{"aal":"aal1"}'); t('ON: aal1 (insufficient assurance) => denied', (await aalOk()) === false);
await claims('{}'); t('ON: aal claim absent => denied', (await aalOk()) === false);
await claims(null); t('ON: no claims => denied', (await aalOk()) === false);
await claims('not json'); t('ON: malformed claims => denied', (await aalOk()) === false);
await claims('{"aal":"AAL2"}'); t('ON: wrong-case aal => denied', (await aalOk()) === false);
await sub(U(1)); await claims('{"aal":"aal1"}');
t('ON: owner aal1 is_platform_operator() false', (await q1('select private.is_platform_operator() a')) === false);
t('ON: owner aal1 is_platform_owner() false', (await q1('select private.is_platform_owner() a')) === false);
await claims('{"aal":"aal2"}');
t('ON: owner aal2 is_platform_owner() true', (await q1('select private.is_platform_owner() a')) === true);
// disable is always allowed (break-glass), even when nobody is enrolled
await db.exec(`delete from auth.mfa_factors`);
await setOn(false, 'break-glass test');
t('DISABLE allowed with zero enrolled owners (break-glass)', (await required()) === false);
await throws('ENABLE blocked again after factors vanished', `update iam.platform_security_settings set enabled=true, reason='try'`, 'platform_aal2_owner_not_enrolled');
// delete / truncate / insert
await throws('DELETE of the settings row blocked', `delete from iam.platform_security_settings`, 'platform_security_setting_not_deletable');
await throws('TRUNCATE of the settings table blocked', `truncate iam.platform_security_settings`, 'platform_security_setting_not_deletable');
await dropRow();
await throws('INSERT enabled=true blocked while owners are not enrolled', `insert into iam.platform_security_settings(setting_key,enabled,reason) values('require_aal2',true,'x')`, 'platform_aal2_owner_not_enrolled');
await db.exec(`insert into iam.platform_security_settings(setting_key,enabled,reason) values('require_aal2',false,'restore')`);
t('INSERT enabled=false allowed', (await status()).setting_row_present === true);

// ---- service-role bypass: api.set_membership_status
const T = '00000000-0000-0000-0000-0000000000a1';
const M = n => `00000000-0000-0000-0000-0000000000b${n}`;
await db.exec(`insert into core.tenants(id) values('${T}');
 insert into iam.memberships(id,tenant_id,user_id,member_role,status) values
 ('${M(1)}','${T}','${U(7)}','employee','active'),
 ('${M(2)}','${T}','${U(8)}','employee','active'),
 ('${M(3)}','${T}','${U(9)}','company_superadmin','active'),
 ('${M(4)}','${T}','${U(6)}','employee','active')`);
await db.exec(`select set_config('request.jwt.claim.role','service_role',false)`);
const sms = (m, actor) => `select api.set_membership_status('${T}','${m}','suspended','${actor}','test reason')`;
const mstatus = m => q1(`select status a from iam.memberships where id='${m}'`);
await db.exec(sms(M(1), U(1)));
t('SMS switch OFF: owner actor via service_role works', (await mstatus(M(1))) === 'suspended');
await db.exec(`insert into auth.mfa_factors(user_id,status) values('${U(1)}','verified'),('${U(5)}','verified')`);
await setOn(true, 'owners enrolled');
await throws('SMS switch ON: owner actor via service_role refused', sms(M(2), U(1)), 'platform_mfa_required_use_operator_rpc');
await throws('SMS switch ON: sub-owner actor via service_role refused', sms(M(2), U(2)), 'platform_mfa_required_use_operator_rpc');
t('SMS switch ON: refused call left the membership untouched', (await mstatus(M(2))) === 'active');
await db.exec(sms(M(2), U(9)));
t('SMS switch ON: company superadmin actor still works', (await mstatus(M(2))) === 'suspended');
await db.exec(`select set_config('request.jwt.claim.role','authenticated',false)`);
await throws('SMS non-service_role caller refused (unchanged)', sms(M(4), U(1)), 'membership_status_change_not_allowed');
// documented, intentionally unchanged: explicit p_actor skips the session aal check inside platform_permission_allowed
await db.exec(`insert into iam.platform_permission_grants values('${U(2)}','company.lifecycle',true,'${U(1)}','x',now())`);
await sub(U(4)); await claims('{"aal":"aal1"}');
t('NOTE (unchanged by design): permission_allowed with explicit other p_actor does not read the session aal',
  (await q1(`select private.platform_permission_allowed('company.lifecycle','${U(2)}') a`)) === true);
// ---- rollback
await db.exec(fs.readFileSync(rb + '202612060002_platform_aal2_readiness.rollback.sql', 'utf8'));
await db.exec(`set session_replication_role = replica; delete from iam.platform_security_settings; set session_replication_role = origin;`);
await claims('{"aal":"aal1"}');
t('ROLLBACK: missing row fails open again (057)', (await aalOk()) === true);
t('ROLLBACK: helper functions dropped', (await q1(`select to_regproc('private.platform_aal2_required') is null a`)) === true);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
