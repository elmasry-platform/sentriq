// Standalone execution of the REAL migration 057 + 202612060001 against a stub schema (PGlite). Not a substitute for pgTAP on the real schema.
import { PGlite } from '@electric-sql/pglite';
import fs from 'fs';
const dir = new URL('../../supabase/migrations/', import.meta.url).pathname;
const stub = fs.readFileSync(new URL('./stub_schema.sql', import.meta.url), 'utf8');
const U = n => `00000000-0000-0000-0000-00000000000${n}`;
let pass = 0, fail = 0;
const t = (name, ok, extra = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'} ${name} ${ok ? '' : extra}`); };
const db = new PGlite();
await db.exec(stub);
await db.exec(fs.readFileSync(dir + '202611250057_platform_operator_aal2.sql', 'utf8'));
// seed the live shape: subowner 2 holds the 14 explicit grants, not the five
const five = ['delegation.review','delegation.revoke','member.entitlements','member.permissions','superadmin.capability'];
await db.exec(`insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  select '${U(2)}',permission_key,true,'${U(1)}','seed' from iam.platform_permission_catalog where permission_key not in (${five.map(k=>`'${k}'`).join(',')});
  insert into iam.platform_permission_grants values ('${U(3)}','company.lifecycle',true,'${U(1)}','seed',now());`);
const as = async (uid) => db.exec(`select set_config('request.jwt.claim.sub','${uid ?? ''}',false)`);
const allowed = async (uid, key, actor = null) => { await as(uid); const r = await db.query(`select private.platform_permission_allowed($1, $2::uuid) a`, [key, actor]); return r.rows[0].a; };
const keys = (await db.query('select permission_key from iam.platform_permission_catalog order by 1')).rows.map(r => r.permission_key);
const snapshot = async uid => { const o = {}; for (const k of keys) o[k] = await allowed(uid, k); return o; };

// BEFORE (057 behaviour: default-allow)
const before = await snapshot(U(2));
t('BEFORE: sub-owner holds all 19 keys (default-allow, matches live finding)', Object.values(before).every(v => v === true));
await db.exec(fs.readFileSync(dir + '202612060001_platform_permission_default_deny.sql', 'utf8'));
const after = await snapshot(U(2));
const grantedKeys = keys.filter(k => !five.includes(k));
t('AFTER: the 14 explicit grants are preserved exactly', grantedKeys.length === 14 && grantedKeys.every(k => after[k] === true));
t('AFTER: the 5 ungranted keys are denied', five.every(k => after[k] === false), JSON.stringify(five.map(k => after[k])));
t('AFTER: missing grant row is denied', (await allowed(U(3), 'member.permissions')) === false);
t('AFTER: seeded-only sub-owner holds only company.lifecycle', Object.entries(await snapshot(U(3))).filter(([, v]) => v).map(([k]) => k).join() === 'company.lifecycle');
// explicit grant then works
await db.exec(`insert into iam.platform_permission_grants values ('${U(3)}','member.permissions',true,'${U(1)}','x',now())`);
t('AFTER: explicit grant works', (await allowed(U(3), 'member.permissions')) === true);
await db.exec(`update iam.platform_permission_grants set granted=false where user_id='${U(3)}' and permission_key='member.permissions'`);
t('AFTER: granted=false is denied', (await allowed(U(3), 'member.permissions')) === false);
// new key
await db.exec(`insert into iam.platform_permission_catalog values ('test.new_key')`);
t('AFTER: new catalog key denied to sub-owner (with 14 grants)', (await allowed(U(2), 'test.new_key')) === false);
t('AFTER: new catalog key allowed to owner', (await allowed(U(1), 'test.new_key')) === true);
await db.exec(`insert into iam.platform_permission_grants values ('${U(2)}','test.new_key',true,'${U(1)}','x',now())`);
t('AFTER: new key allowed once granted', (await allowed(U(2), 'test.new_key')) === true);
t('AFTER: NULL key denied (sub-owner)', (await allowed(U(2), null)) === false);
t('AFTER: NULL key denied (owner)', (await allowed(U(1), null)) === false);
t('AFTER: unregistered key denied (owner)', (await allowed(U(1), 'no.such')) === false);
const ownerSnap = await snapshot(U(1));
t('AFTER: owner holds every catalog key', Object.values(ownerSnap).every(Boolean));
await db.exec(`update iam.platform_operators set active=false where user_id='${U(2)}'`);
t('AFTER: inactive sub-owner denied', (await allowed(U(2), 'company.lifecycle')) === false);
t('AFTER: no session denied', (await allowed(null, 'company.lifecycle')) === false);
t('AFTER: non-operator denied', (await allowed(U(4), 'company.lifecycle')) === false);
// p_actor path (service_role style: explicit actor different from session)
await db.exec(`update iam.platform_operators set active=true where user_id='${U(2)}'`);
t('AFTER: explicit p_actor honours default-deny (ungranted)', (await allowed(U(4), 'member.permissions', U(2))) === false);
t('AFTER: explicit p_actor honours explicit grant', (await allowed(U(4), 'company.lifecycle', U(2))) === true);
// AAL clause carried over from 057
await db.exec(`update iam.platform_security_settings set enabled=true, reason='test'`); // trigger from 057 (no preflight in 057)
await db.exec(`select set_config('request.jwt.claims','{"aal":"aal1"}',false)`);
t('AFTER: AAL switch ON + aal1 denies a granted key', (await allowed(U(2), 'company.lifecycle')) === false);
await db.exec(`select set_config('request.jwt.claims','{"aal":"aal2"}',false)`);
t('AFTER: AAL switch ON + aal2 allows a granted key', (await allowed(U(2), 'company.lifecycle')) === true);
// rollback file restores prior behaviour
await db.exec(`update iam.platform_security_settings set enabled=false, reason='test off'`);
await db.exec(fs.readFileSync(new URL('../../supabase/rollbacks/202612060001_platform_permission_default_deny.rollback.sql', import.meta.url), 'utf8'));
await db.exec(`delete from iam.platform_permission_grants where user_id='${U(3)}'; insert into iam.platform_permission_grants values ('${U(3)}','company.lifecycle',true,'${U(1)}','seed',now())`);
t('ROLLBACK: restores default-allow (ungranted key allowed again)', (await allowed(U(3), 'delegation.review')) === true);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
