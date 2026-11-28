-- 071 (HSE M02, D12 default): clear hint on the approver-differs refusal. Embeds the rollback and the migration. Needs 058 and 059 applied. Rolled back at the end.
begin;
select extensions.plan(10);
grant usage on schema extensions to anon, authenticated, service_role;
grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) select ('e0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','m-'||i||'@example.test',now(),now(),now() from generate_series(1,8) i;
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by) values ('e1000000-0000-0000-0000-00000000000a','M58','e0000000-0000-0000-0000-000000000001'),('e1000000-0000-0000-0000-00000000000b','M58 other','e0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
('e2000000-0000-0000-0000-000000000002','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000002','company_superadmin','m-2@example.test','active'),
('e2000000-0000-0000-0000-000000000003','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000003','company_superadmin','m-3@example.test','active'),
('e2000000-0000-0000-0000-000000000004','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000004','employee','m-4@example.test','active'),
('e2000000-0000-0000-0000-000000000005','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000005','company_superadmin','m-5@example.test','active'),
('e2000000-0000-0000-0000-000000000008','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000008','company_superadmin','m-8@example.test','active'),
('e2000000-0000-0000-0000-000000000006','e1000000-0000-0000-0000-00000000000b','e0000000-0000-0000-0000-000000000006','company_superadmin','m-6@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values ('e1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary'),('e1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary');
-- u2/u3/u5 company superadmins of A, u4 employee of A, u6 superadmin of B
create function extensions.d59() returns jsonb language sql immutable as $f$ select '{"sections":[{"id":"s1","title":{"en":"S","ar":"ق"},"description":{"en":"","ar":""},"questionIds":["q1"]}],"questions":[{"id":"q1","sectionId":"s1","type":"short_text","title":{"en":"Name","ar":"الاسم"},"required":true,"config":{"maxLength":100,"minLength":0},"conditions":[],"scoring":{"weight":1}}]}'::jsonb $f$;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
create temp table keep59 as select (select md5(coalesce(string_agg(t::text,'|' order by t::text),'')) from iam.role_permissions t) rp, (select md5(coalesce(string_agg(t::text,'|' order by t::text),'')) from iam.roles t) ro;
create function extensions.h71(p_id uuid, p_rev int) returns text language plpgsql as $f$
declare h text; m text; s text;
begin
  perform api.form_approve_publish(p_id, p_rev);
  return 'no error';
exception when others then
  get stacked diagnostics h = pg_exception_hint, m = message_text, s = returned_sqlstate;
  return s || '|' || m || '|' || coalesce(h, '');
end $f$;
grant execute on function extensions.h71(uuid, int) to authenticated;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t71.x', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"X","ar":"س"}','Safety',extensions.d59())::text, true);
select api.form_submit_for_approval(current_setting('t71.x')::uuid,1,'first version x');
select set_config('t71.y', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"Y","ar":"ص"}','Safety',extensions.d59())::text, true);
select api.form_submit_for_approval(current_setting('t71.y')::uuid,1,'first version y');
select set_config('t71.z', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"Z","ar":"ع"}','Safety',extensions.d59())::text, true);
reset role;
-- BEGIN EMBEDDED 071 ROLLBACK
-- Rollback of 071. Restores the 059 version of the approval guard (no hint). No data change.
create or replace function private.guard_form_version_insert() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); t hse.form_templates; v_errs jsonb;
begin
  if v_uid is null then
    new.snapshot_hash := coalesce(new.snapshot_hash, private.form_hash(new.snapshot));
    return new;
  end if;
  select * into t from hse.form_templates where id = new.template_id and tenant_id = new.tenant_id for update;
  if not found then raise exception 'form_not_found' using errcode = '22023'; end if;
  if t.status <> 'in_approval' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
  if not private.can_access_hse(t.tenant_id, 'hse.forms.approve', null, true) then raise exception 'form_approve_not_permitted' using errcode = '42501'; end if;
  if v_uid = t.submitted_by or v_uid = t.last_edited_by or v_uid = t.created_by then raise exception 'form_approver_must_differ_from_author' using errcode = '42501'; end if;
  v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
  if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
  new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
  new.snapshot := private.form_snapshot(t.id);
  new.snapshot_hash := private.form_hash(new.snapshot);
  new.change_note := t.change_note; new.submitted_by := t.submitted_by;
  new.approved_by := v_uid; new.approved_at := now(); new.published_by := v_uid;
  return new;
end $f$;
revoke all on function private.guard_form_version_insert() from public, anon, authenticated;
-- END EMBEDDED 071 ROLLBACK
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.x')::uuid,1)),'42501|form_approver_must_differ_from_author|','B1 before 071: the author is refused with the same code and message and no hint');
reset role;
-- BEGIN EMBEDDED 071
-- 071 (HSE M02, D12 default): when the only person who can approve is also the author, submitter or last editor, the refusal now carries a clear hint.
-- Same error code (42501) and same message text (form_approver_must_differ_from_author). Only a HINT is added.
create or replace function private.guard_form_version_insert() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); t hse.form_templates; v_errs jsonb;
begin
  if v_uid is null then
    new.snapshot_hash := coalesce(new.snapshot_hash, private.form_hash(new.snapshot));
    return new;
  end if;
  select * into t from hse.form_templates where id = new.template_id and tenant_id = new.tenant_id for update;
  if not found then raise exception 'form_not_found' using errcode = '22023'; end if;
  if t.status <> 'in_approval' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
  if not private.can_access_hse(t.tenant_id, 'hse.forms.approve', null, true) then raise exception 'form_approve_not_permitted' using errcode = '42501'; end if;
  if v_uid = t.submitted_by or v_uid = t.last_edited_by or v_uid = t.created_by then raise exception 'form_approver_must_differ_from_author' using errcode = '42501', hint = 'Another person must approve this template. Ask the company to add a second approver (a member with the forms approve key).'; end if;
  v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
  if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
  new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
  new.snapshot := private.form_snapshot(t.id);
  new.snapshot_hash := private.form_hash(new.snapshot);
  new.change_note := t.change_note; new.submitted_by := t.submitted_by;
  new.approved_by := v_uid; new.approved_at := now(); new.published_by := v_uid;
  return new;
end $f$;
revoke all on function private.guard_form_version_insert() from public, anon, authenticated;
-- END EMBEDDED 071
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.x')::uuid,1)),'42501|form_approver_must_differ_from_author|'||'Another person must approve this template. Ask the company to add a second approver (a member with the forms approve key).','H1 the author is refused with the same SQLSTATE and message, now with the hint');
select extensions.is(((select status from hse.form_templates where id=current_setting('t71.x')::uuid)),'in_approval','H2 the refused approval left the template in approval and no version was written');
select extensions.is(((select count(*)::int from hse.form_versions where template_id=current_setting('t71.x')::uuid)),0,'H3 no version row exists after the refusal');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.y')::uuid,1)),'22023|form_not_found|','H4 a member who cannot see the template gets the old refusal with no hint');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.z')::uuid,1)),'22023|form_not_in_approval|','H5 a draft is still refused as not in approval, no hint');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('sentriq.migration_runner','on',true); insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,granted_by,reason) values ('e1000000-0000-0000-0000-00000000000a','e2000000-0000-0000-0000-000000000005','hse.forms.approve','deny','tenant','e0000000-0000-0000-0000-000000000001','m71 deny approve'); select set_config('sentriq.migration_runner','off',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.y')::uuid,1)),'42501|form_approve_not_permitted|','H4b a member who sees the template but is denied the approve key gets the old refusal with no hint');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.x')::uuid,1)),'no error','H6 positive control: a different approver approves the same template');
select extensions.is(((select count(*)::int from hse.form_versions where template_id=current_setting('t71.x')::uuid)),1,'H7 the version is written once the other approver approves');
reset role;
-- BEGIN EMBEDDED 071 ROLLBACK
-- Rollback of 071. Restores the 059 version of the approval guard (no hint). No data change.
create or replace function private.guard_form_version_insert() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); t hse.form_templates; v_errs jsonb;
begin
  if v_uid is null then
    new.snapshot_hash := coalesce(new.snapshot_hash, private.form_hash(new.snapshot));
    return new;
  end if;
  select * into t from hse.form_templates where id = new.template_id and tenant_id = new.tenant_id for update;
  if not found then raise exception 'form_not_found' using errcode = '22023'; end if;
  if t.status <> 'in_approval' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
  if not private.can_access_hse(t.tenant_id, 'hse.forms.approve', null, true) then raise exception 'form_approve_not_permitted' using errcode = '42501'; end if;
  if v_uid = t.submitted_by or v_uid = t.last_edited_by or v_uid = t.created_by then raise exception 'form_approver_must_differ_from_author' using errcode = '42501'; end if;
  v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
  if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
  new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
  new.snapshot := private.form_snapshot(t.id);
  new.snapshot_hash := private.form_hash(new.snapshot);
  new.change_note := t.change_note; new.submitted_by := t.submitted_by;
  new.approved_by := v_uid; new.approved_at := now(); new.published_by := v_uid;
  return new;
end $f$;
revoke all on function private.guard_form_version_insert() from public, anon, authenticated;
-- END EMBEDDED 071 ROLLBACK
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((extensions.h71(current_setting('t71.y')::uuid,1)),'42501|form_approver_must_differ_from_author|','Z1 rollback restores the no-hint guard');
reset role;
select * from extensions.finish();
rollback;
