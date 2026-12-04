-- 060 (HSE): one minimum reason length (5) and a reason for every move into retired or archived.
-- The test embeds the rollback (to rebuild the 059 state, because CI applies every migration first) and the migration
-- (checked against the files by scripts/check_060_embed.sh). Needs 058 and 059 applied. Rolled back at the end.
begin;
select extensions.plan(42);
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
create function extensions.d59() returns jsonb language sql immutable as $f$ select '{"sections":[{"id":"s1","title":{"en":"S","ar":"ق"},"description":{"en":"","ar":""},"questionIds":["q1"]}],"questions":[{"id":"q1","sectionId":"s1","type":"short_text","title":{"en":"Name","ar":"الاسم"},"required":true,"config":{"maxLength":100,"minLength":0},"conditions":[],"scoring":{"weight":1}}]}'::jsonb $f$;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
create temp table keep59 as select (select md5(coalesce(string_agg(t::text,'|' order by t::text),'')) from iam.role_permissions t) rp, (select md5(coalesce(string_agg(t::text,'|' order by t::text),'')) from iam.roles t) ro;
grant select on keep59 to authenticated;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- BEGIN EMBEDDED 060 ROLLBACK
-- Rollback of 060: restores the 059 guard (reason needed only when leaving published, non-blank rules).
create or replace function private.guard_form_template_write() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); v_content boolean; v_errs jsonb; v_ok boolean;
begin
  if v_uid is null then return new; end if;
  if tg_op = 'INSERT' then
    if new.status <> 'draft' then raise exception 'form_insert_must_be_draft' using errcode = '23514'; end if;
    new.revision := 1; new.last_edited_by := v_uid; new.submitted_by := null; new.submitted_at := null; new.return_reason := null;
    return new;
  end if;
  v_ok := case old.status
    when 'draft' then new.status in ('draft','in_approval','archived')
    when 'in_approval' then new.status in ('in_approval','draft','published')
    when 'published' then new.status in ('published','draft','retired','archived')
    when 'retired' then new.status in ('retired','draft','archived')
    when 'archived' then new.status in ('archived','draft')
    else false end;
  if not v_ok then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = old.status || ' to ' || new.status; end if;
  if old.status = 'published' and new.status in ('retired','archived') and not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then
    raise exception 'form_retire_not_permitted' using errcode = '42501'; end if;
  if old.status = 'published' and new.status in ('retired','archived') and nullif(btrim(coalesce(current_setting('sentriq.form_reason', true), '')), '') is null then
    raise exception 'form_reason_required' using errcode = '23514'; end if;
  v_content := row(new.title, new.category, new.definition, new.languages) is distinct from row(old.title, old.category, old.definition, old.languages);
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
  new.revision := case when v_content then old.revision + 1 else old.revision end;
  new.last_edited_by := case when v_content then v_uid else old.last_edited_by end;
  new.submitted_by := old.submitted_by; new.submitted_at := old.submitted_at;
  if old.status = 'draft' and new.status = 'in_approval' then
    if nullif(btrim(coalesce(new.change_note, '')), '') is null then raise exception 'form_change_note_required' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(new.title, new.languages, new.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.submitted_by := v_uid; new.submitted_at := now(); new.return_reason := null;
  elsif old.status = 'in_approval' and new.status = 'draft' then
    if nullif(btrim(coalesce(new.return_reason, '')), '') is null then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
    new.submitted_by := null; new.submitted_at := null;
  elsif old.status = 'in_approval' and new.status = 'published' then
    if not exists (select 1 from hse.form_versions v where v.template_id = new.id and v.approved_at = now() and v.approved_by = v_uid) then
      raise exception 'form_publish_requires_approval' using errcode = '42501'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.guard_form_template_write() from public, anon, authenticated;

create or replace function private.audit_form_status() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_reason text; v_approver uuid; v_version int;
begin
  if new.status is not distinct from old.status then return null; end if;
  v_reason := coalesce(
    case when old.status = 'in_approval' and new.status = 'draft' then new.return_reason end,
    case when old.status = 'draft' and new.status = 'in_approval' then new.change_note end,
    nullif(current_setting('sentriq.form_reason', true), ''));
  if old.status = 'in_approval' and new.status = 'published' then
    select v.approved_by, v.version into v_approver, v_version from hse.form_versions v where v.template_id = new.id order by v.version desc limit 1;
  end if;
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (new.tenant_id, auth.uid(), private.current_membership_id(new.tenant_id), 'tenant',
    'hse.form_templates.status.' || new.status, 'hse.form_templates', new.id,
    jsonb_build_object('from', old.status, 'to', new.status, 'revision', new.revision, 'reason', v_reason,
      'approver', v_approver, 'version', v_version, 'submitted_by', new.submitted_by));
  return null;
end $f$;
revoke all on function private.audit_form_status() from public, anon, authenticated;
drop function if exists private.form_reason_len(text);
-- END EMBEDDED 060 ROLLBACK
reset role;
-- BEGIN EMBEDDED 060
-- 060 (HSE): reason rules for form status changes. One minimum length (5 characters) for every reason.
-- Any move into retired or archived needs a reason of at least 5 characters (recorded in the audit event through
-- api.form_set_status p_reason). Return reason and change note also need 5 characters.
-- The reason is used once: the audit trigger clears the transaction-local reason after writing the event, so a
-- later direct update in the same transaction cannot reuse it.
-- A statement that changes several rows to retired or archived: the audit trigger runs after the statement's rows are
-- checked, so one reason covers the whole statement and is then cleared (tested). Reasons are a record, not a
-- security boundary: a user can set the setting himself; the permission checks decide who may act.
-- New migration on top of 059 (059 is not edited). Roll back with supabase/rollbacks/202611250060_hse_form_reason_rules.rollback.sql.

-- Reason length: the number of characters that are not whitespace (spaces, tabs, newlines, NBSP, other Unicode
-- spaces and zero-width characters U+200B to U+200D and U+2060 are removed first). Counted in code points, so an emoji counts as 1. The UI must count the same way.
create or replace function private.form_reason_len(p_text text) returns integer language sql immutable set search_path = '' as $f$
  select length(regexp_replace(coalesce(p_text, ''), '[\s\u00a0\u1680\u2000-\u200d\u2028\u2029\u202f\u205f\u2060\u3000\ufeff]', '', 'g'))
$f$;
revoke all on function private.form_reason_len(text) from public, anon, authenticated;

create or replace function private.guard_form_template_write() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); v_content boolean; v_errs jsonb; v_ok boolean;
begin
  if v_uid is null then return new; end if;
  if tg_op = 'INSERT' then
    if new.status <> 'draft' then raise exception 'form_insert_must_be_draft' using errcode = '23514'; end if;
    new.revision := 1; new.last_edited_by := v_uid; new.submitted_by := null; new.submitted_at := null; new.return_reason := null;
    return new;
  end if;
  v_ok := case old.status
    when 'draft' then new.status in ('draft','in_approval','archived')
    when 'in_approval' then new.status in ('in_approval','draft','published')
    when 'published' then new.status in ('published','draft','retired','archived')
    when 'retired' then new.status in ('retired','draft','archived')
    when 'archived' then new.status in ('archived','draft')
    else false end;
  if not v_ok then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = old.status || ' to ' || new.status; end if;
  if old.status = 'published' and new.status in ('retired','archived') and not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then
    raise exception 'form_retire_not_permitted' using errcode = '42501'; end if;
  if old.status <> new.status and new.status in ('retired','archived') and private.form_reason_len(current_setting('sentriq.form_reason', true)) < 5 then
    raise exception 'form_reason_required' using errcode = '23514'; end if;
  v_content := row(new.title, new.category, new.definition, new.languages) is distinct from row(old.title, old.category, old.definition, old.languages);
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
  new.revision := case when v_content then old.revision + 1 else old.revision end;
  new.last_edited_by := case when v_content then v_uid else old.last_edited_by end;
  new.submitted_by := old.submitted_by; new.submitted_at := old.submitted_at;
  if old.status = 'draft' and new.status = 'in_approval' then
    if private.form_reason_len(new.change_note) < 5 then raise exception 'form_change_note_required' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(new.title, new.languages, new.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.submitted_by := v_uid; new.submitted_at := now(); new.return_reason := null;
  elsif old.status = 'in_approval' and new.status = 'draft' then
    if private.form_reason_len(new.return_reason) < 5 then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
    new.submitted_by := null; new.submitted_at := null;
  elsif old.status = 'in_approval' and new.status = 'published' then
    if not exists (select 1 from hse.form_versions v where v.template_id = new.id and v.approved_at = now() and v.approved_by = v_uid) then
      raise exception 'form_publish_requires_approval' using errcode = '42501'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.guard_form_template_write() from public, anon, authenticated;

create or replace function private.audit_form_status() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_reason text; v_approver uuid; v_version int;
begin
  if new.status is not distinct from old.status then return null; end if;
  v_reason := coalesce(
    case when old.status = 'in_approval' and new.status = 'draft' then new.return_reason end,
    case when old.status = 'draft' and new.status = 'in_approval' then new.change_note end,
    nullif(current_setting('sentriq.form_reason', true), ''));
  if old.status = 'in_approval' and new.status = 'published' then
    select v.approved_by, v.version into v_approver, v_version from hse.form_versions v where v.template_id = new.id order by v.version desc limit 1;
  end if;
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (new.tenant_id, auth.uid(), private.current_membership_id(new.tenant_id), 'tenant',
    'hse.form_templates.status.' || new.status, 'hse.form_templates', new.id,
    jsonb_build_object('from', old.status, 'to', new.status, 'revision', new.revision, 'reason', v_reason,
      'approver', v_approver, 'version', v_version, 'submitted_by', new.submitted_by));
  perform set_config('sentriq.form_reason', '', true);
  return null;
end $f$;
revoke all on function private.audit_form_status() from public, anon, authenticated;
-- END EMBEDDED 060
reset role;
grant execute on function extensions.d59() to authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.x', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"X","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.z', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"Z","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.w', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"W","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.v', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"V","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.t1', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T1","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.t2', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T2","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t60.y', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"Y","ar":"س"}','Safety',extensions.d59())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,'abcd')$$, '22023', 'form_change_note_required', 'C01 a change note of 4 characters is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,'😀😀😀')$$, '22023', 'form_change_note_required', 'C01 a change note of 3 emoji (3 characters, 12 bytes) does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,E'\u200b\u200c\u200d\u200b\u200c\u200d')$$, '22023', 'form_change_note_required', 'C01 a change note of zero-width characters U+200B-200D does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,E'\u2060\u2060\u2060\u2060\u2060')$$, '22023', 'form_change_note_required', 'C01 a change note of word joiner U+2060 does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,E'\t\t\t\t\t')$$, '22023', 'form_change_note_required', 'C01 a change note of tabs does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,E'\n\n\n\n\n')$$, '22023', 'form_change_note_required', 'C01 a change note of newlines does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,E'\u00a0\u00a0\u00a0\u00a0\u00a0')$$, '22023', 'form_change_note_required', 'C01 a change note of no-break spaces does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,'ab cd')$$, '22023', 'form_change_note_required', 'C01 a change note of letters split by spaces does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_submit_for_approval(current_setting('t60.x')::uuid,1,'abcde')$$, 'C02 a change note of 5 characters is accepted');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((api.form_approve_publish(current_setting('t60.x')::uuid,1)), 1, 'C03 positive control: a second superadmin approves');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.x')::uuid,1,'retired','four')$$, '23514', 'form_reason_required', 'C04 retiring with a 4 character reason is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.x')::uuid,1,'retired','    x ')$$, '23514', 'form_reason_required', 'C05 spaces do not count towards the 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t60.x')::uuid,1,'retired','fives')$$, 'C06 retiring with a 5 character reason works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.x')::uuid,1,'archived')$$, '23514', 'form_reason_required', 'C07 retired to archived without a reason is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t60.x')::uuid,1,'archived','old form')$$, 'C08 retired to archived with a reason works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived','😀😀😀')$$, '23514', 'form_reason_required', 'C09 a status reason of 3 emoji (3 characters, 12 bytes) does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived',E'\u200b\u200c\u200d\u200b\u200c\u200d')$$, '23514', 'form_reason_required', 'C09 a status reason of zero-width characters U+200B-200D does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived',E'\u2060\u2060\u2060\u2060\u2060')$$, '23514', 'form_reason_required', 'C09 a status reason of word joiner U+2060 does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived',E'\t\t\t\t\t')$$, '23514', 'form_reason_required', 'C09 a status reason of tabs does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived',E'\n\n\n\n\n')$$, '23514', 'form_reason_required', 'C09 a status reason of newlines does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived',E'\u00a0\u00a0\u00a0\u00a0\u00a0')$$, '23514', 'form_reason_required', 'C09 a status reason of no-break spaces does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived')$$, '23514', 'form_reason_required', 'C09 draft to archived without a reason is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.form_templates set status='archived' where id=current_setting('t60.z')::uuid$$, '23514', 'form_reason_required', 'C10 a direct table update to archived has no reason and is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$do $d$ begin perform set_config('sentriq.form_reason','  x   ',true); update hse.form_templates set status='archived' where id=current_setting('t60.z')::uuid; end $d$ $$, '23514', 'form_reason_required', 'C10b spaces around a direct reason do not count towards the 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t60.z')::uuid,1,'archived','not needed')$$, 'C11 draft to archived with a reason works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((select summary->>'reason' from audit.events where record_id=current_setting('t60.z')::uuid and action_key='hse.form_templates.status.archived')), 'not needed', 'C12 the reason is in the audit event');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t60.y')::uuid,1,'archived','😀😀😀😀😀')$$, 'C11a a status reason of 5 emoji (5 characters) is accepted');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$do $d$ begin perform set_config('sentriq.form_reason','multi row ok',true); update hse.form_templates set status='archived' where id in (current_setting('t60.t1')::uuid,current_setting('t60.t2')::uuid); end $d$ $$, 'C12a one statement archiving two draft rows with one reason works (the reason is cleared after the statement)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((select count(*)::int from hse.form_templates where id in (current_setting('t60.t1')::uuid,current_setting('t60.t2')::uuid) and status='archived')), 2, 'C12b both rows were archived');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$do $d$ begin perform set_config('sentriq.form_reason','',true); update hse.form_templates set status='draft' where id in (current_setting('t60.t1')::uuid,current_setting('t60.t2')::uuid); update hse.form_templates set status='archived' where id=current_setting('t60.t1')::uuid; end $d$ $$, '23514', 'form_reason_required', 'C12c after the statement the reason is gone: a second direct archive in the same transaction is refused');
select extensions.is(((select count(*)::int from pg_proc p join pg_namespace n on n.oid=p.pronamespace where p.proname='set_config' and n.nspname in ('public','graphql_public','api','core','iam','hse','audit'))), 0, 'D01 no set_config function in any schema PostgREST exposes (supabase/config.toml api.schemas), so it is not callable as rpc');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_submit_for_approval(current_setting('t60.w')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,'😀😀😀')$$, '23514', 'form_return_reason_required', 'C13 a return reason of 3 emoji (3 characters, 12 bytes) does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,E'\u200b\u200c\u200d\u200b\u200c\u200d')$$, '23514', 'form_return_reason_required', 'C13 a return reason of zero-width characters U+200B-200D does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,E'\u2060\u2060\u2060\u2060\u2060')$$, '23514', 'form_return_reason_required', 'C13 a return reason of word joiner U+2060 does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,E'\t\t\t\t\t')$$, '23514', 'form_return_reason_required', 'C13 a return reason of tabs does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,E'\n\n\n\n\n')$$, '23514', 'form_return_reason_required', 'C13 a return reason of newlines does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,E'\u00a0\u00a0\u00a0\u00a0\u00a0')$$, '23514', 'form_return_reason_required', 'C13 a return reason of no-break spaces does not count as 5 characters');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,'abcd')$$, '23514', 'form_return_reason_required', 'C13 a return reason of 4 characters is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_return_to_draft(current_setting('t60.w')::uuid,1,'abcde')$$, 'C14 a return reason of 5 characters works');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
-- BEGIN EMBEDDED 060 ROLLBACK
-- Rollback of 060: restores the 059 guard (reason needed only when leaving published, non-blank rules).
create or replace function private.guard_form_template_write() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); v_content boolean; v_errs jsonb; v_ok boolean;
begin
  if v_uid is null then return new; end if;
  if tg_op = 'INSERT' then
    if new.status <> 'draft' then raise exception 'form_insert_must_be_draft' using errcode = '23514'; end if;
    new.revision := 1; new.last_edited_by := v_uid; new.submitted_by := null; new.submitted_at := null; new.return_reason := null;
    return new;
  end if;
  v_ok := case old.status
    when 'draft' then new.status in ('draft','in_approval','archived')
    when 'in_approval' then new.status in ('in_approval','draft','published')
    when 'published' then new.status in ('published','draft','retired','archived')
    when 'retired' then new.status in ('retired','draft','archived')
    when 'archived' then new.status in ('archived','draft')
    else false end;
  if not v_ok then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = old.status || ' to ' || new.status; end if;
  if old.status = 'published' and new.status in ('retired','archived') and not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then
    raise exception 'form_retire_not_permitted' using errcode = '42501'; end if;
  if old.status = 'published' and new.status in ('retired','archived') and nullif(btrim(coalesce(current_setting('sentriq.form_reason', true), '')), '') is null then
    raise exception 'form_reason_required' using errcode = '23514'; end if;
  v_content := row(new.title, new.category, new.definition, new.languages) is distinct from row(old.title, old.category, old.definition, old.languages);
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
  new.revision := case when v_content then old.revision + 1 else old.revision end;
  new.last_edited_by := case when v_content then v_uid else old.last_edited_by end;
  new.submitted_by := old.submitted_by; new.submitted_at := old.submitted_at;
  if old.status = 'draft' and new.status = 'in_approval' then
    if nullif(btrim(coalesce(new.change_note, '')), '') is null then raise exception 'form_change_note_required' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(new.title, new.languages, new.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.submitted_by := v_uid; new.submitted_at := now(); new.return_reason := null;
  elsif old.status = 'in_approval' and new.status = 'draft' then
    if nullif(btrim(coalesce(new.return_reason, '')), '') is null then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
    new.submitted_by := null; new.submitted_at := null;
  elsif old.status = 'in_approval' and new.status = 'published' then
    if not exists (select 1 from hse.form_versions v where v.template_id = new.id and v.approved_at = now() and v.approved_by = v_uid) then
      raise exception 'form_publish_requires_approval' using errcode = '42501'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.guard_form_template_write() from public, anon, authenticated;

create or replace function private.audit_form_status() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_reason text; v_approver uuid; v_version int;
begin
  if new.status is not distinct from old.status then return null; end if;
  v_reason := coalesce(
    case when old.status = 'in_approval' and new.status = 'draft' then new.return_reason end,
    case when old.status = 'draft' and new.status = 'in_approval' then new.change_note end,
    nullif(current_setting('sentriq.form_reason', true), ''));
  if old.status = 'in_approval' and new.status = 'published' then
    select v.approved_by, v.version into v_approver, v_version from hse.form_versions v where v.template_id = new.id order by v.version desc limit 1;
  end if;
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (new.tenant_id, auth.uid(), private.current_membership_id(new.tenant_id), 'tenant',
    'hse.form_templates.status.' || new.status, 'hse.form_templates', new.id,
    jsonb_build_object('from', old.status, 'to', new.status, 'revision', new.revision, 'reason', v_reason,
      'approver', v_approver, 'version', v_version, 'submitted_by', new.submitted_by));
  return null;
end $f$;
revoke all on function private.audit_form_status() from public, anon, authenticated;
drop function if exists private.form_reason_len(text);
-- END EMBEDDED 060 ROLLBACK
select extensions.is(((position(' < 5' in pg_get_functiondef('private.guard_form_template_write()'::regprocedure)))::int), 0, 'R01 rollback removes the 5 character rules from the guard');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_submit_for_approval(current_setting('t60.v')::uuid,1,'abcd');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((select status from hse.form_templates where id=current_setting('t60.v')::uuid)), 'in_approval', 'R02 after rollback a 4 character change note is accepted again (059 behaviour)');
select extensions.is(((select count(*)::int from hse.form_templates where id in (current_setting('t60.x')::uuid,current_setting('t60.z')::uuid,current_setting('t60.w')::uuid,current_setting('t60.v')::uuid))), 4, 'R03 rollback keeps the templates');
select * from extensions.finish();
rollback;