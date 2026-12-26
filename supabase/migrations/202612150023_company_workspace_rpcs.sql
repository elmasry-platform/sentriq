-- Company workspace mutations: sites, organizational units and their links,
-- people, engagements and supervisor notes, access rules and company
-- invitations.
--
-- One helper decides the capability question. A company superadmin holds the
-- company-scoped matrix rows by role; everyone else goes through the existing
-- phase-1 evaluator, so an explicit deny or a task-scope deny still wins.
begin;

alter table hse.person_engagements add column if not exists revision integer not null default 1;

create or replace function private.journey_can(p_tenant uuid, p_key text, p_site uuid default null)
returns boolean language plpgsql stable security definer set search_path = public, pg_temp as $$
declare v_membership uuid; v_role text;
begin
  if private.is_platform_operator() then return true; end if;
  select m.id, m.member_role into v_membership, v_role
    from iam.memberships m
   where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active'
   limit 1;
  if v_membership is null then return false; end if;
  if v_role = 'company_superadmin' then return true; end if;
  return coalesce(private.phase1_permission_allowed(p_tenant, p_key, p_site, null, true, null, null), false);
end $$;

create or replace function api.site_create(
  p_tenant_id uuid, p_name text, p_name_ar text, p_code text,
  p_location text, p_location_ar text, p_site_lead_name text, p_status text
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.sites%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if exists (select 1 from core.sites where tenant_id = p_tenant_id and lower(code) = lower(btrim(p_code))) then
    raise exception 'code_taken' using errcode='23505';
  end if;
  insert into core.sites(tenant_id, name, name_ar, code, location, location_ar, site_lead_name, status)
  values (p_tenant_id, btrim(p_name), nullif(btrim(p_name_ar),''), upper(btrim(p_code)),
          p_location, p_location_ar, p_site_lead_name, coalesce(p_status,'active'))
  returning * into v;
  return jsonb_build_object('id', v.id, 'code', v.code, 'name', v.name, 'nameAr', v.name_ar,
                            'location', v.location, 'locationAr', v.location_ar,
                            'siteLeadName', v.site_lead_name, 'status', v.status);
end $$;

create or replace function api.site_update(
  p_tenant_id uuid, p_site_id uuid, p_name text, p_name_ar text, p_code text,
  p_location text, p_location_ar text, p_site_lead_name text, p_status text
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.sites%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_code is not null and exists (select 1 from core.sites
                                     where tenant_id = p_tenant_id and lower(code) = lower(btrim(p_code))
                                       and id <> p_site_id) then
    raise exception 'code_taken' using errcode='23505';
  end if;
  update core.sites set
    name = coalesce(nullif(btrim(p_name),''), name),
    name_ar = coalesce(p_name_ar, name_ar),
    code = coalesce(upper(btrim(p_code)), code),
    location = coalesce(p_location, location),
    location_ar = coalesce(p_location_ar, location_ar),
    site_lead_name = coalesce(p_site_lead_name, site_lead_name),
    status = coalesce(p_status, status)
   where id = p_site_id and tenant_id = p_tenant_id
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.id, 'code', v.code, 'name', v.name, 'status', v.status);
end $$;

create or replace function api.org_unit_create(
  p_tenant_id uuid, p_code text, p_name text, p_name_ar text,
  p_description text, p_description_ar text, p_site_ids uuid[]
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.org_units%rowtype; v_bad int;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if exists (select 1 from core.org_units where tenant_id = p_tenant_id and lower(code) = lower(btrim(p_code))) then
    raise exception 'code_taken' using errcode='23505';
  end if;
  select count(*) into v_bad from unnest(coalesce(p_site_ids,'{}'::uuid[])) s
   where not exists (select 1 from core.sites where id = s and tenant_id = p_tenant_id);
  if v_bad > 0 then raise exception 'site_not_in_tenant' using errcode='22023'; end if;

  insert into core.org_units(tenant_id, code, name, name_ar, description, description_ar)
  values (p_tenant_id, upper(btrim(p_code)), btrim(p_name), nullif(btrim(p_name_ar),''),
          p_description, p_description_ar)
  returning * into v;

  insert into core.site_org_units(tenant_id, site_id, org_unit_id)
  select p_tenant_id, s, v.id from unnest(coalesce(p_site_ids,'{}'::uuid[])) s
  on conflict do nothing;

  return jsonb_build_object('id', v.id, 'code', v.code, 'name', v.name,
                            'siteIds', coalesce(p_site_ids,'{}'::uuid[]));
end $$;

create or replace function api.org_unit_update(
  p_tenant_id uuid, p_org_unit_id uuid, p_code text, p_name text, p_name_ar text,
  p_description text, p_description_ar text, p_site_ids uuid[]
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.org_units%rowtype; v_bad int;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_code is not null and exists (select 1 from core.org_units
                                     where tenant_id = p_tenant_id and lower(code) = lower(btrim(p_code))
                                       and id <> p_org_unit_id) then
    raise exception 'code_taken' using errcode='23505';
  end if;
  if p_site_ids is not null then
    select count(*) into v_bad from unnest(p_site_ids) s
     where not exists (select 1 from core.sites where id = s and tenant_id = p_tenant_id);
    if v_bad > 0 then raise exception 'site_not_in_tenant' using errcode='22023'; end if;
  end if;
  update core.org_units set
    code = coalesce(upper(btrim(p_code)), code),
    name = coalesce(nullif(btrim(p_name),''), name),
    name_ar = coalesce(p_name_ar, name_ar),
    description = coalesce(p_description, description),
    description_ar = coalesce(p_description_ar, description_ar)
   where id = p_org_unit_id and tenant_id = p_tenant_id
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if p_site_ids is not null then
    delete from core.site_org_units where org_unit_id = v.id and site_id <> all(p_site_ids);
    insert into core.site_org_units(tenant_id, site_id, org_unit_id)
    select p_tenant_id, s, v.id from unnest(p_site_ids) s on conflict do nothing;
  end if;
  return jsonb_build_object('id', v.id, 'code', v.code, 'name', v.name);
end $$;

create or replace function api.org_unit_set_sites(p_tenant_id uuid, p_org_unit_id uuid, p_site_ids uuid[])
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_bad int; v_out uuid[];
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if not exists (select 1 from core.org_units where id = p_org_unit_id and tenant_id = p_tenant_id) then
    raise exception 'not_found' using errcode='P0002';
  end if;
  select count(*) into v_bad from unnest(coalesce(p_site_ids,'{}'::uuid[])) s
   where not exists (select 1 from core.sites where id = s and tenant_id = p_tenant_id);
  if v_bad > 0 then raise exception 'site_not_in_tenant' using errcode='22023'; end if;

  delete from core.site_org_units where org_unit_id = p_org_unit_id;
  insert into core.site_org_units(tenant_id, site_id, org_unit_id)
  select p_tenant_id, s, p_org_unit_id from unnest(coalesce(p_site_ids,'{}'::uuid[])) s
  on conflict do nothing;

  select coalesce(array_agg(site_id order by site_id), '{}'::uuid[]) into v_out
    from core.site_org_units where org_unit_id = p_org_unit_id;
  return jsonb_build_object('siteIds', to_jsonb(v_out));
end $$;

create or replace function api.person_create(
  p_tenant_id uuid, p_badge_code text, p_name text, p_name_ar text, p_email text,
  p_job_title text, p_job_title_ar text, p_membership_role text, p_primary_site_id uuid
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.people%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_email is not null and exists (select 1 from hse.people
                                      where tenant_id = p_tenant_id and lower(email) = lower(btrim(p_email))) then
    raise exception 'email_exists' using errcode='23505';
  end if;
  if p_primary_site_id is not null and not exists (select 1 from core.sites
                                                    where id = p_primary_site_id and tenant_id = p_tenant_id) then
    raise exception 'site_not_in_tenant' using errcode='22023';
  end if;
  insert into hse.people(tenant_id, display_name, name_ar, person_kind, status, badge_code, email,
                         job_title, job_title_ar, membership_role, primary_site_id, created_by)
  values (p_tenant_id, btrim(p_name), nullif(btrim(p_name_ar),''), 'employee', 'active',
          p_badge_code, lower(btrim(p_email)), p_job_title, p_job_title_ar, p_membership_role,
          p_primary_site_id, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'name', v.display_name, 'email', v.email,
                            'membershipRole', v.membership_role, 'status', v.status);
end $$;

create or replace function api.person_set_status(p_tenant_id uuid, p_person_id uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.people%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'iam.members.lifecycle') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_status not in ('active','inactive') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be active or inactive';
  end if;
  update hse.people set status = p_status
   where id = p_person_id and tenant_id = p_tenant_id
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.id, 'status', v.status);
end $$;

create or replace function api.engagement_create(
  p_tenant_id uuid, p_person_id uuid, p_engagement_type text, p_is_primary boolean,
  p_site_id uuid, p_org_unit_id uuid, p_contractor_company text,
  p_requires_internal_supervisor boolean, p_internal_supervisor_id uuid,
  p_start_date date, p_end_date date
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.person_engagements%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'core.structure.manage', p_site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if not exists (select 1 from hse.people where id = p_person_id and tenant_id = p_tenant_id) then
    raise exception 'not_found' using errcode='P0002';
  end if;
  insert into hse.person_engagements(tenant_id, person_id, engagement_type, is_primary, site_id,
                                     org_unit_id, contractor_company, requires_internal_supervisor,
                                     internal_supervisor_id, starts_at, ends_at, start_date, status, created_by)
  values (p_tenant_id, p_person_id, p_engagement_type, coalesce(p_is_primary,false), p_site_id,
          p_org_unit_id, p_contractor_company, coalesce(p_requires_internal_supervisor,false),
          p_internal_supervisor_id,
          coalesce(p_start_date, current_date)::timestamptz,
          case when p_end_date is null then null else p_end_date::timestamptz end,
          coalesce(p_start_date, current_date),
          case when p_end_date is null then 'active' else 'ended' end, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'engagementType', v.engagement_type, 'isPrimary', v.is_primary,
                            'status', v.status, 'revision', v.revision);
end $$;

create or replace function api.engagement_update(
  p_tenant_id uuid, p_engagement_id uuid, p_expected_revision integer,
  p_engagement_type text, p_is_primary boolean, p_site_id uuid, p_org_unit_id uuid,
  p_contractor_company text, p_requires_internal_supervisor boolean,
  p_internal_supervisor_id uuid, p_start_date date, p_end_date date, p_status text
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.person_engagements%rowtype;
begin
  select * into v from hse.person_engagements
   where id = p_engagement_id and tenant_id = p_tenant_id for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(p_tenant_id, 'core.structure.manage', v.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_expected_revision is not null and p_expected_revision <> v.revision then
    raise exception 'stale_revision' using errcode='40001';
  end if;
  update hse.person_engagements set
    engagement_type = coalesce(p_engagement_type, engagement_type),
    is_primary = coalesce(p_is_primary, is_primary),
    site_id = coalesce(p_site_id, site_id),
    org_unit_id = coalesce(p_org_unit_id, org_unit_id),
    contractor_company = coalesce(p_contractor_company, contractor_company),
    requires_internal_supervisor = coalesce(p_requires_internal_supervisor, requires_internal_supervisor),
    internal_supervisor_id = coalesce(p_internal_supervisor_id, internal_supervisor_id),
    start_date = coalesce(p_start_date, start_date),
    ends_at = case when p_end_date is null then ends_at else p_end_date::timestamptz end,
    status = coalesce(p_status, status),
    revision = v.revision + 1,
    updated_at = now()
   where id = p_engagement_id
   returning * into v;
  return jsonb_build_object('id', v.id, 'status', v.status, 'revision', v.revision);
end $$;

create or replace function api.engagement_note_add(p_tenant_id uuid, p_engagement_id uuid, p_text text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.engagement_supervisor_notes%rowtype; v_membership uuid; v_supervisor boolean;
begin
  if p_text is null or length(btrim(p_text)) = 0 then
    raise exception 'empty_note' using errcode='22023';
  end if;
  select m.id into v_membership from iam.memberships m
   where m.tenant_id = p_tenant_id and m.user_id = auth.uid() and m.status = 'active' limit 1;
  if v_membership is null then raise exception 'capability_denied' using errcode='42501'; end if;

  v_supervisor := exists (select 1 from hse.person_engagements e
                           where e.id = p_engagement_id and e.tenant_id = p_tenant_id
                             and e.internal_supervisor_id = v_membership);
  if not v_supervisor and not private.journey_can(p_tenant_id, 'core.structure.manage') then
    raise exception 'notes_only_scope_required' using errcode='42501';
  end if;

  insert into hse.engagement_supervisor_notes(tenant_id, engagement_id, author_membership_id, note, author_name)
  values (p_tenant_id, p_engagement_id, v_membership, btrim(p_text),
          (select display_name from iam.memberships where id = v_membership))
  returning * into v;
  return jsonb_build_object('id', v.id, 'createdAt', v.created_at, 'text', v.note);
end $$;

create or replace function api.set_company_access_rule(p_rule uuid, p_rule_state text, p_reason text default null)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.company_access_rules%rowtype;
begin
  select * into v from iam.company_access_rules where id = p_rule for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(v.tenant_id, 'iam.access_rules.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_rule_state not in ('inherited','allowed','denied') then
    raise exception 'validation_failed' using errcode='22023', detail='p_rule_state must be inherited, allowed or denied';
  end if;
  if p_rule_state = 'denied' and (p_reason is null or length(btrim(p_reason)) = 0) then
    raise exception 'deny_reason_required' using errcode='22023';
  end if;
  if v.scope_type = 'task' and v.scope_id is null then
    raise exception 'scope_not_grantable' using errcode='22023';
  end if;
  update iam.company_access_rules
     set rule = p_rule_state,
         explicit_deny_reason = case when p_rule_state = 'denied' then btrim(p_reason) else null end,
         updated_at = now()
   where id = p_rule;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, note, scope_kind)
  values (v.tenant_id, auth.uid(), 'iam.access_rule.' || p_rule_state, 'access_rule', v.id, p_reason, 'tenant');
  return jsonb_build_object('id', p_rule, 'rule', p_rule_state, 'explicitDenyReason', p_reason);
end $$;

create or replace function api.company_invitation_create(
  p_tenant_id uuid, p_recipient_name text, p_email text, p_role_label text, p_site_scope text
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.invitations%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'iam.access_rules.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if exists (select 1 from iam.invitations
              where tenant_id = p_tenant_id and lower(email) = lower(btrim(p_email))
                and accepted_at is null and revoked_at is null) then
    raise exception 'invitation_pending' using errcode='23505';
  end if;
  insert into iam.invitations(tenant_id, email, token_hash, intended_level, invited_by,
                              expires_at, invitee_name, initial_decisions, origin, role_label, site_scope, expires_date)
  values (p_tenant_id, lower(btrim(p_email)), extensions.digest(gen_random_uuid()::text, 'sha256'),
          'employee', auth.uid(), now() + interval '14 days', btrim(p_recipient_name), '[]'::jsonb,
          'company', p_role_label, p_site_scope, current_date + 14)
  returning * into v;
  return jsonb_build_object('id', v.id, 'recipientName', v.invitee_name, 'email', v.email,
                            'roleLabel', v.role_label, 'siteScope', v.site_scope,
                            'issuedDate', (v.created_at at time zone 'UTC')::date,
                            'expiresDate', v.expires_date, 'status', 'pending');
end $$;

create or replace function api.company_invitation_resend(p_tenant_id uuid, p_invitation uuid)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.invitations%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'iam.access_rules.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  select * into v from iam.invitations where id = p_invitation and tenant_id = p_tenant_id for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if v.accepted_at is not null or v.revoked_at is not null then
    raise exception 'not_resendable' using errcode='22023';
  end if;
  update iam.invitations
     set expires_at = now() + interval '14 days', expires_date = current_date + 14,
         token_hash = extensions.digest(gen_random_uuid()::text, 'sha256')
   where id = p_invitation
   returning * into v;
  return jsonb_build_object('id', v.id, 'expiresDate', v.expires_date, 'status', 'pending');
end $$;


-- The existing site/org-unit guard reads the legacy single link on
-- core.sites.org_unit_id. The many-to-many link table is now the source, so the
-- guard accepts a link in either place. Same name, same trigger, same errors.
create or replace function private.guard_person_engagement_site_org() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_site_org uuid; v_linked boolean;
begin
 if new.site_id is null then return new; end if;
 select s.org_unit_id into v_site_org from core.sites s
  where s.tenant_id=new.tenant_id and s.id=new.site_id for update;
 if not found then raise exception 'engagement_site_not_found' using errcode='23503'; end if;
 if new.org_unit_id is null then
   if v_site_org is null then return new; end if;
   raise exception 'engagement_site_org_mismatch' using errcode='23514';
 end if;
 select exists (select 1 from core.site_org_units l
                 where l.site_id = new.site_id and l.org_unit_id = new.org_unit_id) into v_linked;
 if not (v_linked or new.org_unit_id = v_site_org) then
   raise exception 'engagement_site_org_mismatch' using errcode='23514';
 end if;
 return new;
end $$;

revoke all on function private.journey_can(uuid,text,uuid) from public;
revoke all on function api.site_create(uuid,text,text,text,text,text,text,text) from public;
revoke all on function api.site_update(uuid,uuid,text,text,text,text,text,text,text) from public;
revoke all on function api.org_unit_create(uuid,text,text,text,text,text,uuid[]) from public;
revoke all on function api.org_unit_update(uuid,uuid,text,text,text,text,text,uuid[]) from public;
revoke all on function api.org_unit_set_sites(uuid,uuid,uuid[]) from public;
revoke all on function api.person_create(uuid,text,text,text,text,text,text,text,uuid) from public;
revoke all on function api.person_set_status(uuid,uuid,text) from public;
revoke all on function api.engagement_create(uuid,uuid,text,boolean,uuid,uuid,text,boolean,uuid,date,date) from public;
revoke all on function api.engagement_update(uuid,uuid,integer,text,boolean,uuid,uuid,text,boolean,uuid,date,date,text) from public;
revoke all on function api.engagement_note_add(uuid,uuid,text) from public;
revoke all on function api.set_company_access_rule(uuid,text,text) from public;
revoke all on function api.company_invitation_create(uuid,text,text,text,text) from public;
revoke all on function api.company_invitation_resend(uuid,uuid) from public;
grant execute on function api.site_create(uuid,text,text,text,text,text,text,text) to authenticated;
grant execute on function api.site_update(uuid,uuid,text,text,text,text,text,text,text) to authenticated;
grant execute on function api.org_unit_create(uuid,text,text,text,text,text,uuid[]) to authenticated;
grant execute on function api.org_unit_update(uuid,uuid,text,text,text,text,text,uuid[]) to authenticated;
grant execute on function api.org_unit_set_sites(uuid,uuid,uuid[]) to authenticated;
grant execute on function api.person_create(uuid,text,text,text,text,text,text,text,uuid) to authenticated;
grant execute on function api.person_set_status(uuid,uuid,text) to authenticated;
grant execute on function api.engagement_create(uuid,uuid,text,boolean,uuid,uuid,text,boolean,uuid,date,date) to authenticated;
grant execute on function api.engagement_update(uuid,uuid,integer,text,boolean,uuid,uuid,text,boolean,uuid,date,date,text) to authenticated;
grant execute on function api.engagement_note_add(uuid,uuid,text) to authenticated;
grant execute on function api.set_company_access_rule(uuid,text,text) to authenticated;
grant execute on function api.company_invitation_create(uuid,text,text,text,text) to authenticated;
grant execute on function api.company_invitation_resend(uuid,uuid) to authenticated;

commit;
