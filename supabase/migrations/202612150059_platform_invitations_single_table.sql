-- A platform invitation has to be the kind of invitation that can be accepted.
--
-- The platform screen minted its invitations through api.platform_invitation_issue, which wrote a row into
-- iam.platform_invitations. That table has no token column and nothing accepts from it: the invitee's page calls
-- api.preview_invitation and api.accept_my_invitation with a token, and the signup gate validates
-- iam.invitations.token_hash. So an invitation issued from the platform could be created, listed and never used,
-- which is the whole of "the invitations are stuck".
--
-- iam.invitations is the one table that carries a token, and it already holds every platform-issued invitation that
-- was ever accepted (25 rows, origin 'platform', including the three company superadmins on this project). The
-- platform path is moved onto it here, and the three platform functions read and write that single table:
--
--   api.platform_invitation_issue      issues through private.insert_invitation (origin 'platform') and returns the token
--   api.platform_list_invitations      lists the platform-origin invitations, with the company name and a derived status
--   api.platform_invitation_set_status revokes and reinstates on iam.invitations
--
-- iam.platform_invitations is left in place, untouched and unread: its one row is a probe row with no token, and
-- dropping it is a separate decision. No data is moved and no row is deleted here.
begin;

create or replace function api.platform_invitation_issue(
  p_recipient_name text, p_email text, p_tenant uuid, p_role_scope text, p_client_request_id uuid
) returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare
  v_prior jsonb;
  v_ins record;
  v_company text;
  v_result jsonb;
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_client_request_id is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_client_request_id is required';
  end if;
  if p_role_scope is null or p_role_scope not in ('company_superadmin','company_admin','employee') then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_role_scope must be company_superadmin, company_admin or employee';
  end if;

  select result into v_prior from iam.platform_request_keys
   where operation = 'platform_invitation_issue' and request_key = p_client_request_id;
  if v_prior is not null then
    return v_prior;
  end if;

  if not exists (select 1 from core.tenants where id = p_tenant and status = 'active') then
    raise exception 'company_not_found' using errcode = 'P0002';
  end if;
  select name into v_company from core.tenants where id = p_tenant;

  -- The one insert path that mints a token. The reason is the audit line the platform workspace leaves when it
  -- issues an invitation; the database requires one of at least three characters.
  select * into v_ins from private.insert_invitation(
    p_tenant, lower(btrim(p_email)), btrim(p_recipient_name), p_role_scope, interval '14 days',
    '[]'::jsonb, 'Issued from the platform workspace', 'platform', auth.uid());

  v_result := jsonb_build_object(
    'id', v_ins.invitation_id,
    'token', v_ins.token,
    'tenantId', p_tenant,
    'companyName', v_company,
    'recipientName', btrim(p_recipient_name),
    'email', lower(btrim(p_email)),
    'roleScope', p_role_scope,
    'issuedAt', current_date,
    'expiresAt', current_date + 14,
    'status', 'pending');

  -- The token is cached with the idempotent answer so a retry hands the same link back. The row is readable only
  -- through this definer function, and the token stops being usable the moment the invitation is accepted.
  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_invitation_issue', p_client_request_id, p_tenant, v_result);

  return v_result;
end $function$;

create or replace function api.platform_list_invitations(p_limit integer default 50, p_offset integer default 0)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare v_rows jsonb; v_event bigint;
begin
  if not private.is_platform_operator() then raise exception 'platform_read_not_authorized' using errcode='42501'; end if;
  if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 10000 then
    raise exception 'platform_read_page_invalid' using errcode='22023'; end if;
  select coalesce(jsonb_agg(to_jsonb(page)),'[]'::jsonb) into v_rows from (
    select i.id,
           i.invitee_name as recipient_name,
           i.email,
           i.tenant_id,
           t.name as company_name,
           i.intended_level as role_scope,
           i.created_at as issued_at,
           i.expires_at,
           case when i.accepted_at is not null then 'accepted'
                when i.revoked_at is not null then 'revoked'
                when i.expires_at <= now() then 'expired'
                else 'pending' end as status
      from iam.invitations i
      left join core.tenants t on t.id = i.tenant_id
     where i.origin = 'platform'
     order by i.created_at desc, i.id
     limit p_limit offset p_offset) page;
  insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,summary)
  values(null,private.request_actor_id(),'platform','platform.invitations.list','iam.invitations',
    jsonb_build_object('limit',p_limit,'offset',p_offset,'returned',jsonb_array_length(v_rows))) returning id into v_event;
  return jsonb_build_object('rows',v_rows,'limit',p_limit,'offset',p_offset,'audit_event_id',v_event);
end $function$;

create or replace function api.platform_invitation_set_status(
  p_invitation uuid, p_status text, p_email text default null, p_tenant uuid default null
) returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare v iam.invitations%rowtype; v_id uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_status is null or p_status not in ('pending','revoked') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be pending or revoked';
  end if;
  if (p_invitation is null) = (p_email is null or length(btrim(p_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023', detail='give p_invitation, or p_email together with p_tenant';
  end if;
  if p_invitation is not null then
    v_id := p_invitation;
  else
    if p_tenant is null then
      raise exception 'validation_failed' using errcode='22023', detail='p_tenant is required with p_email';
    end if;
    -- An invitation still open for that address is the one being acted on.
    select count(*), (array_agg(id))[1] into v_n, v_id from iam.invitations
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_email))
       and origin = 'platform' and accepted_at is null and revoked_at is null;
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_id from iam.invitations
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_email)) and origin = 'platform';
    end if;
    if v_n = 0 then raise exception 'invitation_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_invitation' using errcode='22023'; end if;
  end if;
  select * into v from iam.invitations where id = v_id for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if v.accepted_at is not null then
    raise exception 'invalid_transition' using errcode='22023', detail='an accepted invitation cannot change status';
  end if;
  if not ((v.revoked_at is null and p_status in ('revoked','pending'))
       or (v.revoked_at is not null and p_status = 'pending')) then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  if p_status = 'revoked' then
    update iam.invitations
       set revoked_at = now(), revoked_by = auth.uid(), revoke_reason = 'Revoked from the platform workspace'
     where id = v_id returning * into v;
  else
    update iam.invitations
       set revoked_at = null, revoked_by = null, revoke_reason = null,
           expires_at = case when expires_at <= now() then now() + interval '14 days' else expires_at end
     where id = v_id returning * into v;
  end if;
  return jsonb_build_object('id', v.id,
    'status', case when v.accepted_at is not null then 'accepted'
                   when v.revoked_at is not null then 'revoked'
                   when v.expires_at <= now() then 'expired' else 'pending' end,
    'issuedAt', v.created_at, 'expiresAt', v.expires_at);
end $function$;

-- These three functions were already hardened away from PUBLIC execute by the definer migration; re-declaring them here
-- must not leave them unreachable. A platform screen calls all three as the signed-in operator, so the grant is the
-- same one the issue and status routes already carried.
revoke all on function api.platform_invitation_issue(text, text, uuid, text, uuid) from public;
revoke all on function api.platform_list_invitations(integer, integer) from public;
revoke all on function api.platform_invitation_set_status(uuid, text, text, uuid) from public;
grant execute on function api.platform_invitation_issue(text, text, uuid, text, uuid) to authenticated;
grant execute on function api.platform_list_invitations(integer, integer) to authenticated;
grant execute on function api.platform_invitation_set_status(uuid, text, text, uuid) to authenticated;

commit;
