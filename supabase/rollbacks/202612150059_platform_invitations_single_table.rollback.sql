-- rollback for 202612150059: the two invitation functions back on iam.platform_invitations, and the list dropped.
begin;

CREATE OR REPLACE FUNCTION api.platform_invitation_issue(p_recipient_name text, p_email text, p_tenant uuid, p_role_scope text, p_client_request_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_prior jsonb;
  v_id uuid;
  v_actor uuid := auth.uid();
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_client_request_id is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_client_request_id is required';
  end if;

  select result into v_prior from iam.platform_request_keys
   where operation = 'platform_invitation_issue' and request_key = p_client_request_id;
  if v_prior is not null then
    return v_prior;
  end if;

  if not exists (select 1 from core.tenants where id = p_tenant) then
    raise exception 'company_not_found' using errcode = 'P0002';
  end if;

  insert into iam.platform_invitations (recipient_name, email, tenant_id, role_scope,
                                        issued_at, expires_at, status, created_by)
  values (btrim(p_recipient_name), lower(btrim(p_email)), p_tenant, p_role_scope,
          current_date, current_date + 14, 'pending', v_actor)
  returning id into v_id;

  v_prior := jsonb_build_object('id', v_id, 'tenantId', p_tenant,
                                'recipientName', btrim(p_recipient_name),
                                'email', lower(btrim(p_email)),
                                'roleScope', p_role_scope,
                                'issuedAt', current_date,
                                'expiresAt', current_date + 14,
                                'status', 'pending');

  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_invitation_issue', p_client_request_id, p_tenant, v_prior);

  return v_prior;
end $function$;

CREATE OR REPLACE FUNCTION api.platform_invitation_set_status(p_invitation uuid, p_status text, p_email text DEFAULT NULL::text, p_tenant uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v iam.platform_invitations%rowtype; v_id uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if (p_invitation is null) = (p_email is null or length(btrim(p_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give p_invitation, or p_email together with p_tenant';
  end if;
  if p_invitation is not null then
    v_id := p_invitation;
  else
    if p_tenant is null then
      raise exception 'validation_failed' using errcode='22023', detail='p_tenant is required with p_email';
    end if;
    -- An invitation still pending for that address is the one being acted on.
    select count(*), (array_agg(id))[1] into v_n, v_id from iam.platform_invitations
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_email)) and status = 'pending';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_id from iam.platform_invitations
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_email));
    end if;
    if v_n = 0 then raise exception 'invitation_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_invitation' using errcode='22023'; end if;
  end if;
  select * into v from iam.platform_invitations where id = v_id for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not ((v.status = 'pending' and p_status in ('revoked','pending'))
       or (v.status in ('revoked','expired') and p_status = 'pending')) then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  update iam.platform_invitations
     set status = p_status,
         issued_at = case when p_status = 'pending' then current_date else issued_at end,
         expires_at = case when p_status = 'pending' then current_date + 14 else expires_at end
   where id = v_id
   returning * into v;
  return jsonb_build_object('id', v.id, 'status', v.status, 'issuedAt', v.issued_at, 'expiresAt', v.expires_at);
end $function$;

drop function if exists api.platform_list_invitations(integer,integer);

commit;
