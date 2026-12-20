-- 202612200001 (P0 MFA): the operator roster stops claiming MFA that does not exist.
--
-- Finding: migration 202612150021 added iam.platform_operators.mfa_status with
--   NOT NULL DEFAULT 'verified_aal2', and 202612150052 writes that literal too. Nothing in the database,
--   the API or the backend ever computed it, and no authorization reads it. On recovera every operator
--   row therefore displays "verified_aal2" while auth.mfa_factors holds no verified factor for any of them.
--   A console that shows MFA as satisfied when it is not is worse than showing nothing: it invites the
--   Owner to switch AAL2 on believing everyone is already enrolled.
--
-- This migration makes the value derived, never asserted:
--   private.platform_operator_mfa_status(user_id) answers 'enrolled' only when auth.mfa_factors holds a
--   VERIFIED factor for that user, and 'not_enrolled' otherwise. An unverified factor counts as not
--   enrolled. The value is enrolment, not assurance: whether THIS session is aal2 is a property of the
--   caller, checked by private.platform_aal_ok(), not of the row being listed.
-- The column loses its false default and is backfilled to the truth. It stays in place so nothing that
-- already selects it breaks; the API surfaces read the helper instead of the column.

create or replace function private.platform_operator_mfa_status(p_user_id uuid)
returns text language sql stable security definer set search_path = '' as $f$
  select case when exists (select 1 from auth.mfa_factors f
                            where f.user_id = p_user_id and f.status = 'verified')
              then 'enrolled' else 'not_enrolled' end
$f$;
revoke all on function private.platform_operator_mfa_status(uuid) from public, anon, authenticated, service_role;

comment on column iam.platform_operators.mfa_status is
  'Enrolment cache only, NOT an assurance level and NOT authorization. Authority is auth.mfa_factors, read through private.platform_operator_mfa_status(). Never default this column to a verified value.';

-- A row with no factor is not enrolled. The default states that instead of asserting a verified level,
-- and stays in place because the column is NOT NULL and other inserts rely on a default.
alter table iam.platform_operators alter column mfa_status set default 'not_enrolled';

update iam.platform_operators o
   set mfa_status = private.platform_operator_mfa_status(o.user_id)
 where o.mfa_status is distinct from private.platform_operator_mfa_status(o.user_id);

create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role,
       private.platform_operator_mfa_status(o.user_id) as mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o
 where auth.uid() is not null
   and private.is_platform_operator();

create or replace function api.platform_operator_roster(p_limit integer default 50, p_offset integer default 0)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare v_rows jsonb;v_event bigint;
begin
 if not private.is_platform_operator() then raise exception 'platform_read_not_authorized' using errcode='42501';end if;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 10000 then
  raise exception 'platform_read_page_invalid' using errcode='22023';end if;
 select coalesce(jsonb_agg(to_jsonb(page)),'[]'::jsonb) into v_rows from (
  select po.user_id,po.name,po.name_ar,coalesce(po.email,u.email) as email,po.operator_role,
         private.platform_operator_mfa_status(po.user_id) as mfa_status,
         po.active,po.created_by,po.created_at,po.deactivated_at,po.last_action_en,po.last_action_ar
    from iam.platform_operators po
    left join auth.users u on u.id=po.user_id
   order by po.created_at, po.user_id limit p_limit offset p_offset) page;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,summary)
 values(null,private.request_actor_id(),'platform','platform.operators.list','iam.platform_operators',
  jsonb_build_object('limit',p_limit,'offset',p_offset,'returned',jsonb_array_length(v_rows))) returning id into v_event;
 return jsonb_build_object('rows',v_rows,'limit',p_limit,'offset',p_offset,'audit_event_id',v_event);
end $function$;

create or replace function api.platform_operator_add(p_name text, p_email text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_operators%rowtype; v_user uuid;
begin
  if not private.is_platform_owner() then raise exception 'owner_only' using errcode='42501'; end if;
  if exists (select 1 from iam.platform_operators where lower(email) = lower(btrim(p_email))) then
    raise exception 'email_exists' using errcode='23505';
  end if;
  select id into v_user from auth.users where lower(email) = lower(btrim(p_email)) limit 1;
  if v_user is null then
    -- The operator row is keyed by the auth user and the database does not
    -- create identities. An address with no account is invited instead.
    raise exception 'validation_failed' using errcode='22023',
      detail = 'no auth user for that email; issue a platform invitation first';
  end if;
  insert into iam.platform_operators(user_id, operator_role, active, created_by, name, email, mfa_status, last_action_en, last_action_ar)
  values (v_user, 'subowner', true, auth.uid(), btrim(p_name), lower(btrim(p_email)),
          private.platform_operator_mfa_status(v_user),
          'Provisioned by Platform Owner', 'تم التهيئة بواسطة مالك المنصة')
  returning * into v;
  return jsonb_build_object('id', v.user_id, 'name', v.name, 'email', v.email,
                            'role', v.operator_role,
                            'mfaStatus', private.platform_operator_mfa_status(v.user_id), 'status', 'active');
end $$;
