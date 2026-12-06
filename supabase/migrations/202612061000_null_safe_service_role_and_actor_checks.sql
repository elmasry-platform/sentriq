-- NULL-safe service-role and actor checks (defensive, no change to who is authorised).
-- Findings: SEC-ACTOR-01..03. Verified against the live read-only catalog (recovera) and this repository.
--  1. api.create_invoice_draft, api.invoice_usage_event, api.record_feature_usage used `auth.role()<>'service_role'`.
--     With no role claim auth.role() is NULL, the comparison is NULL, an IF treats it as false and the guard is skipped.
--     Now `is distinct from`: a missing claim is rejected, exactly like a wrong role.
--  2. api.create_invitation and api.accept_invitation relied on the EXECUTE ACL alone (postgres, service_role).
--     They now also require the service_role claim, so the ACL is not the only barrier. Backend never calls them.
--  3. api.revoke_permission_action: with auth.uid() NULL, `d.created_by<>v_actor` is NULL and the whole
--     authorisation test was NULL, so the revoke went through. A NULL actor is now rejected explicitly and the
--     creator comparison uses IS DISTINCT FROM.
-- Owner-level authority, grants and ACLs are unchanged: CREATE OR REPLACE keeps existing privileges and search_path.

CREATE OR REPLACE FUNCTION api.create_invoice_draft(p_tenant_id uuid, p_invoice_number text, p_currency character, p_period_start timestamp with time zone, p_period_end timestamp with time zone)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_invoice uuid;
begin
 if auth.role() is distinct from 'service_role' or p_period_start>=p_period_end then raise exception 'trusted_billing_required' using errcode='42501'; end if;
 insert into core.invoices(tenant_id,invoice_number,status,currency,period_start,period_end)
 values(p_tenant_id,p_invoice_number,'draft',p_currency,p_period_start,p_period_end) returning id into v_invoice;
 return v_invoice;
end $function$;

CREATE OR REPLACE FUNCTION api.invoice_usage_event(p_usage_event_id uuid, p_invoice_id uuid, p_description text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_usage core.usage_events%rowtype; v_invoice core.invoices%rowtype;
 v_item uuid; v_existing_invoice uuid; v_amount bigint;
begin
 if auth.role() is distinct from 'service_role' or p_usage_event_id is null or p_invoice_id is null
   or p_description is null or length(btrim(p_description)) not between 1 and 300 then
   raise exception 'trusted_billing_required' using errcode='42501';
 end if;
 select * into v_usage from core.usage_events where id=p_usage_event_id for update;
 if not found then raise exception 'usage_event_not_found' using errcode='22023'; end if;
 select * into v_invoice from core.invoices where id=p_invoice_id for update;
 if not found then raise exception 'invoice_not_found' using errcode='22023'; end if;

 -- Idempotent retries return their original line even after the invoice has
 -- moved out of draft. A usage event cannot be reassigned to another invoice.
 select id,invoice_id into v_item,v_existing_invoice from core.invoice_items
   where usage_event_id=v_usage.id for update;
 if found then
   if v_existing_invoice is distinct from p_invoice_id then
     raise exception 'usage_event_already_invoiced' using errcode='23505';
   end if;
   return v_item;
 end if;

 if v_usage.billing_treatment<>'tenant_billable' or v_usage.payer_tenant_id is null
   or v_usage.tenant_id<>v_usage.payer_tenant_id or v_invoice.tenant_id<>v_usage.payer_tenant_id
   or v_invoice.status<>'draft' or v_usage.unit_price_minor is null or v_usage.currency is null
   or v_invoice.currency<>v_usage.currency or v_usage.occurred_at<v_invoice.period_start
   or v_usage.occurred_at>=v_invoice.period_end then
   raise exception 'usage_event_not_invoiceable' using errcode='22023';
 end if;
 v_amount:=ceil(v_usage.quantity*v_usage.unit_price_minor)::bigint;
 insert into core.invoice_items(tenant_id,invoice_id,usage_event_id,description,service_period_start,
   service_period_end,quantity,unit_price_minor,amount_minor,currency)
 values(v_invoice.tenant_id,v_invoice.id,v_usage.id,p_description,v_usage.occurred_at,
   v_usage.occurred_at+interval '1 microsecond',v_usage.quantity,v_usage.unit_price_minor,
   v_amount,v_usage.currency)
 on conflict(usage_event_id) where usage_event_id is not null do nothing returning id into v_item;
 if v_item is null then
   select id,invoice_id into v_item,v_existing_invoice from core.invoice_items where usage_event_id=v_usage.id;
   if v_existing_invoice is distinct from p_invoice_id then
     raise exception 'usage_event_already_invoiced' using errcode='23505';
   end if;
 else
   update core.invoices set subtotal_minor=subtotal_minor+v_amount,total_minor=total_minor+v_amount where id=v_invoice.id;
 end if;
 return v_item;
end $function$;

CREATE OR REPLACE FUNCTION api.record_feature_usage(p_tenant_id uuid, p_membership_id uuid, p_feature_key text, p_idempotency_key text, p_quantity numeric, p_usage_unit text, p_metadata jsonb DEFAULT '{}'::jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
 v_id uuid; v_existing core.usage_events%rowtype; v_grant core.entitlement_grants%rowtype;
 v_grant_id uuid; v_subscription_id uuid; v_cap numeric; v_used numeric;
 v_rate bigint; v_ccy char(3); v_treatment text:='tenant_billable';
 v_period_start timestamptz; v_period_end timestamptz;
begin
 if auth.role() is distinct from 'service_role' or p_tenant_id is null or p_membership_id is null or p_feature_key is null
   or p_quantity is null or p_quantity<=0 or p_idempotency_key is null
   or length(p_idempotency_key) not between 8 and 200 or p_usage_unit is null
   or jsonb_typeof(coalesce(p_metadata,'{}'::jsonb))<>'object'
   or coalesce(p_metadata,'{}'::jsonb) ?| array['prompt','response','completion','token_text','secret','authorization'] then
   raise exception 'trusted_usage_recording_required' using errcode='42501';
 end if;
 -- Lock and replay the key before entitlement/quota checks. Exact retries are
 -- reads of the original immutable event, including after quota exhaustion or
 -- grant expiry. Billing configuration remains the original event snapshot.
 perform pg_advisory_xact_lock(hashtextextended('sentriq-usage-key:'||p_idempotency_key,0));
 select * into v_existing from core.usage_events where idempotency_key=p_idempotency_key for update;
 if found then
   if v_existing.tenant_id is distinct from p_tenant_id
     or v_existing.beneficiary_membership_id is distinct from p_membership_id
     or v_existing.feature_key is distinct from p_feature_key
     or v_existing.usage_unit is distinct from p_usage_unit
     or v_existing.quantity is distinct from p_quantity
     or v_existing.metadata is distinct from coalesce(p_metadata,'{}'::jsonb) then
     raise exception 'idempotency_key_payload_conflict' using errcode='23505';
   end if;
   return v_existing.id;
 end if;

 if not exists(select 1 from core.features f where f.feature_key=p_feature_key and f.usage_unit=p_usage_unit) then
   raise exception 'usage_unit_or_feature_invalid' using errcode='22023';
 end if;

 if not private.has_feature_entitlement(p_tenant_id,p_membership_id,p_feature_key) then
   raise exception 'feature_not_entitled' using errcode='42501';
 end if;

 select * into v_grant from core.entitlement_grants g
  where g.tenant_id=p_tenant_id and g.feature_key=p_feature_key
    and (g.membership_id=p_membership_id or g.membership_id is null)
    and g.can_use and private.entitlement_grant_live(g.id)
  order by (g.membership_id is not null) desc,g.starts_at desc,g.id
  limit 1 for share;
 if found then
   v_grant_id:=v_grant.id; v_cap:=v_grant.quota; v_treatment:=v_grant.billing_treatment;
   v_rate:=v_grant.unit_price_minor; v_ccy:=v_grant.currency;
 else
   select s.id,pe.quota,pe.usage_rate_minor,pe.usage_currency,s.current_period_start,s.current_period_end
     into v_subscription_id,v_cap,v_rate,v_ccy,v_period_start,v_period_end
   from core.subscriptions s join core.plans p on p.id=s.plan_id and p.status='active'
     join core.subscription_items si on si.tenant_id=s.tenant_id and si.subscription_id=s.id
     join core.plan_entitlements pe on pe.id=si.plan_entitlement_id and pe.plan_id=s.plan_id
   where s.tenant_id=p_tenant_id and pe.feature_key=p_feature_key and s.status in ('active','trialing')
     and s.starts_at<=now() and s.current_period_start<=now() and now()<s.current_period_end
     and si.starts_at<=now() and (si.ends_at is null or now()<si.ends_at)
   limit 1 for share of s,si;
   if v_subscription_id is null then raise exception 'feature_not_entitled' using errcode='42501'; end if;
 end if;

 if v_cap is not null then
   if v_grant_id is not null then
     perform pg_advisory_xact_lock(hashtextextended('sentriq-usage-quota-grant:'||v_grant_id::text,0));
     select coalesce(sum(quantity),0) into v_used from core.usage_events where grant_id=v_grant_id;
   else
     perform pg_advisory_xact_lock(hashtextextended('sentriq-usage-quota-sub:'||p_tenant_id::text||':'||p_feature_key||':'||v_period_start::text,0));
     select coalesce(sum(quantity),0) into v_used from core.usage_events
       where tenant_id=p_tenant_id and feature_key=p_feature_key and grant_id is null
         and occurred_at>=v_period_start and occurred_at<v_period_end;
   end if;
   if v_used+p_quantity>v_cap then raise exception 'grant_usage_quota_exceeded' using errcode='54000'; end if;
 end if;

 insert into core.usage_events(tenant_id,beneficiary_membership_id,feature_key,grant_id,payer_tenant_id,
   billing_treatment,idempotency_key,usage_unit,quantity,unit_price_minor,currency,metadata)
 values(p_tenant_id,p_membership_id,p_feature_key,v_grant_id,
   case when v_treatment='tenant_billable' then p_tenant_id end,v_treatment,p_idempotency_key,p_usage_unit,
   p_quantity,v_rate,v_ccy,coalesce(p_metadata,'{}'::jsonb))
 on conflict do nothing returning id into v_id;
 if v_id is null then
   select * into v_existing from core.usage_events where idempotency_key=p_idempotency_key;
   if v_existing.tenant_id is distinct from p_tenant_id
     or v_existing.beneficiary_membership_id is distinct from p_membership_id
     or v_existing.feature_key is distinct from p_feature_key
     or v_existing.usage_unit is distinct from p_usage_unit
     or v_existing.quantity is distinct from p_quantity
     or v_existing.metadata is distinct from coalesce(p_metadata,'{}'::jsonb) then
     raise exception 'idempotency_key_payload_conflict' using errcode='23505';
   end if;
   return v_existing.id;
 end if;
 return v_id;
end $function$;

CREATE OR REPLACE FUNCTION api.create_invitation(p_tenant_id uuid, p_email text, p_level text, p_actor_user_id uuid, p_ttl interval DEFAULT '7 days'::interval)
 RETURNS TABLE(invitation_id uuid, token text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_token text:=encode(extensions.gen_random_bytes(32),'hex'); v_id uuid; v_email text:=lower(btrim(p_email));
begin
 if auth.role() is distinct from 'service_role' then
   raise exception 'trusted_invitation_required' using errcode='42501';
 end if;
 if not exists(select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=p_actor_user_id and m.member_role='company_superadmin'
      and m.status='active' and t.status='active')
   or p_level not in ('company_admin','employee') or v_email is null or length(v_email)<3 or length(v_email)>254
   or p_ttl is null or p_ttl<=interval '0' or p_ttl>interval '30 days' then
   raise exception 'invitation_not_allowed' using errcode='42501';
 end if;
 perform pg_advisory_xact_lock(hashtextextended('sentriq-invitation:'||p_tenant_id::text||':'||v_email,0));
 if exists(select 1 from iam.memberships m where m.tenant_id=p_tenant_id and m.email=v_email
    and m.status='active') then
   raise exception 'active_membership_already_exists' using errcode='23505';
 end if;
 update iam.invitations set revoked_at=now(),revoked_by=p_actor_user_id,revoke_reason='Expired before reinvitation'
  where tenant_id=p_tenant_id and email=v_email and accepted_at is null and revoked_at is null and expires_at<=now();
 if exists(select 1 from iam.invitations where tenant_id=p_tenant_id and email=v_email
    and accepted_at is null and revoked_at is null) then
   raise exception 'invitation_already_pending' using errcode='23505';
 end if;
 insert into iam.invitations(tenant_id,email,token_hash,intended_level,invited_by,expires_at)
 values(p_tenant_id,v_email,extensions.digest(v_token,'sha256'),p_level,p_actor_user_id,now()+p_ttl)
 returning id into v_id;
 return query select v_id,v_token;
end $function$;

CREATE OR REPLACE FUNCTION api.accept_invitation(p_token text, p_auth_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if auth.role() is distinct from 'service_role' then
   raise exception 'trusted_invitation_required' using errcode='42501';
 end if;
 return private.accept_invitation_core(p_token,p_auth_user_id);
end $function$;

CREATE OR REPLACE FUNCTION api.revoke_permission_action(p_tenant_id uuid, p_action_id uuid, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare d iam.permission_action_grants%rowtype;v_actor uuid:=private.request_actor_id();
begin
 select * into d from iam.permission_action_grants where tenant_id=p_tenant_id and id=p_action_id for update;
 if not found or p_reason is null or length(btrim(p_reason)) not between 3 and 500
  or v_actor is null
  or (d.created_by is distinct from v_actor and not private.can_manage_tenant(p_tenant_id)) then
  raise exception 'action_revocation_not_authorized' using errcode='42501';end if;
 update iam.permission_action_grants set status='revoked' where tenant_id=p_tenant_id and id=p_action_id;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,record_id,summary)
 values(p_tenant_id,v_actor,d.scope_kind,'iam.action_decision.revoked','iam.permission_action_grants',d.id,jsonb_build_object('reason',btrim(p_reason)));
end $function$;
