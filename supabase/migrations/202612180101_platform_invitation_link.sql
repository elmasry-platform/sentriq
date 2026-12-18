-- The operator has to be able to hand the invitee a link, and until now nothing could give him one.
--
-- Nothing in this product sends email. The acceptance link carries the invitation token, and the token is stored only
-- as a hash: api.platform_list_invitations cannot return it, so a pending invitation in the register had no link to
-- copy. The only place a token ever existed in clear was the moment it was minted, which meant a company provisioned
-- from the product's own screen left an invitation nobody could act on - visible, correct, and unusable.
--
-- api.platform_invitation_link mints a fresh token for one pending platform invitation and returns it, which is what
-- the register's copy action and the create dialog both need. It rotates rather than reveals: the previous link stops
-- working the moment a new one is issued, which is the honest behaviour for a link that is passed by hand.
--
-- What it deliberately does not do: it does not extend the expiry (the invitation keeps the end date it was issued
-- with), it does not touch an accepted or revoked invitation, it does not reach a company's own invitations (origin
-- 'platform' only), and it answers only a platform operator.
begin;

create or replace function api.platform_invitation_link(p_invitation uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $fn$
declare
  v_token text := encode(extensions.gen_random_bytes(32), 'hex');
  v_row iam.invitations%rowtype;
  v_company text;
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_invitation is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_invitation is required';
  end if;

  select * into v_row from iam.invitations where id = p_invitation for update;
  if v_row.id is null or v_row.origin <> 'platform' then
    raise exception 'invitation_not_found' using errcode = 'P0002';
  end if;
  if v_row.accepted_at is not null then
    raise exception 'invalid_transition' using errcode = '22023', detail = 'an accepted invitation has no link';
  end if;
  if v_row.revoked_at is not null then
    raise exception 'invalid_transition' using errcode = '22023', detail = 'a revoked invitation has no link';
  end if;
  if v_row.expires_at <= now() then
    raise exception 'invalid_transition' using errcode = '22023', detail = 'an expired invitation has no link; issue a new one';
  end if;

  update iam.invitations set token_hash = extensions.digest(v_token, 'sha256') where id = v_row.id;
  select t.name into v_company from core.tenants t where t.id = v_row.tenant_id;

  insert into audit.events (tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (v_row.tenant_id, auth.uid(), 'tenant', 'platform.invitation.link', 'iam.invitations', v_row.id,
          jsonb_build_object('email', v_row.email, 'rotated', true, 'expires_at', v_row.expires_at));

  return jsonb_build_object('id', v_row.id, 'token', v_token, 'email', v_row.email,
                            'companyId', v_row.tenant_id, 'companyName', v_company,
                            'expiresAt', v_row.expires_at);
end
$fn$;

revoke all on function api.platform_invitation_link(uuid) from public;
revoke all on function api.platform_invitation_link(uuid) from anon;
grant execute on function api.platform_invitation_link(uuid) to authenticated;

commit;
