-- Company invitations as the Company Access screen edits them.
-- iam.invitations already models state with timestamps (accepted_at,
-- revoked_at, expires_at) rather than a status column, so this migration does
-- not add a second source of truth: status is computed once, in the view.
-- recipient_name maps onto the existing invitee_name column.
begin;

alter table iam.invitations add column if not exists role_label text;
alter table iam.invitations add column if not exists site_scope text;
alter table iam.invitations add column if not exists expires_date date;

update iam.invitations
   set expires_date = (expires_at at time zone 'UTC')::date
 where expires_date is null;

alter table iam.invitations drop constraint if exists invitations_role_label_check;
alter table iam.invitations add constraint invitations_role_label_check
  check (role_label is null or length(btrim(role_label)) between 1 and 120);

-- One live invitation per tenant and address. The predicate stays immutable
-- (now() is not allowed in an index), so an invitation that has expired but is
-- neither accepted nor revoked still holds the slot until the resend path
-- clears it; company_invitation_resend does exactly that in the same
-- transaction.
create unique index if not exists invitations_pending_unique
  on iam.invitations (tenant_id, lower(email))
  where accepted_at is null and revoked_at is null;

create index if not exists invitations_tenant_expiry_idx
  on iam.invitations (tenant_id, expires_at desc);

create or replace view api.v_company_invitations
with (security_invoker = true) as
select i.id,
       i.tenant_id as "workspaceId",
       coalesce(i.invitee_name, '') as recipient_name,
       i.email,
       coalesce(i.role_label, i.intended_level) as role_label,
       i.site_scope,
       (i.created_at at time zone 'UTC')::date as issued_date,
       i.expires_date,
       case
         when i.accepted_at is not null then 'accepted'
         when i.revoked_at is not null then 'revoked'
         when i.expires_at <= now() then 'expired'
         else 'pending'
       end as status
  from iam.invitations i
 where i.origin = 'company';

grant select on api.v_company_invitations to authenticated;
revoke all on api.v_company_invitations from anon;

commit;
