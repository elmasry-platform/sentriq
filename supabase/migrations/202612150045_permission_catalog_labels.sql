-- The member-access screen has to show each capability in the reader's language, and
-- the only database call it has for that, api.list_permission_catalog(), returned the
-- key, its module and its feature - no label at all. A client therefore had to keep
-- its own Arabic map, and a key missing from that map renders as the key itself:
-- three capability rows came back as "Contractors", "Engagements" and "Critical close
-- review" on an otherwise Arabic screen. The catalogue held correct Arabic for all
-- three; the screen simply could not reach it.
--
-- The screen also groups by module and shows a module heading, and core.modules carries
-- the module's own Arabic label, so the same rows carry it: every capability has a
-- module and every module has an Arabic label, so the join loses no row and the client
-- needs no module map either.
--
-- The RPC now carries both labels, so a client can render from the database and drop
-- its map. Adding columns to a table-returning function means recreating it; the
-- signature, the guard, the definer setting and the grants are unchanged, and callers
-- that select columns by name are unaffected.
begin;

drop function if exists api.list_permission_catalog();

create or replace function api.list_permission_catalog()
returns table(permission_key text, module_key text, feature_key text, label text, label_ar text,
              module_label text, module_label_ar text)
language plpgsql stable security definer set search_path='' as $$
begin
 if auth.uid() is null or not (private.is_platform_operator() or exists(
    select 1 from iam.memberships m where m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')) then
   raise exception 'permission_catalog_not_allowed' using errcode='42501'; end if;
 return query select c.permission_key, c.module_key, c.feature_key, c.label, c.label_ar,
                     m.label, m.label_ar
   from iam.permission_catalog c
   join core.modules m on m.module_key = c.module_key
  where c.enabled order by c.module_key, c.permission_key;
end $$;
revoke all on function api.list_permission_catalog() from public, anon;
grant execute on function api.list_permission_catalog() to authenticated;

commit;
