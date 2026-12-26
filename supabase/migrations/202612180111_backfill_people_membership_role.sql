-- 111: the workforce directory stops showing real people as role-less.
-- 111 rather than 109: this file is 109 with one correction (an employee membership copies as the worker role,
-- because hse.people.membership_role has no "employee" value) and a new version, since 109 never applied to staging -
-- the deploy refused it on the check constraint - and the pipeline derives what to apply from the files a push adds,
-- so a corrected 109 would never be picked up.
--
-- hse.people.membership_role is a denormalised copy of the person's company role. api.person_create has written it
-- since the column was added, and a person created through the product today carries it - but rows created before
-- that, and rows created by the invite-and-accept path, carry null. The directory then renders a dash for someone who
-- is in fact a company admin or an employee, and every rule that reads the copy sees no role at all. Nile Food has one
-- such person (a real employee) and QA Co 1 has six.
--
-- This backfills the copy from the membership it belongs to: by membership_id where the person carries one, and by
-- tenant plus email where it does not. It writes nothing else, it does not touch a person who already carries a role,
-- and it picks one membership deterministically when more than one could match.
begin;

update hse.people p
   set membership_role = (
select case m.member_role when 'employee' then 'worker' else m.member_role end
       from iam.memberships m
      where m.tenant_id = p.tenant_id
        and ((p.membership_id is not null and m.id = p.membership_id)
          or (p.membership_id is null and p.email is not null and lower(m.email) = lower(p.email)))
      order by (m.id = p.membership_id) desc nulls last, m.created_at
      limit 1)
 where p.membership_role is null
   and exists (
     select 1 from iam.memberships m2
      where m2.tenant_id = p.tenant_id
        and ((p.membership_id is not null and m2.id = p.membership_id)
          or (p.membership_id is null and p.email is not null and lower(m2.email) = lower(p.email))));

commit;
