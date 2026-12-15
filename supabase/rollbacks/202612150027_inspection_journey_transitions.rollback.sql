-- rollback for 202612150027: restore the original guard and drop the helper.
begin;
alter table hse.inspections drop constraint inspections_check;
alter table hse.inspections add constraint inspections_check
  check ((status in ('submitted','in_review','returned','approved')) = (submitted_at is not null));
create or replace function private.guard_inspection_update() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean;
begin
 v_is_manager:=exists(select 1 from iam.memberships m where m.tenant_id=old.tenant_id
   and m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 if v_is_manager then return new; end if;
 v_is_inspector:=old.inspector_membership_id=private.current_membership_id(old.tenant_id)
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 v_is_reviewer:=old.current_stage is not null
   and (private.can_access_hse(old.tenant_id,'hse.inspections.review',old.site_id,true,'review',old.id)
     or private.can_access_hse(old.tenant_id,'hse.inspections.review.'||old.current_stage,old.site_id,true,'review',old.id));
 if v_is_inspector then
  if (to_jsonb(new)-array['answers','title','status','revision','updated_at']) is distinct from (to_jsonb(old)-array['answers','title','status','revision','updated_at'])
   or not ((old.status in ('draft','returned') and new.status='submitted') or new.status=old.status)
   or (old.status not in ('draft','returned') and (new.answers is distinct from old.answers or new.title is distinct from old.title))
   or (new.current_stage is distinct from old.current_stage and not(old.status in ('draft','returned') and new.status='submitted' and new.current_stage='reviewer_1'))
   or new.revision<>old.revision+1 then raise exception 'inspection fields or transition are restricted' using errcode='42501'; end if;
  if old.status in ('draft','returned') and new.status='submitted' then new.current_stage:='reviewer_1'; new.submitted_at:=now(); end if;
 elsif v_is_reviewer then
  if (to_jsonb(new)-array['status','current_stage','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','current_stage','revision','updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode='42501'; end if;
  if new.revision<>old.revision+1 or not (
   (old.status='submitted' and old.current_stage='reviewer_1' and new.status='in_review' and new.current_stage='reviewer_2')
   or (old.status in ('submitted','in_review') and new.status='returned' and new.current_stage=old.current_stage)
   or (old.status='in_review' and ((old.current_stage='reviewer_2' and new.status='in_review' and new.current_stage='final_reviewer')
      or (old.current_stage='final_reviewer' and new.status='approved' and new.current_stage=old.current_stage)))) then
   raise exception 'invalid inspection workflow transition' using errcode='23514'; end if;
 else raise exception 'insufficient_privilege' using errcode='42501'; end if;
 return new;
end $$;
drop function if exists private.guard_inspection_update_legacy(hse.inspections,hse.inspections);
commit;
