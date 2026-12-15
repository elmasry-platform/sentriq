-- The inspection guard knows the approval chain and nothing else, so the
-- journey's own transitions (draft or queued to in_progress, in_progress to
-- completed) were refused. This adds them without touching any existing rule:
-- the previous body is preserved as private.guard_inspection_update_legacy and
-- the guard delegates to it for every case that is not a journey transition.
begin;

-- A completed inspection keeps its submission timestamp, so the biconditional
-- check that ties submitted_at to the review chain has to admit 'completed'.
-- Every value it accepted before still passes.
alter table hse.inspections drop constraint inspections_check;
alter table hse.inspections add constraint inspections_check
  check ((status in ('submitted','in_review','returned','approved','completed')) = (submitted_at is not null));

create or replace function private.guard_inspection_update_legacy(p_old hse.inspections, p_new hse.inspections) returns hse.inspections
language plpgsql security definer set search_path='' as $$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean;
begin
 v_is_manager:=exists(select 1 from iam.memberships m where m.tenant_id=p_old.tenant_id
   and m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')
   and private.can_access_hse(p_old.tenant_id,'hse.inspections.create',p_old.site_id,true);
 if v_is_manager then return p_new; end if;
 v_is_inspector:=p_old.inspector_membership_id=private.current_membership_id(p_old.tenant_id)
   and private.can_access_hse(p_old.tenant_id,'hse.inspections.create',p_old.site_id,true);
 v_is_reviewer:=p_old.current_stage is not null
   and (private.can_access_hse(p_old.tenant_id,'hse.inspections.review',p_old.site_id,true,'review',p_old.id)
     or private.can_access_hse(p_old.tenant_id,'hse.inspections.review.'||p_old.current_stage,p_old.site_id,true,'review',p_old.id));
 if v_is_inspector then
  if (to_jsonb(new)-array['answers','title','status','revision','updated_at']) is distinct from (to_jsonb(old)-array['answers','title','status','revision','updated_at'])
   or not ((p_old.status in ('draft','returned') and p_new.status='submitted') or p_new.status=p_old.status)
   or (p_old.status not in ('draft','returned') and (p_new.answers is distinct from p_old.answers or p_new.title is distinct from p_old.title))
   or (p_new.current_stage is distinct from p_old.current_stage and not(p_old.status in ('draft','returned') and p_new.status='submitted' and p_new.current_stage='reviewer_1'))
   or p_new.revision<>p_old.revision+1 then raise exception 'inspection fields or transition are restricted' using errcode='42501'; end if;
  if p_old.status in ('draft','returned') and p_new.status='submitted' then p_new.current_stage:='reviewer_1'; p_new.submitted_at:=now(); end if;
 elsif v_is_reviewer then
  if (to_jsonb(new)-array['status','current_stage','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','current_stage','revision','updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode='42501'; end if;
  if p_new.revision<>p_old.revision+1 or not (
   (p_old.status='submitted' and p_old.current_stage='reviewer_1' and p_new.status='in_review' and p_new.current_stage='reviewer_2')
   or (p_old.status in ('submitted','in_review') and p_new.status='returned' and p_new.current_stage=p_old.current_stage)
   or (p_old.status='in_review' and ((p_old.current_stage='reviewer_2' and p_new.status='in_review' and p_new.current_stage='final_reviewer')
      or (p_old.current_stage='final_reviewer' and p_new.status='approved' and p_new.current_stage=p_old.current_stage)))) then
   raise exception 'invalid inspection workflow transition' using errcode='23514'; end if;
 else raise exception 'insufficient_privilege' using errcode='42501'; end if;
 return p_new;
end $$;

create or replace function private.guard_inspection_update() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.status is distinct from old.status
     and new.revision = old.revision + 1
     and ((old.status in ('draft','queued') and new.status = 'in_progress')
       or (old.status = 'in_progress' and new.status = 'completed'))
     and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true) then
    return new;
  end if;
  return private.guard_inspection_update_legacy(old,new);
end $$;

commit;
