-- 099 hse_inspection_template_version. Adds hse.inspections.template_version (integer, filled by trigger private.inspection_template_version_fill from hse.form_versions.version),
-- backfills existing rows with only 8 named triggers disabled and enabled again in the same transaction, adds index inspections_tenant_template_version_idx.
-- No policy, iam or permission change. Rollback: drop trigger, function, index and column (data in the column is derived, nothing else is lost).
-- sha256 (first 12) of the plain body below this header: 7494880afe68. Order: apply 099 before 100 and 101; roll back 101 and 100 first.
-- 099 DRAFT (scratch only, not applied, not in any branch). Option (iv) from Reviewer 738/743, reworked per 758/759.
-- verified on scratch PG16 superuser only.
-- Why: the narrow-user page reads hse.form_versions once per distinct version and that read is very slow for a
-- task-only user. The version number depends only on form_version_id, so it is stored on the inspection row.
-- Rules: the column follows form_version_id and cannot be set by hand.
--   INSERT: always overwritten from hse.form_versions (a supplied value is ignored).
--   UPDATE: a change of the column is refused (22023 template_version_immutable), except NULL -> the derived value, once.
--           If form_version_id itself changes, the column is re-derived. No flow in migrations 001-095 updates
--           hse.inspections.form_version_id (only hse.inspection_schedules.form_version_id is updated, in 069 and 088).
-- No RLS change, no policy change, no iam change.
alter table hse.inspections add column if not exists template_version integer;

create or replace function private.inspection_template_version_fill()
returns trigger language plpgsql security definer set search_path = ''
as $f$
declare v_ver integer;
begin
  if new.form_version_id is not null then
    select fv.version into v_ver from hse.form_versions fv where fv.id = new.form_version_id;
  end if;
  if tg_op = 'INSERT' then
    new.template_version := v_ver;
    return new;
  end if;
  if new.form_version_id is distinct from old.form_version_id then
    new.template_version := v_ver;
    return new;
  end if;
  if new.template_version is distinct from old.template_version then
    if old.template_version is null and new.template_version is not distinct from v_ver then
      return new;
    end if;
    raise exception 'template_version_immutable' using errcode = '22023';
  end if;
  return new;
end $f$;

drop trigger if exists inspections_template_version on hse.inspections;
create trigger inspections_template_version
  before insert or update of template_version, form_version_id on hse.inspections
  for each row execute function private.inspection_template_version_fill();

-- Backfill. The workflow guard triggers refuse a direct update, and the audit, revision and updated_at triggers would
-- change history. Only these NAMED triggers are disabled, and they are enabled again in the same transaction.
-- The guard against a wrong value stays ON: inspections_template_version only accepts NULL -> derived value.
alter table hse.inspections disable trigger inspection_update_guard;
alter table hse.inspections disable trigger audit_row_change;
alter table hse.inspections disable trigger set_updated_at;
alter table hse.inspections disable trigger z_inspection_history;
alter table hse.inspections disable trigger inspection_review_stage_track_078;
alter table hse.inspections disable trigger inspection_update_evidence_refs_076;
alter table hse.inspections disable trigger inspection_update_reviewer_075;
alter table hse.inspections disable trigger a0_cancelled_guard;
update hse.inspections i
   set template_version = fv.version
  from hse.form_versions fv
 where fv.id = i.form_version_id and i.template_version is null;
alter table hse.inspections enable trigger inspection_update_guard;
alter table hse.inspections enable trigger audit_row_change;
alter table hse.inspections enable trigger set_updated_at;
alter table hse.inspections enable trigger z_inspection_history;
alter table hse.inspections enable trigger inspection_review_stage_track_078;
alter table hse.inspections enable trigger inspection_update_evidence_refs_076;
alter table hse.inspections enable trigger inspection_update_reviewer_075;
alter table hse.inspections enable trigger a0_cancelled_guard;
do $c$
begin
  if exists (select 1 from pg_trigger where tgrelid = 'hse.inspections'::regclass and not tgisinternal and tgenabled <> 'O') then
    raise exception 'inspections trigger left disabled';
  end if;
end $c$;

create index if not exists inspections_tenant_template_version_idx on hse.inspections (tenant_id, template_version);
