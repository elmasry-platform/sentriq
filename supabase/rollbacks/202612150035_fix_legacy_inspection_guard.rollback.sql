-- rollback for 202612150035: restore the unique index and the previous helper body.
begin;
drop index if exists hse.findings_code_idx;
create unique index if not exists findings_code_key on hse.findings (code);
create or replace function private.guard_inspection_update_legacy(p_old hse.inspections, p_new hse.inspections) returns hse.inspections
language plpgsql security definer set search_path='' as $$
begin
  return p_new;
end $$;
commit;
