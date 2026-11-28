-- 080 (HSE M04, DRAFT, DE): a reviewer can read the form version PINNED by an inspection he may already read. Nothing else.
-- Why: api.v_inspections joins hse.form_versions. A plain reviewer has no hse.forms.read, so the view returned 0 rows for him (measured with 079). He could decide but not see the inspection through the api.
-- Scope: one extra SELECT policy on hse.form_versions (permissive, added to versions_read). It lets a row through only when an inspection that points at it (same company) is visible to the caller:
-- the subquery on hse.inspections runs with the caller's own rights, so the existing inspections read rule (company, site, stage key, inspector) decides. No other version, no template, no form library, no draft.
-- The inspections read rule does not read hse.form_versions (checked: no policy on hse.inspections and none of the permission helpers mention it), so there is no policy recursion. The lookup uses the existing index on hse.inspections (tenant_id, template_id, form_version_id), which is why the template is in the match.
-- Note: a reviewer who reads a version row also sees its columns published_by, submitted_by, approved_by, approved_at, snapshot_hash and change_note (row level security cannot hide columns). The snapshot itself holds title, category, languages, definition, change_note and template_revision.
-- No insert/update/delete right is added. The platform operator boundary policy still applies (restrictive).
-- Rollback: supabase/rollbacks/202611250080_hse_form_versions_pinned_read.rollback.sql (drops the policy).
drop policy if exists versions_read_pinned_by_inspection on hse.form_versions;
create policy versions_read_pinned_by_inspection on hse.form_versions for select to authenticated
  using (exists (select 1 from hse.inspections i where i.tenant_id = form_versions.tenant_id and i.template_id = form_versions.template_id and i.form_version_id = form_versions.id));
