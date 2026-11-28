-- Rollback of 080: removes the pinned-version read policy. Nothing else changed by 080.
drop policy if exists versions_read_pinned_by_inspection on hse.form_versions;
