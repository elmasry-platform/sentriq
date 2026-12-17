-- rollback for 202612150056: restore the two functions exactly as they were.
begin;

CREATE OR REPLACE FUNCTION private.guard_form_version_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_uid uuid := private.form_session_user(); t hse.form_templates; v_errs jsonb;
begin
  if v_uid is null then
    new.snapshot_hash := coalesce(new.snapshot_hash, private.form_hash(new.snapshot));
    return new;
  end if;
  select * into t from hse.form_templates where id = new.template_id and tenant_id = new.tenant_id for update;
  if not found then raise exception 'form_not_found' using errcode = '22023'; end if;
  -- in place: the edit is the publish, so there is no approval to record and no second person to require
  if coalesce(current_setting('sentriq.form_inplace', true), '') = 'on' then
    if t.status <> 'published' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
    new.snapshot := private.form_snapshot(t.id);
    new.snapshot_hash := private.form_hash(new.snapshot);
    new.change_note := null; new.submitted_by := null;
    new.approved_by := null; new.approved_at := null;
    new.published_by := v_uid; new.published_at := now();
    return new;
  end if;
  if t.status <> 'in_approval' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
  if not private.can_access_hse(t.tenant_id, 'hse.forms.approve', null, true) then raise exception 'form_approve_not_permitted' using errcode = '42501'; end if;
  if v_uid = t.submitted_by or v_uid = t.last_edited_by or v_uid = t.created_by then raise exception 'form_approver_must_differ_from_author' using errcode = '42501', hint = 'Another person must approve this template. Ask the company to add a second approver (a member with the forms approve key).'; end if;
  v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
  if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
  new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
  new.snapshot := private.form_snapshot(t.id);
  new.snapshot_hash := private.form_hash(new.snapshot);
  new.change_note := t.change_note; new.submitted_by := t.submitted_by;
  new.approved_by := v_uid; new.approved_at := now(); new.published_by := v_uid;
  return new;
end $function$;

CREATE OR REPLACE FUNCTION api.hse_form_publish(p_form uuid, p_revision integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare f hse.form_templates%rowtype; v_version int; v_at timestamptz := now();
begin
  select * into f from hse.form_templates where id = p_form for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(f.tenant_id, 'hse.forms.approve') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_revision is not null and p_revision <> f.revision then
    raise exception 'stale_revision' using errcode='40001';
  end if;
  if f.status in ('published','approved') then
    raise exception 'already_published' using errcode='22023';
  end if;

  perform private.validate_form_definition(f.title, f.languages, f.definition);

  select coalesce(max(version),0) + 1 into v_version from hse.form_versions where template_id = f.id;

  insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by, published_at, change_note)
  -- The snapshot is stored wrapped, the shape every read path expects (snapshot->'definition').
  -- Writing the bare definition here is what left the forms published through this RPC
  -- unanswerable through the sync route.
  values (f.tenant_id, f.id, v_version, jsonb_build_object('definition', f.definition), auth.uid(), v_at, f.change_note);

  update hse.form_templates set status = 'published', updated_at = v_at where id = f.id;

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.form.publish',
          'Form ' || f.code || ' published revision ' || v_version,
          'تم نشر النموذج ' || f.code || ' الإصدار ' || v_version,
          'form', f.id, 'tenant');

  return jsonb_build_object('version', v_version, 'publishedAt', v_at);
end $function$;

commit;
