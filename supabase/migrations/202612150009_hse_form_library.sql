-- The global public form library: the five curated starter templates, readable
-- by any authenticated member of any tenant and writable only by the service
-- role. The section/question payload has the same shape as a company form, so
-- copying a template is a remap, not a translation.
--
-- Definition validation is not re-implemented here: private.validate_form_definition
-- (and api.form_validate) already own that rule set, including duplicate
-- question codes, choice types without options, autoFlagOnUnsafe without a
-- severity, a conditional rule pointing at a missing or later question, and an
-- unparsable formula. A second validator would be a second set of rules.
begin;

create table if not exists hse.public_form_templates (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  category text not null check (category in ('equipment','storage','chemical','contractor')),
  title_en text not null,
  title_ar text not null,
  summary_en text,
  summary_ar text,
  typical_users_en text,
  typical_users_ar text,
  version text not null default '1.0',
  updated_at date not null default current_date,
  sections jsonb not null default '[]'::jsonb,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  check (code ~ '^LIB-[A-Z]{3}-[0-9]{2}$'),
  check (jsonb_typeof(sections) = 'array')
);

create index if not exists public_form_templates_category_idx
  on hse.public_form_templates (category, is_active);

alter table hse.public_form_templates enable row level security;

create or replace view api.v_library_templates
with (security_invoker = true) as
select t.id, t.code, t.category, t.title_en, t.title_ar, t.summary_en, t.summary_ar,
       t.typical_users_en, t.typical_users_ar, t.version, t.updated_at,
       coalesce(jsonb_array_length(t.sections), 0) as section_count,
       coalesce((select sum(jsonb_array_length(coalesce(s->'questions', '[]'::jsonb)))
                   from jsonb_array_elements(t.sections) s), 0) as question_count,
       t.sections
  from hse.public_form_templates t
 where t.is_active;

revoke all on api.v_library_templates from anon;
grant select on api.v_library_templates to authenticated;

commit;
