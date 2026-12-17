-- Renumbered from 202612150061: 062 was applied to staging before it, so a 061 file can never be pushed by this
-- pipeline (it refuses a migration that sorts before the remote head, by design). The content is unchanged.
-- A response seed carried no question text for a library-shaped form.
--
-- private.form_response_seed reads the question prompt from q->>'promptEn', which is how a journey-authored definition
-- spells it. A form saved through the builder stores the library shape instead: a top-level questions array where the
-- question text is q->'title'->>'en', and sections whose title is s->'title'->>'en'. For those forms every seeded
-- response arrived with promptEn, promptAr, sectionTitleEn and sectionTitleAr null or empty, so an inspection record
-- read "yes" against a dash: an answer with no question, which is not evidence of anything.
--
-- The seed now reads both spellings, preferring the journey one where it exists. No row is rewritten here: inspections
-- already started keep the seed they were given, and this fixes the ones started from now on.
begin;

create or replace function private.form_response_seed(p_definition jsonb) returns jsonb
language sql immutable set search_path to '' as $f$
  select coalesce(jsonb_agg(jsonb_build_object(
    'questionId', x.q->>'id', 'questionCode', coalesce(x.q->>'code', ''),
    'sectionTitleEn', x.sec_en, 'sectionTitleAr', x.sec_ar,
    'promptEn', coalesce(nullif(x.q->>'promptEn', ''), x.q->'title'->>'en'),
    'promptAr', coalesce(nullif(x.q->>'promptAr', ''), x.q->'title'->>'ar'),
    'value', '', 'flagged', false, 'flagNote', null,
    'suggestedSeverity', coalesce(x.q->>'defaultFindingSeverity', x.q->'config'->>'findingSeverity', 'medium'),
    'evidence', '[]'::jsonb) order by x.ord), '[]'::jsonb)
  from (
    select q, sec->>'titleEn' as sec_en, sec->>'titleAr' as sec_ar, si.ord * 1000 + qi.ord as ord
      from jsonb_array_elements(coalesce(p_definition->'sections', '[]'::jsonb)) with ordinality si(sec, ord)
      cross join lateral jsonb_array_elements(coalesce(sec->'questions', '[]'::jsonb)) with ordinality qi(q, ord)
     where jsonb_typeof(p_definition->'questions') is distinct from 'array'
    union all
    select q,
           coalesce(sx.s->>'titleEn', sx.s->'title'->>'en', ''),
           coalesce(sx.s->>'titleAr', sx.s->'title'->>'ar', ''),
           qi.ord
      from jsonb_array_elements(p_definition->'questions') with ordinality qi(q, ord)
      left join lateral (
        select s from jsonb_array_elements(coalesce(p_definition->'sections', '[]'::jsonb)) s
         where s->>'id' = q->>'sectionId'
            or exists (select 1 from jsonb_array_elements(coalesce(s->'questionIds', '[]'::jsonb)) qid
                        where qid #>> '{}' = q->>'id')
         order by s->>'id' limit 1) sx on true
     where jsonb_typeof(p_definition->'questions') = 'array'
  ) x
$f$;

revoke all on function private.form_response_seed(jsonb) from public;
grant execute on function private.form_response_seed(jsonb) to authenticated;

commit;
