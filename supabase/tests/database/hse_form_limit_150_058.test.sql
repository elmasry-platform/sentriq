-- NOTE: repeat_group is not in private.form_runnable_types(), so a form with a repeat group is refused today for that reason; L4-L6 show how it is counted (once).
-- 150-question limit (058 line 93, with 064 wrapper). Instructions are not counted, a repeat group counts once whatever its children. Runs on a DB with 058..064 applied. Pure function, no data.
begin;
select extensions.plan(8);
create function extensions.gen150(p_short int, p_instr int, p_rg boolean) returns jsonb language sql as $f$
  select jsonb_build_object(
    'sections', jsonb_build_array(jsonb_build_object('id','s1','title','{"en":"S","ar":"س"}'::jsonb,'questionIds',(select jsonb_agg(q->>'id') from jsonb_array_elements(x.qs) q))),
    'questions', x.qs)
  from (select (
    coalesce((select jsonb_agg(jsonb_build_object('id','k'||i,'sectionId','s1','type','short_text','title','{"en":"Q","ar":"س"}'::jsonb,'config','{"maxLength":10}'::jsonb,'conditions','[]'::jsonb)) from generate_series(1,p_short) i),'[]'::jsonb)
    || coalesce((select jsonb_agg(jsonb_build_object('id','i'||i,'sectionId','s1','type','instruction','title','{"en":"I","ar":"س"}'::jsonb,'config','{}'::jsonb,'conditions','[]'::jsonb)) from generate_series(1,p_instr) i),'[]'::jsonb)
    || case when p_rg then jsonb_build_array(jsonb_build_object('id','rg','sectionId','s1','type','repeat_group','title','{"en":"G","ar":"س"}'::jsonb,'conditions','[]'::jsonb,
         'config',jsonb_build_object('minRows',0,'maxRows',5,'children',jsonb_build_array(
           jsonb_build_object('id','c1','type','short_text','config','{"maxLength":10}'::jsonb),jsonb_build_object('id','c2','type','short_text','config','{"maxLength":10}'::jsonb),jsonb_build_object('id','c3','type','short_text','config','{"maxLength":10}'::jsonb))))) else '[]'::jsonb end) qs) x $f$;
create function extensions.v150(d jsonb) returns text language sql as $f$
  select coalesce((select string_agg(e->>'code', ',' order by e->>'code') from jsonb_array_elements(private.validate_form_definition('{"en":"T","ar":"س"}'::jsonb, array['en','ar'], d)) e), 'ok') $f$;
select extensions.is(extensions.v150(extensions.gen150(150,0,false)), 'ok', 'L1 150 answerable questions is accepted');
select extensions.is(extensions.v150(extensions.gen150(151,0,false)), 'too_many_questions', 'L2 151 is refused with too_many_questions');
select extensions.is(extensions.v150(extensions.gen150(150,10,false)), 'ok', 'L3 150 answerable plus 10 instructions is accepted');
select extensions.is(extensions.v150(extensions.gen150(0,0,true)), 'question_type_not_supported', 'L4 a repeat group is refused today (not in form_runnable_types); its 3 children add no count error');
select extensions.is(extensions.v150(extensions.gen150(149,0,true)), 'question_type_not_supported', 'L5 149 + 1 repeat group = 150 counted: no too_many_questions (children not counted)');
select extensions.is(extensions.v150(extensions.gen150(150,0,true)), 'question_type_not_supported,too_many_questions', 'L6 150 + 1 repeat group = 151 counted: too_many_questions appears');
select extensions.is(extensions.v150(extensions.gen150(0,200,false)), 'no_answerable_question', 'L7 only instructions: no answerable question, not too many');
select extensions.is((select e->>'detail' from jsonb_array_elements(private.validate_form_definition('{"en":"T","ar":"س"}'::jsonb, array['en','ar'], extensions.gen150(151,0,false))) e where e->>'code'='too_many_questions'), '151', 'L8 the error detail carries the count');
select * from extensions.finish();
rollback;
