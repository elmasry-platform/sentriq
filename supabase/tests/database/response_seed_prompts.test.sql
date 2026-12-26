-- A library-shaped definition seeds responses that name their question and their section.
begin;
select extensions.plan(4);

-- Journey shape: the prompt is spelled promptEn and must still be read from there.
select extensions.is(
  private.form_response_seed('{"sections":[{"titleEn":"Section A","titleAr":"قسم أ","questions":[{"id":"q1","promptEn":"Is it safe?","promptAr":"هل هو آمن؟"}]}]}'::jsonb)->0->>'promptEn',
  'Is it safe?', 'T01 the journey spelling still seeds its prompt');

-- Library shape, which is what the builder saves: the prompt is title.en, the section title is title.en.
select extensions.is(
  private.form_response_seed('{"sections":[{"id":"s1","title":{"en":"PPE issue","ar":"صرف معدات الوقاية"},"questionIds":["q2"]}],"questions":[{"id":"q2","title":{"en":"Is the guard rail in place?","ar":"هل الدرابزين في مكانه؟"},"sectionId":"s1"}]}'::jsonb)->0->>'promptEn',
  'Is the guard rail in place?', 'T02 the library spelling seeds its prompt');
select extensions.is(
  private.form_response_seed('{"sections":[{"id":"s1","title":{"en":"PPE issue","ar":"صرف معدات الوقاية"},"questionIds":["q2"]}],"questions":[{"id":"q2","title":{"en":"Is the guard rail in place?","ar":"هل الدرابزين في مكانه؟"},"sectionId":"s1"}]}'::jsonb)->0->>'promptAr',
  'هل الدرابزين في مكانه؟', 'T03 the Arabic prompt comes with it');
select extensions.is(
  private.form_response_seed('{"sections":[{"id":"s1","title":{"en":"PPE issue","ar":"صرف معدات الوقاية"},"questionIds":["q2"]}],"questions":[{"id":"q2","title":{"en":"Is the guard rail in place?","ar":"هل الدرابزين في مكانه؟"},"sectionId":"s1"}]}'::jsonb)->0->>'sectionTitleEn',
  'PPE issue', 'T04 the section title comes with it');

select * from extensions.finish();
rollback;
