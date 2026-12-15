-- 010 gave hse.form_templates.code the shape FRM-NNN. The pre-branch schema had no
-- shape on that column at all, and the repository's own security probes insert
-- AUD-TPL-A and AUD-TPL-B - a code whose last segment is a letter - so the pattern
-- rejected a value the schema allowed and the probes could not run.
--
-- A code is an identifier, not a title: it starts with a letter or a digit, it is
-- between 1 and 40 characters, and it carries no spaces and no leading punctuation.
-- Nothing narrower is asserted, because a constraint added on this branch is
-- validated against whatever codes a live database already holds when it is applied,
-- and this branch cannot see them.
begin;

alter table hse.form_templates drop constraint if exists form_templates_code_shape_check;
alter table hse.form_templates add constraint form_templates_code_shape_check
  check (code ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$');

commit;
