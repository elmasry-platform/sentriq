-- rollback for 202612150020.
begin;
delete from hse.public_form_templates where code in ('LIB-EQP-01', 'LIB-STR-02', 'LIB-STR-03', 'LIB-EQP-04', 'LIB-CHM-05');
commit;
