-- Rollback 085: drops the cleanup and quarantine path. The quarantine bucket is NOT dropped here (it may hold objects; empty and remove it by hand in Storage).
drop function if exists api.evidence_worker_cleanup_done(uuid[]);
drop function if exists api.evidence_worker_cleanup(boolean, integer);
drop function if exists api.evidence_worker_quarantine_done(uuid[]);
drop function if exists api.evidence_worker_quarantine(integer);
drop function if exists private.evidence_object_deletable(hse.evidence_files);
drop function if exists private.evidence_infected_deletable(hse.evidence_files);
drop function if exists private.evidence_quarantine_due(hse.evidence_files);
drop function if exists private.evidence_is_infected(hse.evidence_files);
drop table if exists hse.evidence_cleanup_log;
drop function if exists private.evidence_quarantine_bucket();
drop function if exists private.evidence_infected_retention();
drop function if exists private.evidence_rejected_retention();
