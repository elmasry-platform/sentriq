Standalone checks that run real migration files on PGlite (in-process Postgres) against a MINIMAL stub schema (`stub_schema.sql`).
They prove the logic of the function under test only. They are not a replacement for `supabase test db` on the real schema.
Run: `npm i --no-save @electric-sql/pglite && node supabase/tests/standalone/run_aal2_readiness.mjs`
