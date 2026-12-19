# What the deploy applies, and the three rules that follow

The database reaches staging through the deploy workflow on `main`, not by hand. It reads the remote migration ledger,
works out which migrations the push introduces, and applies exactly those. Three rules come out of that mechanism, and
each one has already cost somebody a wrong assumption.

## 1. The deploy sees added files, not changed ones

The pending set is derived with `git diff --diff-filter=A`. A migration file that is modified but not yet applied is
invisible to the deploy: it is not added, so it is not in the set, so nothing happens and the run can still look green.

The consequence: a fix to an unapplied migration is a new file. Renumber it above the ledger head and delete the old
file in the same push. Editing the old file in place applies nothing at all.

## 2. A migration that sorts before the remote head is refused

The pending set must sort after the version the remote ledger already holds. A file that sorts before it is refused by
the pipeline, because applying it would rewrite history the ledger has already recorded.

The consequence: number a new file above the head, not at a convenient date. On 2026-12-19 the head was
`202612180112`, so the next file was `202612180113`. A file numbered `202612180100` would have been refused however
correct its SQL was.

## 3. Code that reads a new column must not merge before the ledger head moves

A backend deploy and a database apply are two different runs with two different durations. The code deploy takes about a
minute; the database workflow runs a disposable local Supabase, pgTAP, the security probes and the pooler dry run before
it applies anything, which took about eleven minutes on 2026-12-19.

Merging a migration and the code that reads it at the same moment therefore leaves a window where the deployed code asks
for a column the database does not have yet. That is not a theoretical window: on 2026-12-19 the database PR
(`sentriq#92`, view `api.v_people` gains `membership_id`) and the backend PR (`sentriq_backend#59`, which reads it)
merged a minute apart. The backend deployed at 15:49 and the apply landed around 16:00, and for those minutes
`GET /v1/access-rules` answered `502 database_error` on staging.

The order that has no window:

1. Merge the migration and wait for its deploy run to write the new ledger head.
2. Then merge the code that reads the new column.

The reverse order cannot be rescued by a retry: the code is already deployed and stays broken until the apply lands.

## Checking it, rather than trusting the job status

Read the deploy run's own lines: the `Applying migration ...` line for each file and the ledger line the verification
step prints afterwards. A green job that applied nothing looks exactly like a green job that applied the file, and rule 1
is how that happens.
