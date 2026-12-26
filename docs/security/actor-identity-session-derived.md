# Actor identity: session-derived humans, an explicit system identity, and no anonymous audit rows

Owner mandate, Telegram 196733880/196733891, 20 Dec 2026 18:44. Three clauses, implemented on this branch only. Nothing here is applied to recovera: a merge to main runs `deploy-migrations`, so merging is the owner's call.

## Measured before the change (TEST, read-only)

- `audit.events`: 5,480 rows, **315 with no actor** (`actor_user_id` and `actor_membership_id` both null, so no partial cases).
- By day: 139 on 16 Dec, 63 on 18 Dec, 18 on 19 Dec, 0 on 20 Dec. The newest were `hse.people.update` at 19 Dec 07:40:25 with `{"changed_fields":{"membership_role":true}}`, the membership-role backfill, many rows in one second.
- Cause: the generic row-audit trigger stamps `auth.uid()`. A migration, backfill, script or worker call carries no JWT, so the stamp was NULL.
- Three functions still took an actor as a parameter: `api.create_invitation(..., p_actor_user_id, ...)`, `api.set_membership_status(..., p_actor_user_id, ...)`, `api.accept_invitation(p_token, p_auth_user_id)`. All three are `service_role`-only, so a browser could not reach them, but nothing in the database bound the parameter to any session.

## What the branch changes

`202612200029_session_derived_actor.sql`

- New `api.create_invitation(p_tenant_id, p_email, p_level, p_ttl)`: the actor is `auth.uid()`. There is no actor parameter to forge. Same rule as before (active company superadmin of an active company; level company_admin/employee; TTL <= 30 days). EXECUTE to `authenticated`.
- New `api.set_membership_status(p_tenant_id, p_membership_id, p_status, p_reason)`: the actor is `auth.uid()`, with the same authority branches as the machine form (platform owner; sub-owner holding `membership.lifecycle`; or an active company superadmin of that company who is neither the target nor another superadmin). EXECUTE to `authenticated`.
- The parameterised forms stay for machine callers only, with EXECUTE to `service_role` alone and the `service_role` claim required inside. A human session carries `role=authenticated` and has no grant, so it cannot reach them.
- `api.route_authorize(p_tenant, p_membership, ...)`: a caller may ask about its own membership, or about another membership only if it can manage the tenant or is a platform operator. Before, any member of a tenant could ask about any membership in it.

`202612200028_system_actor_identity.sql`

- `iam.system_actors`: reserved identities with fixed uuids (`automation` = `5e57e000-0000-4000-8000-000000000001`, `evidence_worker` = `...0002`). RLS on, no policies, no grants to any API role.
- `private.system_actor_id()`: the reserved id, overridable per transaction with `set_config('sentriq.system_actor','evidence_worker',true)` so a worker stamps its own identity instead of the generic one.
- A BEFORE INSERT trigger on `audit.events`: an insert with no actor is attributed to the system identity, marked `actor_role='system'` and `summary.actor_source='system'`. Anonymous audit rows can no longer be created by any path, and the attribution stays queryable rather than silent.
- A NOT NULL constraint was deliberately not added. It would turn any insert path I have not audited into a runtime failure; the trigger closes the hole without that risk. It can be added once every writer is known.
- **No backfill.** The 315 rows stay exactly as they are. They are the historical record, and an audit trail that carries its own gaps and explains them is stronger evidence than one rewritten to look complete. The optional backfill is kept on the branch `security/audit-actor-backfill-optional` so the owner can choose it later; it is not part of this change and is not applied by default.

## Verify after applying

```sql
select count(*) from audit.events where actor_user_id is null;                        -- 315 before, still 315: history is untouched
select count(*) from audit.events where actor_user_id is null and created_at > now()-interval '1 hour'; -- 0: nothing anonymous since the change
select actor_key, user_id from iam.system_actors order by 1;                          -- expect 2 fixed uuids
select count(*) from audit.events where summary->>'actor_source' = 'system';         -- automated operations since the change
select count(*) from audit.events where actor_role = 'system';                        -- automated operations, attributed
```

## Tests

`supabase/tests/database/actor_identity_session_derived.test.sql`, 17 assertions: the two reserved identities and their fixed uuid; zero anonymous rows; a superadmin inviting with the session as the actor and the invitation recording that session user; a frontend session refused when it passes another user as the actor; a frontend session refused on the machine accept path; the human membership-lifecycle path working and its audit row naming the session user; an employee refused; a superadmin refused when ending another superadmin; `route_authorize` answering for its own membership, refusing another, and answering for a manager; an automated write attributed to the system identity with `actor_role='system'`; and zero anonymous rows afterwards.

## Still open

- The evidence worker cannot log in yet: `sentriq_evidence_worker.rolcanlogin = false`. Until it gets a login identity it cannot stamp `sentriq.system_actor='evidence_worker'`; its writes land as the generic `automation` identity. That is attributed, not anonymous, but not yet specific.
- The intended service caller (ADR 0001's Laravel application) is not in any repository I can read, so whether it derives the actor before calling the machine forms is NOT VERIFIED.
- `api.platform_read_company` and `api.platform_set_membership_status` are outside this change; they are owned by the platform-surface work.

## Base this was verified against

Numbered 202612200028 and 202612200029 on 22 Dec 2026, above the recovera ledger head 202612200025. Green on 20 Dec 2026 against main `cd72b5f`; re-run on 22 Dec 2026 against main `5a6ac2c1`.
