# Performance: workload and measured query plans

This page records how tenant list queries behave at realistic sizes, and how to repeat the measurement. Phase 7 requires it (`docs/phase-07-audit-scale.md`, ADR 0007).

## How to reproduce

```sh
make up
GOFLAGS='-v -run=TestListQueryPlans' make test-integration
```

`TestListQueryPlans` (`tests/integration/plans_test.go`) works in four steps:

1. Loads the workload below into a fresh, seeded database and runs `ANALYZE`.
2. Runs every list query shape through its real repository code. An executor wrapper runs `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` on the exact SQL and parameters.
3. Logs the plan and timings of the second run, with a warm cache.
4. Fails when any of these happen:
   - a sequential scan on a tenant table;
   - the wrong index;
   - for a query whose index serves its filter and order, an index scan that reads more than one page plus one row or discards rows.

The test runs in the integration suite, so a regression fails CI.

## Workload

| Table | Rows | Shape |
|---|---|---|
| `tenants` | 4 | `bigco` (measured), `noise`, and the seeded `acme` and `globex` |
| `users` | 50,004 | 50,000 `bigco` identities, plus the seeded users |
| `tenant_users` | 50,004 | 50,000 `bigco` members, 1% of them inactive, joining over about two minutes |
| `roles` | 2,000+ | 2,000 `bigco` custom roles, plus seeded roles |
| `user_roles` | 50,000+ | Each `bigco` member holds one custom role |
| `role_permissions` | 6,000+ | Each `bigco` custom role grants three keys |
| `audit_logs` | 300,002 | 200,000 `bigco` entries and 100,000 `noise` entries, interleaved. Entries are one second apart over about 3.5 days, with 11 common event kinds plus one rare kind (0.1%), 500 actors and 20,000 targets |

The large tenant holds most of the member and role tables, and shares the audit table with a large neighbor. This setup is the hard case for an index that does not lead with `tenant_id`, and for any plan that sorts a whole tenant.

Page size is the default of 20, so each query fetches 21 rows to detect a next page.

## Results

Measured on 2026-12-06 with PostgreSQL 18.7 (Docker, `postgres:18.7-alpine3.24`) on the development machine. Times are server-side execution times from `EXPLAIN ANALYZE`. Absolute values vary by machine; the plan shapes and row counts are what the test asserts.

### Before migration 0008

Members and roles used the 0001 and 0002 indexes; audit lists had only `audit_logs_tenant_history_idx`.

| Query | Plan | Rows read | Time |
|---|---|---|---|
| Members, first page | Seq Scan `tenant_users`, hash join with Seq Scan `users`, top-N sort | 50,000 + 50,004 | 16.9 ms |
| Members, `status=inactive` | Seq Scan `users` and `tenant_users` (49,504 filtered out) | 50,004 + 500 | 4.9 ms |
| Members, `email` prefix | Seq Scan `users` (49,993 filtered out), then `tenant_users_user_id_idx` | 50,004 | 1.6 ms |
| Roles, first page | Seq Scan `roles`, sort | 2,000 | 0.32 ms |

Even with `enable_seqscan = off`, the planner did not use `tenant_users_tenant_list_idx (tenant_id, deleted_at, created_at, id)` for ordering. `deleted_at IS NULL` does not make `deleted_at` a constant for ordering, so the index order does not match `ORDER BY created_at, id`. The cost of every page grew with the size of the tenant.

### After migration 0008

| Query | Index | Rows read | Time |
|---|---|---|---|
| Audit, first page | `audit_logs_tenant_history_idx` | 21 | 0.02 ms |
| Audit, page 5,000 (cursor) | `audit_logs_tenant_history_idx` | 21 | 0.02 ms |
| Audit, `event` (common, 9%) | `audit_logs_tenant_event_idx` | 21 | 0.02 ms |
| Audit, `event` (rare, 0.1%) | `audit_logs_tenant_event_idx` | 21 | 0.02 ms |
| Audit, `actor_user_id` | `audit_logs_tenant_actor_idx` | 21 | 0.02 ms |
| Audit, `target_type` + `target_id` | `audit_logs_tenant_target_idx` | 10 (all matches) | 0.02 ms |
| Audit, one-hour `since`/`until` | `audit_logs_tenant_history_idx` | 21 | 0.02 ms |
| Members, first page | `tenant_users_tenant_live_list_idx`, then `users_pkey` ×21 | 21 | 0.04 ms |
| Members, page 1,250 (cursor) | `tenant_users_tenant_live_list_idx`, then `users_pkey` ×21 | 21 | 0.05 ms |
| Members, `status=inactive` (1%) | `tenant_users_tenant_live_list_idx` (2,079 filtered out) | 2,100 | 0.18 ms |
| Members, `email` prefix (11 matches) | `users_email_pattern_idx`, then `tenant_users_user_id_idx` | 11 | 0.06 ms |
| Roles, first page | `roles_tenant_live_list_idx` | 21 | 0.02 ms |
| Effective permissions of one member (cache miss) | `user_roles_pkey`, `roles_tenant_id_id_key`, `role_permissions_pkey`, `permissions_pkey` | 1 + 1 + 3 + 3 | 0.07 ms |

Planning time is 0.02 to 0.35 ms for every query.

### Known limits

- **Status filter.** The status filter reads rows in list order and discards non-matching ones. A rare status costs about `page size ÷ share` rows (about 2,100 at 1%). That is acceptable at this scale. An index on `(tenant_id, status, created_at, id)` would remove the cost if a tenant had millions of members.
- **Email prefix search.** It is global first, then scoped to the tenant. A short prefix that matches many identities in other tenants reads those identities before discarding them. A prefix matching most of the caller's own tenant may still switch to the ordered list index.
- **Unfiltered audit lists.** These are constant-cost at any depth, because cursors are keyset positions. No query uses `OFFSET`.

## Connection budget

Each replica opens at most `DB_MAX_OPEN_CONNS` connections (default 10). The budget and sizing rule are in `docs/deployment.md`.

## Per-request database work

For an authenticated tenant request, the per-request cost is:

- **Session check:** one query, which also returns `authz_version`.
- **Permission lookup:** one more query on a cache miss, and none on a hit.
- **Rate limits:** each login or refresh adds one single-row upsert per applicable rule.
- **Audit:** each change adds one insert to its transaction.
