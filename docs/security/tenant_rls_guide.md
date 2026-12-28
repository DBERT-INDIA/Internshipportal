# Multi-Tenant PostgreSQL Row-Level Security (RLS) Guide

Reference architecture for isolating multi-tenant SaaS workspace data in PostgreSQL 13+, paired with `docs/security/postgresql_rls_policies.sql` and static verification checks in `tests/security/test_postgresql_rls.py`.

## Design Safeguards

- **Non-bypassable application role:** Application traffic connects as `app_tenant_user` (`NOSUPERUSER`, `NOBYPASSRLS`), never as a superuser.
- **Forced RLS:** Both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` are enabled on `workspace_records` so table owners are also subject to policy checks.
- **Fail-closed context helper:** `current_tenant_uuid()` calls `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`. When the tenant setting is unset or empty, it returns `NULL`, matching zero rows and rejecting writes.
- **Explicit CRUD policies:** Separate `SELECT`, `INSERT` (`WITH CHECK`), `UPDATE` (`USING` + `WITH CHECK`), and `DELETE` (`USING`) policies block cross-tenant reads, writes, and `tenant_id` reassignment.
- **Restricted grants:** `REVOKE ALL ON workspace_records FROM PUBLIC` limits access strictly to the dedicated role.

## Tenant-Context Middleware Pattern

Bind the tenant context inside a **transaction** using `set_config(..., is_local => true)` rather than a session-scoped `SET` command. With connection pooling (e.g., PgBouncer or SQLAlchemy pools), session-scoped settings can leak across requests, whereas `is_local => true` resets automatically at `COMMIT` or `ROLLBACK`. Parameterized binding also prevents SQL injection:

```python
from uuid import UUID


def bind_tenant_context(cursor, raw_tenant_id: str) -> str:
    """Validate tenant UUID and set transaction-local RLS context."""
    tenant_uuid = str(UUID(raw_tenant_id.strip()))
    cursor.execute(
        "SELECT set_config('app.current_tenant_id', %s, true);",
        (tenant_uuid,),
    )
    return tenant_uuid
```

## Verification Steps

Run the standalone policy and middleware concept checks locally (no live database required):

```bash
python -m unittest tests/security/test_postgresql_rls.py -v
```

When testing against a real PostgreSQL 13+ instance, also verify:
1. Querying `workspace_records` as `app_tenant_user` without setting `app.current_tenant_id` returns `0` rows.
2. Setting Tenant A's UUID only returns Tenant A's rows and blocks `INSERT`/`UPDATE`/`DELETE` targeting Tenant B's UUID.
3. After `COMMIT` or `ROLLBACK`, `current_setting('app.current_tenant_id', true)` returns empty/NULL on the pooled connection.

## Live Platform Context

- LMS Portal: [https://lms.dbert.in](https://lms.dbert.in)
- Public Outcomes & Engineering Proof Loop: [https://dbert.in/outcomes](https://dbert.in/outcomes)