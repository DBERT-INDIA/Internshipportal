# ADR-0001: PostgreSQL Row-Level Security for Tenant Isolation

- Status: Proposed
- Decision scope: Future PostgreSQL migration
- Related documentation:
  - [Database Scale-Out Strategy](../POSTGRES_MIGRATION.md)
  - [Architecture Inventory and Trust Boundaries](../ARCHITECTURE_INVENTORY.md)

## 1. Context

The DBERT Internship Portal currently uses SQLite as its primary relational database. The documented scale-out strategy proposes migrating to PostgreSQL to support horizontal scaling and multi-node deployments.

A shared PostgreSQL database may eventually contain records belonging to multiple tenants. For this ADR, a tenant represents an organization or other explicitly defined data-isolation boundary. The exact mapping between companies, users and tenant identifiers must be established during migration.

Application-level authorization remains necessary. However, relying exclusively on application queries to include tenant filters introduces a risk: a missing or incorrect filter could expose another tenant's records.

This ADR proposes PostgreSQL Row-Level Security (RLS) as an additional database-layer isolation mechanism. It does not claim that PostgreSQL or RLS is currently deployed in production.

## 2. Decision

When tenant-owned tables are introduced in PostgreSQL, enforce tenant isolation using PostgreSQL Row-Level Security policies.

The proposed design requires:

- An explicit tenant identifier on tenant-owned records.
- A restricted runtime database role that is not a superuser and does not have the BYPASSRLS attribute.
- Row-level security enabled and forced on tenant-owned tables.
- A tenant context established by trusted server-side code for each database transaction.
- Policies restricting reads and existing-row modifications through USING.
- Policies restricting inserted and updated row values through WITH CHECK.
- Fail-closed behavior when tenant context is missing.
- Continued application-level authentication and authorization.

RLS is defense in depth, not a replacement for application authorization.

## 3. Illustrative PostgreSQL Policy

The following example demonstrates the intended policy. The table, column and role names are illustrative and are not claims about the existing SQLite schema.

```sql
CREATE TABLE tenant_records (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    payload TEXT NOT NULL
);

ALTER TABLE tenant_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON tenant_records
    FOR ALL
    USING (
        tenant_id = NULLIF(
            current_setting('app.current_tenant', true), ''
        )
    )
    WITH CHECK (
        tenant_id = NULLIF(
            current_setting('app.current_tenant', true), ''
        )
    );
```

The runtime role must receive only the table privileges required by the application. Schema migrations should use a separate privileged role.

After authenticating a request and resolving its authorized tenant, trusted server-side code can establish transaction-local context:

```sql
SELECT set_config('app.current_tenant', 'tenant-a', true);
```

The final `true` makes the setting transaction-local. The application must establish it inside the same transaction used for tenant queries. It must never derive the authorized tenant solely from an untrusted request parameter.

When the setting is absent or empty, the policy comparison does not evaluate to true, so tenant-owned rows are not visible or writable.

## 4. Alternatives Considered

### 4.1 Application-Level Filtering Only

Every tenant query includes an explicit tenant predicate.

Advantages:

- Simple initial implementation.
- No PostgreSQL-specific policy configuration.

Disadvantages:

- A forgotten or incorrect predicate can expose cross-tenant data.
- Isolation depends on consistent behavior across every code path.

Application filters should still be retained alongside RLS.

### 4.2 Separate Schema per Tenant

Each tenant receives a dedicated PostgreSQL schema.

Advantages:

- Clearer namespace separation.
- Tenant-specific schema administration.

Disadvantages:

- More complex migrations and schema management.
- Operational overhead increases with tenant count.
- Search-path configuration must be controlled carefully.

### 4.3 Separate Database per Tenant

Each tenant receives a separate database.

Advantages:

- Stronger operational and administrative separation.
- Independent backup and recovery boundaries.

Disadvantages:

- Higher infrastructure and maintenance overhead.
- More complex connection management and deployment automation.

This approach may be appropriate for tenants requiring stronger isolation, but is not selected as the default shared-database model.

## 5. Security Assumptions and Risks

### Database Roles

The application must connect through a restricted runtime role. Superusers and roles with BYPASSRLS bypass row-level security.

Table owners normally bypass RLS unless FORCE ROW LEVEL SECURITY is enabled. Migration and administrative credentials must remain separate from ordinary application credentials.

### Tenant Context

The tenant context must be derived from authenticated server-side authorization. The application must not allow an arbitrary client to select another tenant merely by supplying an identifier.

A custom PostgreSQL setting is not independently authenticated. If an attacker gains arbitrary SQL execution under the application role, they may be able to change that setting. RLS therefore does not replace SQL injection prevention, parameterized queries or trusted application-side authorization.

### Connection Pooling

Session-level tenant state can leak between requests when database connections are reused.

Transaction-local context reduces this risk, provided that every tenant operation executes inside an explicit transaction and the context is established before accessing tenant-owned tables.

Connection-pool behavior must be verified during implementation.

### Administrative Operations

Cross-tenant administrative operations must use explicitly designed and authorized workflows. They must not silently disable RLS for ordinary requests.

The implementation must also review other database operations and objects that can bypass or weaken the intended isolation boundary.

## 6. Consequences

### Benefits

- Adds a database-level isolation boundary.
- Reduces the impact of accidentally omitted tenant predicates.
- Provides a consistent policy across ordinary tenant queries.
- Supports defense-in-depth architecture.

### Trade-offs

- Introduces PostgreSQL-specific configuration and operational complexity.
- Requires disciplined role and connection management.
- Requires PostgreSQL integration tests rather than SQLite-only verification.
- Requires careful handling of migrations, privileged workflows and cross-tenant administration.

## 7. Verification Strategy

The proposed policy should be verified against a real PostgreSQL instance using a restricted runtime role.

Minimum security scenarios:

1. Tenant A can read its own records.
2. Tenant B can read its own records.
3. Tenant A cannot read Tenant B's records.
4. Tenant A cannot update or delete Tenant B's records.
5. Tenant A cannot insert or move a record into Tenant B.
6. Missing tenant context exposes no tenant-owned rows.
7. Transaction-local context does not persist into the next transaction.

These checks must verify database behavior, not merely inspect SQL strings or simulate isolation in Python.

## 8. Implementation Scope

This ADR documents a proposed future architecture. It does not:

- Migrate the existing SQLite database.
- Modify current Flask authentication or authorization.
- Introduce tenant policies into production.
- Assert that the live DBERT platform currently uses PostgreSQL.

Production adoption requires schema review, tenant ownership mapping, role configuration, migration planning and integration testing.