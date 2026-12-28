-- PostgreSQL Row-Level Security (RLS) Policy Reference
-- Scope: Multi-tenant SaaS workspace isolation (fail-closed)
-- Target: PostgreSQL 13+ (uses built-in gen_random_uuid())

-- 1. Dedicated least-privilege application role (never superuser or BYPASSRLS)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_tenant_user') THEN
        CREATE ROLE app_tenant_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- 2. Example multi-tenant table
CREATE TABLE IF NOT EXISTS workspace_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    title TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_workspace_records_tenant_id
    ON workspace_records (tenant_id, id);

-- 3. Fail-closed tenant helper: returns NULL when context is unset or blank
CREATE OR REPLACE FUNCTION current_tenant_uuid()
RETURNS UUID
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$;

-- 4. Enable and force RLS so even the table owner cannot bypass policies
ALTER TABLE workspace_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_records FORCE ROW LEVEL SECURITY;

-- 5. Idempotent policy recreation
DROP POLICY IF EXISTS workspace_records_select_isolation ON workspace_records;
DROP POLICY IF EXISTS workspace_records_insert_isolation ON workspace_records;
DROP POLICY IF EXISTS workspace_records_update_isolation ON workspace_records;
DROP POLICY IF EXISTS workspace_records_delete_isolation ON workspace_records;

CREATE POLICY workspace_records_select_isolation
    ON workspace_records
    FOR SELECT
    TO app_tenant_user
    USING (tenant_id = current_tenant_uuid());

CREATE POLICY workspace_records_insert_isolation
    ON workspace_records
    FOR INSERT
    TO app_tenant_user
    WITH CHECK (tenant_id = current_tenant_uuid());

CREATE POLICY workspace_records_update_isolation
    ON workspace_records
    FOR UPDATE
    TO app_tenant_user
    USING (tenant_id = current_tenant_uuid())
    WITH CHECK (tenant_id = current_tenant_uuid());

CREATE POLICY workspace_records_delete_isolation
    ON workspace_records
    FOR DELETE
    TO app_tenant_user
    USING (tenant_id = current_tenant_uuid());

-- 6. Least-privilege table grants
REVOKE ALL ON workspace_records FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_records TO app_tenant_user;

-- 7. Transaction-scoped usage example (safe with connection pooling)
-- BEGIN;
-- SELECT set_config('app.current_tenant_id', '11111111-1111-4111-8111-111111111111', true);
-- SELECT id, title FROM workspace_records;
-- COMMIT;