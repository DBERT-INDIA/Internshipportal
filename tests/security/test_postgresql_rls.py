
import os
import uuid

import psycopg
import pytest
from psycopg import sql


@pytest.fixture(scope="session")
def database_objects():
    """Create isolated PostgreSQL objects for real RLS verification."""

    database_url = os.environ.get("DBERT_RLS_TEST_DSN")

    if not database_url:
        pytest.fail("Set DBERT_RLS_TEST_DSN to the dedicated test database.")

    suffix = uuid.uuid4().hex[:12]
    schema_name = f"rls_test_{suffix}"
    role_name = f"rls_runtime_{suffix}"

    with psycopg.connect(database_url, autocommit=True) as admin:
        admin.execute(
            sql.SQL("CREATE SCHEMA {}").format(
                sql.Identifier(schema_name)
            )
        )

        try:
            admin.execute(
                sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOBYPASSRLS").format(
                    sql.Identifier(role_name)
                )
            )

            admin.execute(
                sql.SQL("""
                    CREATE TABLE {}.tenant_records (
                        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        payload TEXT NOT NULL
                    )
                """).format(sql.Identifier(schema_name))
            )

            admin.execute(
                sql.SQL("""
                    INSERT INTO {}.tenant_records (tenant_id, payload)
                    VALUES ('tenant-a', 'A record'),
                           ('tenant-b', 'B record')
                """).format(sql.Identifier(schema_name))
            )

            admin.execute(
                sql.SQL("""
                    ALTER TABLE {}.tenant_records
                    ENABLE ROW LEVEL SECURITY
                """).format(sql.Identifier(schema_name))
            )

            admin.execute(
                sql.SQL("""
                    ALTER TABLE {}.tenant_records
                    FORCE ROW LEVEL SECURITY
                """).format(sql.Identifier(schema_name))
            )

            admin.execute(
                sql.SQL("""
                    CREATE POLICY tenant_isolation
                    ON {}.tenant_records
                    FOR ALL
                    USING (
                        tenant_id = NULLIF(
                            current_setting(
                                'app.current_tenant', true
                            ),
                            ''
                        )
                    )
                    WITH CHECK (
                        tenant_id = NULLIF(
                            current_setting(
                                'app.current_tenant', true
                            ),
                            ''
                        )
                    )
                """).format(sql.Identifier(schema_name))
            )

            admin.execute(
                sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                    sql.Identifier(schema_name),
                    sql.Identifier(role_name),
                )
            )

            admin.execute(
                sql.SQL("""
                    GRANT SELECT, INSERT, UPDATE, DELETE
                    ON {}.tenant_records TO {}
                """).format(
                    sql.Identifier(schema_name),
                    sql.Identifier(role_name),
                )
            )

            admin.execute(
                sql.SQL("""
                    GRANT USAGE, SELECT
                    ON SEQUENCE {}.tenant_records_id_seq TO {}
                """).format(
                    sql.Identifier(schema_name),
                    sql.Identifier(role_name),
                )
            )

            yield database_url, schema_name, role_name

        finally:
            admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(schema_name)
                )
            )

            admin.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(
                    sql.Identifier(role_name)
                )
            )


@pytest.fixture
def runtime(database_objects):
    """Execute assertions using a restricted effective database role."""

    database_url, schema_name, role_name = database_objects

    with psycopg.connect(database_url, autocommit=True) as conn:
        conn.execute(
            sql.SQL("SET ROLE {}").format(
                sql.Identifier(role_name)
            )
        )

        conn.execute(
            "SELECT set_config('search_path', %s, false)",
            (schema_name,),
        )

        yield conn


def set_tenant(conn, tenant):
    """Set tenant context only for the current transaction."""

    conn.execute(
        "SELECT set_config('app.current_tenant', %s, true)",
        (tenant,),
    )


@pytest.mark.parametrize(
    ("tenant", "expected"),
    [
        ("tenant-a", [("tenant-a", "A record")]),
        ("tenant-b", [("tenant-b", "B record")]),
    ],
)
def test_tenant_reads_only_own_records(runtime, tenant, expected):
    with runtime.transaction():
        set_tenant(runtime, tenant)

        rows = runtime.execute(
            """
            SELECT tenant_id, payload
            FROM tenant_records
            ORDER BY tenant_id
            """
        ).fetchall()

        assert rows == expected


def test_cross_tenant_read_is_denied(runtime):
    with runtime.transaction():
        set_tenant(runtime, "tenant-a")

        rows = runtime.execute(
            """
            SELECT payload
            FROM tenant_records
            WHERE tenant_id = 'tenant-b'
            """
        ).fetchall()

        assert rows == []


@pytest.mark.parametrize(
    "operation",
    [
        """
        UPDATE tenant_records
        SET payload = 'unauthorized'
        WHERE tenant_id = 'tenant-b'
        """,
        """
        DELETE FROM tenant_records
        WHERE tenant_id = 'tenant-b'
        """,
    ],
)
def test_cross_tenant_update_and_delete_are_denied(
    runtime, operation
):
    with runtime.transaction():
        set_tenant(runtime, "tenant-a")

        result = runtime.execute(operation)

        assert result.rowcount == 0


def test_cross_tenant_insert_is_rejected(runtime):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with runtime.transaction():
            set_tenant(runtime, "tenant-a")

            runtime.execute(
                """
                INSERT INTO tenant_records (tenant_id, payload)
                VALUES ('tenant-b', 'unauthorized')
                """
            )


def test_cross_tenant_ownership_change_is_rejected(runtime):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with runtime.transaction():
            set_tenant(runtime, "tenant-a")

            runtime.execute(
                """
                UPDATE tenant_records
                SET tenant_id = 'tenant-b'
                WHERE tenant_id = 'tenant-a'
                """
            )


def test_missing_tenant_context_denies_access(runtime):
    with runtime.transaction():
        rows = runtime.execute(
            "SELECT tenant_id FROM tenant_records"
        ).fetchall()

        assert rows == []

        result = runtime.execute(
            """
            UPDATE tenant_records
            SET payload = 'unauthorized'
            """
        )

        assert result.rowcount == 0

        result = runtime.execute(
            "DELETE FROM tenant_records"
        )

        assert result.rowcount == 0


def test_transaction_local_context_does_not_leak(runtime):
    with runtime.transaction():
        set_tenant(runtime, "tenant-a")

        rows = runtime.execute(
            "SELECT tenant_id FROM tenant_records"
        ).fetchall()

        assert rows == [("tenant-a",)]

    with runtime.transaction():
        rows = runtime.execute(
            "SELECT tenant_id FROM tenant_records"
        ).fetchall()

        assert rows == []


def test_runtime_role_is_restricted(runtime):
    row = runtime.execute(
        """
        SELECT rolsuper, rolbypassrls
        FROM pg_roles
        WHERE rolname = current_user
        """
    ).fetchone()

    assert row == (False, False)
