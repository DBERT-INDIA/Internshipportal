"""Static policy and tenant-context sanity checks for PostgreSQL RLS reference."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple
import unittest
from uuid import UUID

REPO_ROOT = Path(__file__).resolve().parents[2]
RLS_SQL_PATH = REPO_ROOT / "docs" / "security" / "postgresql_rls_policies.sql"


def validate_tenant_id(raw_tenant_id: Optional[str]) -> str:
    """Validate and normalize a tenant UUID before binding transaction context."""
    if not raw_tenant_id or not isinstance(raw_tenant_id, str):
        raise ValueError("Missing tenant_id in request context.")
    try:
        return str(UUID(raw_tenant_id.strip()))
    except ValueError as exc:
        raise ValueError("Invalid tenant_id format; expected UUID.") from exc


def build_tenant_context_query(
    raw_tenant_id: Optional[str],
) -> Tuple[str, Tuple[str]]:
    """Return a parameterized transaction-local set_config query for PostgreSQL."""
    tenant_uuid = validate_tenant_id(raw_tenant_id)
    sql = "SELECT set_config('app.current_tenant_id', %s, true);"
    return sql, (tenant_uuid,)


def filter_rows_rls(
    rows: List[Dict[str, str]], active_tenant_id: Optional[str]
) -> List[Dict[str, str]]:
    """Reference fail-closed row filter matching tenant_id = current_tenant_uuid()."""
    if not active_tenant_id:
        return []
    normalized = validate_tenant_id(active_tenant_id)
    return [row for row in rows if row.get("tenant_id") == normalized]


def strip_sql_comments(sql_text: str) -> str:
    """Remove single-line SQL comments before policy keyword inspection."""
    return "\n".join(
        line for line in sql_text.splitlines() if not line.lstrip().startswith("--")
    )


class TestPostgreSQLRLSPolicyReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_sql = RLS_SQL_PATH.read_text(encoding="utf-8")
        cls.sql = strip_sql_comments(cls.raw_sql)

    def test_rls_enabled_and_forced(self) -> None:
        self.assertRegex(
            self.sql, re.compile(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
        )
        self.assertRegex(
            self.sql, re.compile(r"FORCE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
        )

    def test_least_privilege_role_blocks_bypass(self) -> None:
        self.assertRegex(self.sql, re.compile(r"\bNOSUPERUSER\b", re.IGNORECASE))
        self.assertRegex(self.sql, re.compile(r"\bNOBYPASSRLS\b", re.IGNORECASE))
        self.assertNotRegex(self.sql, re.compile(r"\bBYPASSRLS\b", re.IGNORECASE))

    def test_fail_closed_current_setting_helper(self) -> None:
        self.assertRegex(
            self.sql,
            re.compile(
                r"NULLIF\s*\(\s*current_setting\s*\(\s*'app\.current_tenant_id'\s*,\s*true\s*\)\s*,\s*''\s*\)",
                re.IGNORECASE,
            ),
        )

    def test_all_crud_policies_present_with_expected_clauses(self) -> None:
        statements = re.findall(
            r"CREATE\s+POLICY\s+.*?;",
            self.sql,
            flags=re.IGNORECASE | re.DOTALL,
        )
        by_op: Dict[str, str] = {}
        for stmt in statements:
            match = re.search(
                r"\bFOR\s+(SELECT|INSERT|UPDATE|DELETE)\b",
                stmt,
                flags=re.IGNORECASE,
            )
            if match:
                by_op[match.group(1).upper()] = stmt

        self.assertEqual(set(by_op.keys()), {"SELECT", "INSERT", "UPDATE", "DELETE"})
        self.assertRegex(by_op["SELECT"], re.compile(r"\bUSING\s*\(", re.IGNORECASE))
        self.assertRegex(
            by_op["INSERT"], re.compile(r"\bWITH\s+CHECK\s*\(", re.IGNORECASE)
        )
        self.assertRegex(by_op["UPDATE"], re.compile(r"\bUSING\s*\(", re.IGNORECASE))
        self.assertRegex(
            by_op["UPDATE"], re.compile(r"\bWITH\s+CHECK\s*\(", re.IGNORECASE)
        )
        self.assertRegex(by_op["DELETE"], re.compile(r"\bUSING\s*\(", re.IGNORECASE))

    def test_no_permissive_true_policy_or_hardcoded_password(self) -> None:
        self.assertNotRegex(
            self.sql, re.compile(r"\bUSING\s*\(\s*true\s*\)", re.IGNORECASE)
        )
        self.assertNotRegex(
            self.sql, re.compile(r"\bWITH\s+CHECK\s*\(\s*true\s*\)", re.IGNORECASE)
        )
        self.assertNotRegex(
            self.sql, re.compile(r"\bPASSWORD\s+'[^']+'", re.IGNORECASE)
        )

    def test_public_privileges_revoked(self) -> None:
        self.assertRegex(
            self.sql,
            re.compile(r"REVOKE\s+ALL\s+ON\s+\w+\s+FROM\s+PUBLIC", re.IGNORECASE),
        )


class TestTenantContextMiddlewareConcepts(unittest.TestCase):
    TENANT_A = "11111111-1111-4111-8111-111111111111"
    TENANT_B = "22222222-2222-4222-8222-222222222222"

    def test_build_query_uses_parameterized_local_set_config(self) -> None:
        query, params = build_tenant_context_query(self.TENANT_A.upper())
        self.assertEqual(query, "SELECT set_config('app.current_tenant_id', %s, true);")
        self.assertEqual(params, (self.TENANT_A,))

    def test_rejects_missing_or_malformed_tenant_ids(self) -> None:
        bad_values = [None, "", "   ", "tenant-1", "'; DROP TABLE users; --"]
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    build_tenant_context_query(bad)

    def test_fail_closed_cross_tenant_isolation(self) -> None:
        rows = [
            {"id": "r1", "tenant_id": self.TENANT_A, "title": "Alpha"},
            {"id": "r2", "tenant_id": self.TENANT_B, "title": "Beta"},
        ]
        self.assertEqual(filter_rows_rls(rows, None), [])
        self.assertEqual(filter_rows_rls(rows, ""), [])
        self.assertEqual(
            [r["id"] for r in filter_rows_rls(rows, self.TENANT_A)], ["r1"]
        )
        self.assertEqual(
            [r["id"] for r in filter_rows_rls(rows, self.TENANT_B)], ["r2"]
        )


if __name__ == "__main__":
    unittest.main()