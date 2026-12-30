"""Unit tests for scripts/check_hardening_config.py (Refs #27)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


def _load_checker():
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "check_hardening_config.py"
    spec = importlib.util.spec_from_file_location("check_hardening_config", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checker = _load_checker()

GOOD_SECRET = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW2xY4z"
GOOD_ADMIN_PW = "StrongPassphrase!94"

COMPLIANT_ENV = (
    "FLASK_DEBUG=false\n"
    f"FLASK_SECRET_KEY={GOOD_SECRET}\n"
    f"ADMIN_PASSWORD={GOOD_ADMIN_PW}\n"
)

COMPLIANT_NGINX = r"""
server {
    listen 443 ssl http2;
    server_name portal.example.com;
    server_tokens off;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    client_max_body_size 5m;

    location ~ /\. {
        deny all;
        return 404;
    }

    location ~* \.(db|sqlite|sqlite3|db-wal|db-shm)$ {
        deny all;
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
"""


class TestHardeningConfigValidator(unittest.TestCase):
    """Test .env parsing, hardening checks, secret redaction, and CLI exit codes."""

    def test_parse_env_handles_comments_export_and_quotes(self) -> None:
        raw = (
            "# sample comment\n"
            'export FLASK_DEBUG="false"\n'
            f"FLASK_SECRET_KEY='{GOOD_SECRET}'\n"
            "NO_EQUALS_LINE\n"
        )
        parsed = checker.parse_env_content(raw)
        self.assertEqual(parsed["FLASK_DEBUG"], "false")
        self.assertEqual(parsed["FLASK_SECRET_KEY"], GOOD_SECRET)
        self.assertNotIn("NO_EQUALS_LINE", parsed)

    def test_compliant_env_passes(self) -> None:
        self.assertEqual(checker.check_env_content(COMPLIANT_ENV), [])

    def test_env_debug_states(self) -> None:
        enabled = checker.check_env_content(
            f"FLASK_DEBUG=true\nFLASK_SECRET_KEY={GOOD_SECRET}\nADMIN_PASSWORD={GOOD_ADMIN_PW}\n"
        )
        self.assertEqual([f.code for f in enabled], ["ENV_DEBUG_ENABLED"])
        self.assertEqual(enabled[0].severity, "HIGH")

        unset = checker.check_env_content(
            f"FLASK_SECRET_KEY={GOOD_SECRET}\nADMIN_PASSWORD={GOOD_ADMIN_PW}\n"
        )
        self.assertEqual([f.code for f in unset], ["ENV_DEBUG_UNSET"])
        self.assertEqual(unset[0].severity, "MEDIUM")

        ambiguous = checker.check_env_content(
            f"FLASK_DEBUG=verbose\nFLASK_SECRET_KEY={GOOD_SECRET}\nADMIN_PASSWORD={GOOD_ADMIN_PW}\n"
        )
        self.assertEqual([f.code for f in ambiguous], ["ENV_DEBUG_AMBIGUOUS"])
        self.assertEqual(ambiguous[0].severity, "MEDIUM")

    def test_env_missing_secrets_are_high(self) -> None:
        findings = checker.check_env_content("FLASK_DEBUG=false\n")
        codes = {f.code: f.severity for f in findings}
        self.assertEqual(codes.get("ENV_SECRET_KEY_MISSING"), "HIGH")
        self.assertEqual(codes.get("ENV_ADMIN_PASSWORD_MISSING"), "HIGH")

    def test_env_placeholder_and_weak_secrets_do_not_leak(self) -> None:
        placeholder_secret = "change-me-in-prod"
        placeholder_pw = "admin123"
        findings = checker.check_env_content(
            "FLASK_DEBUG=false\n"
            f"FLASK_SECRET_KEY={placeholder_secret}\n"
            f"ADMIN_PASSWORD={placeholder_pw}\n"
        )
        codes = {f.code for f in findings}
        self.assertIn("ENV_SECRET_KEY_PLACEHOLDER", codes)
        self.assertIn("ENV_ADMIN_PASSWORD_PLACEHOLDER", codes)
        rendered = " ".join(f"{f.message} {f.remediation}" for f in findings)
        self.assertNotIn(placeholder_secret, rendered)
        self.assertNotIn(placeholder_pw, rendered)

        weak_secret = "xYz123shortVal"
        weak_pw = "tinyPw99"
        weak_findings = checker.check_env_content(
            f"FLASK_DEBUG=false\nFLASK_SECRET_KEY={weak_secret}\nADMIN_PASSWORD={weak_pw}\n"
        )
        weak_codes = {f.code for f in weak_findings}
        self.assertIn("ENV_SECRET_KEY_WEAK", weak_codes)
        self.assertIn("ENV_ADMIN_PASSWORD_WEAK", weak_codes)
        weak_rendered = " ".join(f"{f.message} {f.remediation}" for f in weak_findings)
        self.assertNotIn(weak_secret, weak_rendered)
        self.assertNotIn(weak_pw, weak_rendered)

    def test_compliant_nginx_passes(self) -> None:
        self.assertEqual(checker.check_nginx_content(COMPLIANT_NGINX), [])

    def test_commented_nginx_directives_do_not_pass(self) -> None:
        commented = (
            "server {\n"
            "    # server_tokens off;\n"
            "    # ssl_protocols TLSv1.2 TLSv1.3;\n"
            "    # add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
            "    location / { proxy_pass http://127.0.0.1:8000; }\n"
            "}\n"
        )
        codes = {f.code for f in checker.check_nginx_content(commented)}
        self.assertIn("NGINX_SERVER_TOKENS_MISSING", codes)
        self.assertIn("NGINX_TLS_PROTOCOLS_MISSING", codes)
        self.assertIn("NGINX_HSTS_MISSING", codes)
        self.assertIn("NGINX_BODY_SIZE_MISSING", codes)
        self.assertIn("NGINX_DOTFILE_DENY_MISSING", codes)
        self.assertIn("NGINX_DB_DENY_MISSING", codes)

    def test_misconfigured_nginx_reports_expected_codes(self) -> None:
        bad_nginx = (
            "server {\n"
            "    server_tokens on;\n"
            "    ssl_protocols TLSv1 TLSv1.1;\n"
            "    client_max_body_size 0;\n"
            "    location / { proxy_pass http://0.0.0.0:8000; }\n"
            "}\n"
        )
        codes = {f.code for f in checker.check_nginx_content(bad_nginx)}
        expected = {
            "NGINX_SERVER_TOKENS_ON",
            "NGINX_TLS_LEGACY_PROTOCOL",
            "NGINX_TLS_NO_MODERN_PROTOCOL",
            "NGINX_HSTS_MISSING",
            "NGINX_XCTO_MISSING",
            "NGINX_XFO_MISSING",
            "NGINX_REFERRER_POLICY_MISSING",
            "NGINX_BODY_SIZE_UNLIMITED",
            "NGINX_DOTFILE_DENY_MISSING",
            "NGINX_DB_DENY_MISSING",
            "NGINX_PROXY_WILDCARD",
        }
        self.assertTrue(expected.issubset(codes))

    def test_nginx_large_body_size_flagged(self) -> None:
        large_nginx = COMPLIANT_NGINX.replace("client_max_body_size 5m;", "client_max_body_size 100m;")
        codes = {f.code for f in checker.check_nginx_content(large_nginx)}
        self.assertEqual(codes, {"NGINX_BODY_SIZE_LARGE"})

    def test_cli_pass_and_json_fail_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            good_env = tmp / "good.env"
            good_nginx = tmp / "good.conf"
            bad_env = tmp / "bad.env"
            secret_sample = "xYz123shortVal"

            good_env.write_text(COMPLIANT_ENV, encoding="utf-8")
            good_nginx.write_text(COMPLIANT_NGINX, encoding="utf-8")
            bad_env.write_text(
                f"FLASK_DEBUG=true\nFLASK_SECRET_KEY={secret_sample}\nADMIN_PASSWORD={GOOD_ADMIN_PW}\n",
                encoding="utf-8",
            )

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = checker.main(["--env", str(good_env), "--nginx", str(good_nginx)])
            self.assertEqual(code, 0)
            self.assertIn("[PASS]", out.getvalue())

            json_out = io.StringIO()
            with contextlib.redirect_stdout(json_out):
                fail_code = checker.main(["--env", str(bad_env), "--json"])
            self.assertEqual(fail_code, 1)
            raw_json = json_out.getvalue()
            self.assertNotIn(secret_sample, raw_json)
            payload = json.loads(raw_json)
            self.assertGreaterEqual(payload["summary"]["HIGH"], 2)

    def test_cli_advisory_only_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            advisory_env = Path(tmpdir) / "advisory.env"
            advisory_env.write_text(
                f"FLASK_SECRET_KEY={GOOD_SECRET}\nADMIN_PASSWORD={GOOD_ADMIN_PW}\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = checker.main(["--env", str(advisory_env)])
            self.assertEqual(code, 0)
            self.assertIn("ENV_DEBUG_UNSET", out.getvalue())

    def test_cli_usage_and_missing_file_return_two(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(checker.main([]), 2)

        missing_err = io.StringIO()
        with contextlib.redirect_stderr(missing_err):
            self.assertEqual(checker.main(["--env", "does-not-exist-12345.env"]), 2)


if __name__ == "__main__":
    unittest.main()
