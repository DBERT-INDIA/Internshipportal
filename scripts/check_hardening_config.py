#!/usr/bin/env python3
"""Read-only hardening validator for Flask .env and Nginx configs.

Zero-dependency Python 3 stdlib CLI tool supporting DBERT-INDIA/Internshipportal
deployment pre-flight checks without printing secret values. Refs #27.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Iterable

TRUTHY_VALUES = {"1", "true", "yes", "on"}
FALSY_VALUES = {"0", "false", "no", "off"}

EXACT_PLACEHOLDER_SECRETS = {
    "admin",
    "admin123",
    "password",
    "password123",
    "default",
    "root",
    "secret",
    "123456",
    "12345678",
    "changeme",
    "change-me",
    "change_me",
    "your-secret-key",
    "your_secret_key",
    "dev-secret-key",
    "secret-key",
}

PLACEHOLDER_SUBSTRINGS = (
    "change-me",
    "changeme",
    "change_me",
    "replace-me",
    "replace_me",
    "your-secret",
    "your_secret",
    "your-password",
    "your_password",
    "placeholder",
    "example-secret",
    "dev-secret",
    "test-secret",
    "supersecret",
    "insecure",
    "<secret",
    "<password",
    "todo",
)

LEGACY_TLS_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}
MODERN_TLS_PROTOCOLS = {"tlsv1.2", "tlsv1.3"}
MAX_RECOMMENDED_BODY_BYTES = 50 * 1024 * 1024
MIN_SECRET_KEY_LENGTH = 32
MIN_ADMIN_PASSWORD_LENGTH = 12


@dataclass(frozen=True)
class Finding:
    """Represents a single configuration hardening finding."""

    code: str
    severity: str
    target: str
    message: str
    remediation: str


def parse_env_content(content: str) -> dict[str, str]:
    """Parse key=value pairs from .env content without executing shell syntax."""
    values: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in EXACT_PLACEHOLDER_SECRETS:
        return True
    return any(marker in normalized for marker in PLACEHOLDER_SUBSTRINGS)


def check_env_content(content: str, target: str = ".env") -> list[Finding]:
    """Validate production-readiness flags in .env text without echoing values."""
    env = parse_env_content(content)
    findings: list[Finding] = []

    debug_val = env.get("FLASK_DEBUG")
    if debug_val is None or debug_val == "":
        findings.append(
            Finding(
                code="ENV_DEBUG_UNSET",
                severity="MEDIUM",
                target=target,
                message="FLASK_DEBUG is not explicitly set.",
                remediation="Explicitly set FLASK_DEBUG=false in production.",
            )
        )
    elif debug_val.strip().lower() in TRUTHY_VALUES:
        findings.append(
            Finding(
                code="ENV_DEBUG_ENABLED",
                severity="HIGH",
                target=target,
                message="FLASK_DEBUG is enabled for a target environment.",
                remediation="Set FLASK_DEBUG=false (or 0) before production deployment.",
            )
        )
    elif debug_val.strip().lower() not in FALSY_VALUES:
        findings.append(
            Finding(
                code="ENV_DEBUG_AMBIGUOUS",
                severity="MEDIUM",
                target=target,
                message="FLASK_DEBUG has a non-boolean value.",
                remediation="Use an explicit boolean value (FLASK_DEBUG=false).",
            )
        )

    secret_key = env.get("FLASK_SECRET_KEY", "").strip()
    if not secret_key:
        findings.append(
            Finding(
                code="ENV_SECRET_KEY_MISSING",
                severity="HIGH",
                target=target,
                message="FLASK_SECRET_KEY is missing or empty.",
                remediation="Generate a random 32+ character FLASK_SECRET_KEY.",
            )
        )
    elif _is_placeholder(secret_key):
        findings.append(
            Finding(
                code="ENV_SECRET_KEY_PLACEHOLDER",
                severity="HIGH",
                target=target,
                message="FLASK_SECRET_KEY appears to use a placeholder value.",
                remediation="Replace FLASK_SECRET_KEY with a cryptographically random value.",
            )
        )
    elif len(secret_key) < MIN_SECRET_KEY_LENGTH:
        findings.append(
            Finding(
                code="ENV_SECRET_KEY_WEAK",
                severity="HIGH",
                target=target,
                message=f"FLASK_SECRET_KEY is shorter than {MIN_SECRET_KEY_LENGTH} characters.",
                remediation="Use at least 32 random characters for FLASK_SECRET_KEY.",
            )
        )

    admin_password = env.get("ADMIN_PASSWORD", "").strip()
    if not admin_password:
        findings.append(
            Finding(
                code="ENV_ADMIN_PASSWORD_MISSING",
                severity="HIGH",
                target=target,
                message="ADMIN_PASSWORD is missing or empty.",
                remediation="Set a unique strong ADMIN_PASSWORD before database init.",
            )
        )
    elif _is_placeholder(admin_password):
        findings.append(
            Finding(
                code="ENV_ADMIN_PASSWORD_PLACEHOLDER",
                severity="HIGH",
                target=target,
                message="ADMIN_PASSWORD appears to use a default or placeholder value.",
                remediation="Replace ADMIN_PASSWORD with a unique strong passphrase.",
            )
        )
    elif len(admin_password) < MIN_ADMIN_PASSWORD_LENGTH:
        findings.append(
            Finding(
                code="ENV_ADMIN_PASSWORD_WEAK",
                severity="HIGH",
                target=target,
                message=f"ADMIN_PASSWORD is shorter than {MIN_ADMIN_PASSWORD_LENGTH} characters.",
                remediation="Use a password of at least 12 characters.",
            )
        )

    return findings


def _strip_nginx_comments(content: str) -> str:
    cleaned_lines: list[str] = []
    for line in content.splitlines():
        if line.lstrip().startswith("#"):
            continue
        cleaned_lines.append(re.sub(r"\s+#.*$", "", line))
    return "\n".join(cleaned_lines)


def check_nginx_content(content: str, target: str = "nginx.conf") -> list[Finding]:
    """Validate common Nginx reverse-proxy hardening directives."""
    stripped = _strip_nginx_comments(content)
    findings: list[Finding] = []

    if re.search(r"\bserver_tokens\s+on\s*;", stripped, re.IGNORECASE):
        findings.append(
            Finding(
                code="NGINX_SERVER_TOKENS_ON",
                severity="HIGH",
                target=target,
                message="Nginx version disclosure is enabled (server_tokens on).",
                remediation="Set 'server_tokens off;' in your server or http block.",
            )
        )
    elif not re.search(r"\bserver_tokens\s+off\s*;", stripped, re.IGNORECASE):
        findings.append(
            Finding(
                code="NGINX_SERVER_TOKENS_MISSING",
                severity="MEDIUM",
                target=target,
                message="Directive 'server_tokens off;' was not found.",
                remediation="Add 'server_tokens off;' to suppress server version headers.",
            )
        )

    tls_matches = re.findall(r"\bssl_protocols\s+([^;]+);", stripped, re.IGNORECASE)
    if not tls_matches:
        findings.append(
            Finding(
                code="NGINX_TLS_PROTOCOLS_MISSING",
                severity="HIGH",
                target=target,
                message="No explicit ssl_protocols directive was found.",
                remediation="Restrict TLS with 'ssl_protocols TLSv1.2 TLSv1.3;'.",
            )
        )
    else:
        tokens = {
            token.lower()
            for directive in tls_matches
            for token in directive.split()
        }
        legacy_found = sorted(tokens & LEGACY_TLS_PROTOCOLS)
        if legacy_found:
            findings.append(
                Finding(
                    code="NGINX_TLS_LEGACY_PROTOCOL",
                    severity="HIGH",
                    target=target,
                    message=f"Deprecated TLS/SSL protocol(s) enabled: {', '.join(legacy_found)}.",
                    remediation="Remove legacy protocols and keep only TLSv1.2 TLSv1.3.",
                )
            )
        if not (tokens & MODERN_TLS_PROTOCOLS):
            findings.append(
                Finding(
                    code="NGINX_TLS_NO_MODERN_PROTOCOL",
                    severity="HIGH",
                    target=target,
                    message="Neither TLSv1.2 nor TLSv1.3 is enabled.",
                    remediation="Enable 'ssl_protocols TLSv1.2 TLSv1.3;'.",
                )
            )

    if not re.search(r"\badd_header\s+Strict-Transport-Security\b", stripped, re.IGNORECASE):
        findings.append(
            Finding(
                code="NGINX_HSTS_MISSING",
                severity="HIGH",
                target=target,
                message="Strict-Transport-Security (HSTS) header is missing.",
                remediation=(
                    "Add 'add_header Strict-Transport-Security "
                    "\"max-age=31536000; includeSubDomains\" always;'."
                ),
            )
        )

    if not re.search(
        r"\badd_header\s+X-Content-Type-Options\s+[\"']?nosniff[\"']?\b",
        stripped,
        re.IGNORECASE,
    ):
        findings.append(
            Finding(
                code="NGINX_XCTO_MISSING",
                severity="MEDIUM",
                target=target,
                message="X-Content-Type-Options nosniff header is missing.",
                remediation="Add 'add_header X-Content-Type-Options \"nosniff\" always;'.",
            )
        )

    if not re.search(
        r"\badd_header\s+X-Frame-Options\s+[\"']?(?:DENY|SAMEORIGIN)[\"']?\b",
        stripped,
        re.IGNORECASE,
    ):
        findings.append(
            Finding(
                code="NGINX_XFO_MISSING",
                severity="MEDIUM",
                target=target,
                message="X-Frame-Options (DENY or SAMEORIGIN) header is missing.",
                remediation="Add 'add_header X-Frame-Options \"DENY\" always;'.",
            )
        )

    if not re.search(r"\badd_header\s+Referrer-Policy\b", stripped, re.IGNORECASE):
        findings.append(
            Finding(
                code="NGINX_REFERRER_POLICY_MISSING",
                severity="LOW",
                target=target,
                message="Referrer-Policy header is missing.",
                remediation=(
                    "Add 'add_header Referrer-Policy "
                    "\"strict-origin-when-cross-origin\" always;'."
                ),
            )
        )

    body_match = re.search(r"\bclient_max_body_size\s+([0-9]+)([kmgKMG]?)\s*;", stripped)
    if not body_match:
        findings.append(
            Finding(
                code="NGINX_BODY_SIZE_MISSING",
                severity="MEDIUM",
                target=target,
                message="Directive 'client_max_body_size' is not explicitly configured.",
                remediation="Set a bounded limit such as 'client_max_body_size 5m;'.",
            )
        )
    else:
        num = int(body_match.group(1))
        unit = body_match.group(2).lower()
        multiplier = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]
        size_bytes = num * multiplier
        if size_bytes == 0:
            findings.append(
                Finding(
                    code="NGINX_BODY_SIZE_UNLIMITED",
                    severity="MEDIUM",
                    target=target,
                    message="client_max_body_size is set to 0 (unlimited).",
                    remediation="Set an explicit upload limit such as 'client_max_body_size 5m;'.",
                )
            )
        elif size_bytes > MAX_RECOMMENDED_BODY_BYTES:
            findings.append(
                Finding(
                    code="NGINX_BODY_SIZE_LARGE",
                    severity="MEDIUM",
                    target=target,
                    message="client_max_body_size exceeds the 50m baseline recommendation.",
                    remediation="Lower client_max_body_size unless large uploads are required.",
                )
            )

    if not re.search(
        r"location\s+~\*?\s+[^\{]*/\\\.[^\{]*\{[^}]*\bdeny\s+all\s*;",
        stripped,
        re.IGNORECASE | re.DOTALL,
    ):
        findings.append(
            Finding(
                code="NGINX_DOTFILE_DENY_MISSING",
                severity="HIGH",
                target=target,
                message="No deny-all rule for hidden dotfiles (e.g., .env, .git) was found.",
                remediation="Add 'location ~ /\\. { deny all; return 404; }'.",
            )
        )

    if not re.search(
        r"location\s+~\*?\s+[^\{]*(?:db|sqlite|sqlite3)[^\{]*\{[^}]*\bdeny\s+all\s*;",
        stripped,
        re.IGNORECASE | re.DOTALL,
    ):
        findings.append(
            Finding(
                code="NGINX_DB_DENY_MISSING",
                severity="MEDIUM",
                target=target,
                message="No deny-all rule for SQLite database artifacts was found.",
                remediation=(
                    "Add 'location ~* \\.(db|sqlite|sqlite3|db-wal|db-shm)$ "
                    "{ deny all; return 404; }'."
                ),
            )
        )

    if re.search(r"\bproxy_pass\s+https?://0\.0\.0\.0\b", stripped, re.IGNORECASE):
        findings.append(
            Finding(
                code="NGINX_PROXY_WILDCARD",
                severity="MEDIUM",
                target=target,
                message="proxy_pass targets wildcard address 0.0.0.0.",
                remediation="Bind the upstream WSGI app to loopback and proxy to 127.0.0.1.",
            )
        )

    return findings


def _summarize(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


def _format_text(findings: list[Finding]) -> str:
    if not findings:
        return "[PASS] No hardening findings detected.\nSummary: 0 HIGH, 0 MEDIUM, 0 LOW"
    lines = [
        f"[{item.severity}] {item.code} ({item.target}): {item.message} "
        f"| Remediation: {item.remediation}"
        for item in findings
    ]
    counts = _summarize(findings)
    lines.append(
        f"Summary: {counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate Flask .env flags and Nginx reverse-proxy configs "
            "against the DBERT hardening baseline (read-only; never prints secrets)."
        )
    )
    parser.add_argument("--env", dest="env_path", type=Path, help="Path to a .env file to check.")
    parser.add_argument(
        "--nginx",
        dest="nginx_path",
        type=Path,
        help="Path to an Nginx server config file to check.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings as structured JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns 0 (pass/advisory), 1 (HIGH finding), or 2 (usage/IO error)."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.env_path is None and args.nginx_path is None:
        parser.print_usage(sys.stderr)
        print("Error: specify at least one of --env or --nginx.", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    if args.env_path is not None:
        if not args.env_path.is_file():
            print(f"Error: .env file not found: {args.env_path}", file=sys.stderr)
            return 2
        findings.extend(
            check_env_content(
                args.env_path.read_text(encoding="utf-8"),
                target=str(args.env_path),
            )
        )

    if args.nginx_path is not None:
        if not args.nginx_path.is_file():
            print(f"Error: Nginx config file not found: {args.nginx_path}", file=sys.stderr)
            return 2
        findings.extend(
            check_nginx_content(
                args.nginx_path.read_text(encoding="utf-8"),
                target=str(args.nginx_path),
            )
        )

    if args.json:
        payload = {
            "summary": _summarize(findings),
            "findings": [asdict(item) for item in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(_format_text(findings))

    return 1 if any(item.severity == "HIGH" for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
