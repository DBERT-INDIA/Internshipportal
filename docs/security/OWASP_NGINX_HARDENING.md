# OWASP Top 10 & Nginx/Linux Hardening Guide

Hardening baseline and deployment checklist for the `DBERT-INDIA/Internshipportal` monolithic Flask + SQLite3 application (`https://dbert.in` / `https://lms.dbert.in`).

> **Scope:** Reference documentation paired with the read-only validator `scripts/check_hardening_config.py` and `tests/test_hardening_config.py`. It does not modify application runtime files (`app.py`, `routes/`, `templates/`, or `static/`). Refs #27.

---

## 1. OWASP Top 10:2021 Remediation Mapping (Flask + SQLite3)

Controls below map directly to the portal components documented in `README.md`.

| Category | Portal Risk Area | Recommended Control & Verification |
| :--- | :--- | :--- |
| **A01:2021 – Broken Access Control** | Multi-role dashboards (Intern, Mentor, Company, Staff/Admin) & direct file/CV routes | Enforce server-side role checks on every protected route; deny direct web access to `.env`, `.git`, and `internship.db`; run Flask behind Nginx without serving repository root directly. |
| **A02:2021 – Cryptographic Failures** | Secrets (`FLASK_SECRET_KEY`, `ADMIN_PASSWORD`), session cookies, TLS in transit, legacy SHA-256 fallback | Terminate HTTPS (TLS 1.2/1.3) at Nginx with HSTS; disable `FLASK_DEBUG` in production so startup guards reject missing/weak secrets; set `Secure`, `HttpOnly`, and `SameSite=Lax` on session cookies; plan migration off legacy SHA-256 hashes toward PBKDF2. |
| **A03:2021 – Injection** | SQLite3 queries, Jinja2 templates, `xhtml2pdf` CV rendering | Use parameterized queries with `get_db()` (`?` placeholders) rather than string concatenation; keep Jinja2 autoescaping enabled; sanitize user-supplied HTML before passing to `xhtml2pdf`. |
| **A04:2021 – Insecure Design** | Application state machine, coin ledger, rate limiting | Keep state transitions validated server-side (`Apply -> Review -> Selected -> Enrolled -> Accepted`); note that shared-memory rate limiting only protects a single worker process, so enforce edge rate limiting at Nginx when running multiple workers. |
| **A05:2021 – Security Misconfiguration** | `FLASK_DEBUG=true`, verbose errors, default admin credentials, exposed headers | Set `FLASK_DEBUG=false` (or unset) in production; replace placeholder `.env.example` credentials; set `server_tokens off;` in Nginx; restrict `client_max_body_size`. |
| **A06:2021 – Vulnerable & Outdated Components** | `requirements.txt`, bundled JS (`lenis.min.js`, `gsap.min.js`, `ScrollTrigger.min.js`), OS packages | Keep Python dependencies pinned and periodically audited; apply Linux security updates and track upstream updates for `Flask`, `xhtml2pdf`, and OpenSSL/Nginx. |
| **A07:2021 – Identification & Authentication Failures** | Cookie sessions, default admin bootstrap, password hashing | Enforce strong `ADMIN_PASSWORD` before first initialization; keep aggressive session expiry and CSRF token checks active; add Nginx `limit_req` throttling on authentication endpoints. |
| **A08:2021 – Software & Data Integrity Failures** | Dependency installation, Git PR governance, backups | Install packages inside an isolated virtual environment; avoid committing `.env`, `.venv/`, or database dumps; verify backups with SHA-256 checksums before restore drills. |
| **A09:2021 – Security Logging & Monitoring Failures** | Auth failures, admin actions, startup guard rejections, email transports (SMTP/SES/cPanel) | Log failed logins, role changes, and HTTP 4xx/5xx spikes in structured Nginx/app logs without logging passwords, `FLASK_SECRET_KEY`, session cookies, or Gemini BYOK keys. |
| **A10:2021 – Server-Side Request Forgery (SSRF)** | External fetches, Gemini BYOK calls, `xhtml2pdf` resource resolution | Disable arbitrary remote URL fetching during PDF rendering (restrict external resource callbacks in `xhtml2pdf`); allowlist outbound API hosts where applicable. |

---

## 2. Nginx Reverse-Proxy Hardening Baseline

Nginx should sit in front of a production WSGI server (not Flask's built-in development server). Preserve Flask's dynamic **nonce-based Content Security Policy (CSP)** instead of overwriting it with a conflicting static CSP header in Nginx.

```nginx
# Rate limit zone (place inside http { } block)
limit_req_zone $binary_remote_addr zone=portal_auth:10m rate=10r/m;

server {
    listen 443 ssl http2;
    server_name portal.example.com;

    # Hide Nginx version
    server_tokens off;

    # TLS configuration
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_certificate     /etc/letsencrypt/live/[portal.example.com/fullchain.pem](https://portal.example.com/fullchain.pem);
    ssl_certificate_key /etc/letsencrypt/live/[portal.example.com/privkey.pem](https://portal.example.com/privkey.pem);

    # Security headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # Request size limit (tune if larger file uploads are required)
    client_max_body_size 5m;

    # Block dotfiles (.env, .git, etc.) and SQLite database artifacts
    location ~ /\. {
        deny all;
        return 404;
    }

    location ~* \.(db|sqlite|sqlite3|db-wal|db-shm)$ {
        deny all;
        return 404;
    }

    # Proxy requests to local WSGI app bound to loopback
    location / {
        proxy_pass [http://127.0.0.1:8000](http://127.0.0.1:8000);
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## 3. Linux Host & SQLite File Hardening Checklist

- **Dedicated service user:** Run the app under a non-root user (e.g., `dbert`) with no interactive login shell (`/usr/sbin/nologin`).
- **Loopback binding:** Bind the WSGI server to `127.0.0.1:8000`, never `0.0.0.0`, when fronted by Nginx.
- **File permissions:**
  - `.env`: `chmod 600 .env` (owned by the service user)
  - `internship.db`, `internship.db-wal`, `internship.db-shm`: `chmod 600` inside a `chmod 750` data directory (SQLite WAL mode requires write access to the directory for `-wal`/`-shm` creation).
- **Firewall:** Allow only required ports (e.g., `22/tcp` restricted by IP if feasible, `80/tcp`, and `443/tcp`); block direct inbound access to port `5000`/`8000`.
- **SSH hardening:** Set `PermitRootLogin no` and `PasswordAuthentication no` after verifying SSH key login.
- **SQLite backups:** Use SQLite's online backup API (`sqlite3 internship.db ".backup 'backup.db'"`) rather than raw `cp` while WAL writes are active, and store encrypted off-host copies.
- **OS patching:** Enable unattended security upgrades for OS packages and monitor service restarts.

---

## 4. Automated Pre-Flight Check

Run the zero-dependency Python 3 validator before deployment (without exposing secret values in output):

```bash
python scripts/check_hardening_config.py --env path/to/.env --nginx path/to/nginx.conf
```

Run the unit tests:

```bash
python -m unittest tests/test_hardening_config.py -v
```

> **Note:** On `FLASK_DEBUG`, production deployments should explicitly set `FLASK_DEBUG=false` (or `0`) and confirm strong unique values for `FLASK_SECRET_KEY` and `ADMIN_PASSWORD`. Never commit a real `.env` file or production Nginx credentials to Git.
