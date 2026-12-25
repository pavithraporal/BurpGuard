# BurpGuard Threat Model (`v1.0.0-rc.1`)

## Assets & Trust Boundaries
- **Assets:** `config/backend.token` (`0600`), `backend/data/burpguard.db` (`0600`), `backend/data/detection_settings.json` (`0600`), Burp Suite traffic metadata.
- **Trust Boundary:** Local loopback (`127.0.0.1:5000`) between Burp Suite extension and Flask backend. No external network listeners; no remote Git remotes.

## Mitigated Threats
| Threat | Control |
|---|---|
| Unauthorized API access | Constant-time `hmac.compare_digest` check on all `/api` and `/api/*` routes (`401`). |
| Scope creep / unintended data capture | `TrafficHandler` & `validator.py` enforce exact `POST /login` + `[a-zA-Z0-9-]+\.web-security-academy\.net`; no bodies, headers, cookies, or credentials stored/logged. |
| SQL injection & HTTP Parameter Pollution | Parameterized SQL; exact query allowlists; duplicate parameter rejection (`400`); strict UTC/int/regex bounds. |
| DoS / unbounded memory | `16 KiB` request cap (`413`); bounded response reads (`16 KiB` events, `256 KiB` alerts/analytics); JSON max depth `16`; `Semaphore` concurrency caps (`32` events, `2` alerts, `4` aux); `max_buckets=24`. |
| Spreadsheet formula injection (CSV) | `CsvExporter` prefixes `'`, neutralizes `=`, `+`, `-`, `@`, `\t`, `\r` (including leading whitespace), and RFC 4180 quotes. |
| Concurrent duplicate alerts | `BEGIN IMMEDIATE` + `PRAGMA busy_timeout=5000` + symmetric `< cooldown` exclusion. |
| Proxy hijacking / redirects | Java `NO_PROXY` + `Redirect.NEVER`; Python `health_check.sh` uses `ProxyHandler({})`. |
| Browser/MIME confusion | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`; JSON error handlers (`400`/`401`/`404`/`405`/`413`/`500`). |

## Residual Risks (Out of Scope for v1.0.0-rc.1)
- Local loopback uses unencrypted HTTP and Werkzeug's dev server (do not bind to non-loopback interfaces).
- Any local process running as the same OS user (`kali`) can read `0600` token/DB files.
- SQLite uses rollback journal mode (`busy_timeout=5000`); WAL mode and epoch-indexed columns deferred pending explicit DB migration approval.
- Failure detection matches case-insensitive `"Invalid username"` only.
