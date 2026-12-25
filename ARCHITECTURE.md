# BurpGuard Architecture

## Overview

```text
Burp Suite (Java 21 / Montoya API 2026.7)
  ├── TrafficHandler (passive HttpHandler, lab-scope filtered)
  │     └── AuthEvent → BackendClient (Semaphore 32, 16 KiB bounded response)
  └── DashboardPanel (EDT-safe Swing, metrics, tables, timeline, CSV export, settings)
        └── BackendClient (Semaphore 2/4, 256 KiB bounded responses, NO_PROXY, Redirect.NEVER)
                    │
                    │  http://127.0.0.1:5000 (X-BurpGuard-Token)
                    ▼
Flask Backend (Python 3.13 / Flask 3.1.3 / Werkzeug)
  ├── @before_request: constant-time token auth on /api and /api/*
  ├── @after_request: nosniff, DENY, Cache-Control: no-store
  ├── /health (GET, unauthenticated)
  ├── /api/events (POST ingest, GET paginated history)
  ├── /api/alerts (GET paginated + host/severity/type/time-range filters)
  ├── /api/analytics (GET totals, hosts, severity counts, <=24 buckets)
  ├── /api/settings (GET/PUT validated local detection settings)
  ├── validator.py (exact schema, UTC Z, *.web-security-academy.net)
  ├── detector.py (rolling window failure counter)
  └── storage.py / alert_storage.py (SQLite, busy_timeout=5000, closing())
        ├── backend/data/burpguard.db (0600, in 0700 dir)
        └── backend/data/detection_settings.json (0600, atomic os.replace)
```

## Security Boundaries
- **Scope:** Restricted to in-scope `POST /login` requests on `[a-zA-Z0-9-]+\.web-security-academy\.net`. No request bodies, cookies, headers, or credentials are stored or logged.
- **Auth:** Constant-time `hmac.compare_digest` check for 64-hex ASCII token on all `/api/*` routes; unauthenticated `/health` exposes only service health.
- **Validation:** Parameterized SQL throughout; exact query allowlists; duplicate parameter rejection (HTTP Parameter Pollution protection); strict integer/UTC/domain bounds; JSON `400`/`401`/`404`/`405`/`413`/`500` errors; `16 KiB` request limit.
- **Client Hardening:** `NO_PROXY`, `Redirect.NEVER`, short timeouts, bounded UTF-8 response readers, strict stdlib JSON parser (max depth `16`, integer-only numeric checks), explicit UTF-8 body encoding.
- **Export Safety:** `CsvExporter` neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, including leading whitespace) with `'` prefix and RFC 4180 quoting.
- **Detection Semantics:** Defaults `5` failures / `60s` window / `120s` cooldown. `BEGIN IMMEDIATE` + symmetric `< cooldown` exclusion prevents out-of-order concurrent duplicate alerts while permitting re-alerts at exactly `120s`.

## Known Limitations
- Local loopback HTTP only (`127.0.0.1:5000`) using Werkzeug's dev server (not intended for remote/network exposure).
- SQLite uses rollback journal mode (`busy_timeout=5000`); WAL mode and epoch-indexed columns are deferred to avoid unapproved live DB migrations.
- `TrafficHandler` classifies only case-insensitive `"Invalid username"` responses as `FAILURE`.
- CSV export writes the currently loaded page (up to `50` rows).
- No JUnit/Surefire test dependency; Java checks run via `com.burpguard.BurpGuardSelfTest`.
