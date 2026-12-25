# BurpGuard (`v1.0.1`)

Burp Suite Montoya extension and local Flask/SQLite backend for passive authentication-failure monitoring, brute-force detection, and analytics in authorized `*.web-security-academy.net` lab environments.

> **Authorized Use Notice:** BurpGuard is built strictly for authorized security testing and PortSwigger Web Security Academy labs (`*.web-security-academy.net`). Only monitor targets you own or have explicit written permission to test.

## Features
- **Passive Burp Suite monitoring** (`HttpHandler`) restricted to in-scope `POST /login` traffic on `*.web-security-academy.net`; never stores request bodies, cookies, headers, or credentials.
- **Authenticated local backend** (`127.0.0.1:5000`) with constant-time `X-BurpGuard-Token` verification on all `/api` and `/api/*` routes, strict allowlisted validation, HPP rejection, security headers, and JSON error handling.
- **Sliding-window brute-force detection** (defaults: `5` failures, `60s` window, `120s` cooldown) with `BEGIN IMMEDIATE` concurrency serialization and symmetric `< cooldown` duplicate suppression.
- **Native Montoya Swing dashboard** with summary metric cards (`Total Events`, `Failures`, `Alerts`, `Monitored Hosts`), host/severity/outcome/time-range filters, **Alerts** & **Event History** tables, **Activity Timeline** chart, **Settings** tab, and automatic reconnection handling.
- **Safe metadata-only CSV export** with RFC 4180 quoting and spreadsheet formula-injection neutralization (`'`).
- **Offline, dependency-minimal engineering:** Zero third-party Java runtime dependencies (stdlib JSON parser & `HttpClient`), reproducible release archive with `SHA256SUMS`, and idempotent Kali Linux scripts.

## Screenshots
- *Dashboard — Alerts & Summary Metrics:* `<!-- Add screenshot: docs/screenshots/alerts.png -->`
- *Event History & Filters:* `<!-- Add screenshot: docs/screenshots/events.png -->`
- *Activity Timeline:* `<!-- Add screenshot: docs/screenshots/timeline.png -->`
- *Detection Settings:* `<!-- Add screenshot: docs/screenshots/settings.png -->`

## Architecture Summary
- **`extension/`** (Java 21, Maven, Montoya API `2026.7`, `provided` scope): `BurpGuard`, `TrafficHandler`, `AuthEvent`, `BackendClient`, `AlertParser`, `CsvExporter`, `ActivityTimelinePanel`, `DashboardPanel`, and monitoring DTO records.
- **`backend/`** (Python 3.13, Flask `3.1.3`, SQLite): `app.py` (`create_app` factory, import-safe), `validator.py`, `storage.py`, `alert_storage.py`, `detector.py`, `detection_config.py`.
- **`scripts/`**: `setup.sh`, `start_backend.sh`, `health_check.sh`, `validate.sh`, `benchmark.py`, `package_release.sh`.

See [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for full details.

## Installation & Usage

### 1. Initialize Workspace (Idempotent)
```bash
./scripts/setup.sh
```
Creates `config/` and `backend/data/` (`0700`) and generates a CSPRNG `config/backend.token` (`0600`) only if missing.

### 2. Install Backend Dependencies
```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
```

### 3. Start & Health-Check Backend
```bash
./scripts/start_backend.sh
# In another shell:
./scripts/health_check.sh
```

### 4. Build & Load Extension in Burp Suite
```bash
cd extension && mvn -o clean package
```
Load `extension/target/burpguard-1.0.1.jar` in Burp Suite under **Extensions → Installed → Add** (Extension type: **Java**), add your authorized `*.web-security-academy.net` lab host to **Target → Scope**, and open the **BurpGuard** tab.

See [RELEASE_INSTALL.md](RELEASE_INSTALL.md) for binary release installation.

## Validation
Run all automated checks (import safety, backend `unittest`, offline Maven build, standalone Java self-tests, isolated E2E):
```bash
./scripts/validate.sh
```
Or run components individually:
```bash
.venv/bin/python -B -m unittest discover -s backend/tests -v
java -Djava.awt.headless=true \
  -cp "extension/target/test-classes:extension/target/classes:$HOME/.m2/repository/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar" \
  com.burpguard.BurpGuardSelfTest
```

## Troubleshooting
- **No `AUTH REQUEST` logs or alerts:** Verify the lab host is in **Target → Scope**, exact method/path is `POST /login`, and Proxy requests are forwarded. Check Burp Output for `AUTH SKIPPED:`.
- **`DETECTION_ERROR` in Burp Errors tab:** Event stored, but detection failed; check backend terminal output.
- **`Backend: Auth Error`:** Confirm Burp (`~/BurpGuard/config/backend.token`) and backend share the same 64-hex token.
- **`Backend: Offline (N failed)`:** Start `./scripts/start_backend.sh`; the dashboard reconnects automatically.

## Known Limitations
- Local loopback HTTP Werkzeug development server only (not intended for network exposure).
- Same-user OS processes can read `0600` token/database files.
- SQLite rollback journal mode (`busy_timeout=5000`); WAL mode and epoch-indexed columns deferred.
- `TrafficHandler` classifies case-insensitive `"Invalid username"` responses as `FAILURE` only.
- CSV export writes the currently loaded page (up to `50` rows).
- Standalone Java self-test runner (`BurpGuardSelfTest`) rather than JUnit.

## Licensing & Third-Party Notices
- Original BurpGuard source code is licensed under the **MIT License** — see [LICENSE](LICENSE).
- Python backend dependencies (`Flask`, `Werkzeug`, `Jinja2`, `click`, `itsdangerous`, `MarkupSafe`) are BSD-licensed; `blinker` is MIT-licensed.
- `net.portswigger.burp.extensions:montoya-api:2026.7` is a `provided`-scope compile dependency governed by PortSwigger's **Burp Suite Professional Licence Agreement** and is **not redistributed** in this repository or release archive.

## Git Checkpoints & Rollback
Tags: `phase7-baseline` (`55c02dc`), `phase8-baseline` (`6e6b9e9`), `phase9-baseline` (`483f8cf`), `phase10-baseline` (`7250358`), `phase11-baseline` (`7b75c2f`), `phase12-baseline` / `v1.0.0-rc.1` / `v1.0.0` (`4342d98`), and `v1.0.1`. See [RELEASE_NOTES.md](RELEASE_NOTES.md) for rollback steps.
