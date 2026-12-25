# BurpGuard

Burp Suite Montoya extension and local Flask/SQLite backend for passive authentication-failure monitoring and brute-force alerting within the authorized `*.web-security-academy.net` lab scope.

## Architecture

- **`extension/`** (Java 21, Maven with pinned plugin versions, Montoya API `2026.7`, no extra runtime dependencies):
  - `BurpGuard` — extension entry point; shares one `BackendClient`, registers HTTP handler, themed Suite tab (`"BurpGuard"`), and unloading handler.
  - `TrafficHandler` — passive `HttpHandler` for in-scope `POST /login` traffic on `*.web-security-academy.net`; classifies `"Invalid username"` responses as `FAILURE`, else `UNKNOWN`; logs metadata-only `AUTH SKIPPED` reasons for lab-domain `/login` requests skipped due to scope or filter mismatch (no headers, query strings, or bodies).
  - `AuthEvent` — validated event DTO and JSON serializer.
  - `BackendClient` — `java.net.http.HttpClient` (`NO_PROXY`, `Redirect.NEVER`, short timeouts, `X-BurpGuard-Token` header); separate concurrency guards for event ingestion (`32`) and alert polling (`2`); bounded responses (`16 KiB` events, `256 KiB` alerts); parses event `detection_status` and logs `DETECTION_ERROR` separately as an error.
  - `AlertRecord`, `AlertResponse`, `EventRecord`, `EventResponse`, `TimelineBucket`, `AnalyticsSummary`, `DetectionSettings`, `AlertParser` — immutable monitoring DTOs and strict stdlib JSON parser.
  - `CsvExporter` — metadata-only UTF-8 CSV export with RFC 4180 quoting and spreadsheet formula-injection neutralization (`'`).
  - `ActivityTimelinePanel` — native Swing `Graphics2D` activity timeline chart (failures, unknown events, alert markers).
  - `DashboardPanel` — native Swing dashboard with summary metric cards (`Total Events`, `Failures`, `Alerts`, `Monitored Hosts`), host/severity/outcome/time-range filters, tabbed views (**Alerts**, **Event History**, **Activity Timeline**, **Settings**), CSV export, EDT-safe updates, backend health/degraded/auth-error/reconnecting state, optional 10s auto-refresh, and clean shutdown on unload.
  - `src/test/java/com/burpguard/BurpGuardSelfTest.java` — reproducible stdlib self-test runner (zero test-framework dependencies).
- **`backend/`** (Python 3.13, Flask `3.1.3`, SQLite):
  - `app.py` — `create_app(token=None, db_path=None)` factory (import-safe, no credential/DB side effects at import time); protects all `/api/*` routes via constant-time `X-BurpGuard-Token` check.
  - Endpoints: `GET /health` (unauthenticated); authenticated `POST /api/events`, `GET /api/events`, `GET /api/alerts`, `GET /api/analytics`, `GET /api/settings`, `PUT /api/settings` (parameterized SQL, bounded responses, strict query/time-range validation).
  - `validator.py` — strict schema and lab-domain validation using shared `parse_utc_timestamp`.
  - `storage.py`, `alert_storage.py`, `detector.py`, `detection_config.py` — shared `open_connection` helper (`PRAGMA busy_timeout = 5000`, explicit `contextlib.closing`), validated local detection settings (`detection_settings.json`, defaults `5` failures / `60s` window / `120s` cooldown), and symmetric `< cooldown` exclusion to prevent out-of-order concurrent duplicate alerts.

## Dependencies

- **Backend:** See [backend/requirements.txt](backend/requirements.txt) (pinned to the existing `.venv` baseline; Python `3.13`).
- **Extension:** Java `21`, Maven `3.9+`, `net.portswigger.burp.extensions:montoya-api:2026.7` (`provided` scope). Core Maven plugins (`clean:3.2.0`, `resources:3.4.0`, `compiler:3.15.0`, `surefire:3.5.4`, `jar:3.5.0`) are pinned in [extension/pom.xml](extension/pom.xml).

## Usage

### Target Scope Requirement
Add your authorized `*.web-security-academy.net` lab host to Burp Suite **Target → Scope** before testing. Requests outside Burp scope are intentionally ignored by `TrafficHandler` and logged as `AUTH SKIPPED: Out of scope`.

### Run Backend
```bash
/home/kali/BurpGuard/.venv/bin/python /home/kali/BurpGuard/backend/app.py
```
Listens on `http://127.0.0.1:5000` (`debug=False`). Reads the 64-hex token from `~/BurpGuard/config/backend.token` and stores data in `backend/data/burpguard.db`.

### Build Extension
```bash
cd /home/kali/BurpGuard/extension
mvn -o clean package
```
Load `extension/target/burpguard-1.0.0.jar` in Burp Suite under **Extensions → Installed → Add** (Extension type: Java).

## Verification

### Backend Regression Tests (isolated temp SQLite + synthetic token)
```bash
/home/kali/BurpGuard/.venv/bin/python -B -m unittest discover -s backend/tests -v
```

### Java Self-Tests (no extra dependencies)
```bash
java -Djava.awt.headless=true \
  -cp /home/kali/BurpGuard/extension/target/test-classes:/home/kali/BurpGuard/extension/target/classes:/home/kali/.m2/repository/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar \
  com.burpguard.BurpGuardSelfTest
```

## Troubleshooting

- **No `AUTH REQUEST` logs or new alerts:** Confirm the lab host is in **Target → Scope**, method/path is exact `POST /login` (no trailing slash), and Proxy intercepted requests are forwarded. Check Burp extension Output for `AUTH SKIPPED:` lines.
- **`DETECTION_ERROR` in Burp Errors tab:** The event was stored, but threat detection failed in the backend. Inspect the backend terminal log for database errors.
- **`Backend: Auth Error` on dashboard:** `/api/alerts` returned HTTP `401`/`403`. Confirm Burp and the backend read the same valid token file.
- **`Backend: Offline (N failed)`:** Backend is unreachable on `127.0.0.1:5000`. Start `backend/app.py`; the dashboard automatically reconnects on the next refresh.
- **SQLite WAL mode note:** WAL is intentionally not enabled automatically to avoid altering live database headers without approval.

## Operational Scripts & Release Engineering

- `./scripts/setup.sh [--root <dir>]` — idempotent setup (creates `config/` & `backend/data/` `0700`; creates CSPRNG `backend.token` `0600` only if absent).
- `./scripts/start_backend.sh [--root <dir>]` — launches `backend/app.py` on `127.0.0.1:5000`.
- `./scripts/health_check.sh [--url <base_url>]` — read-only stdlib `/health` check.
- `./scripts/validate.sh` — runs import-safety check, backend `unittest`, offline `mvn -o clean package`, Java self-tests, and isolated E2E test.
- `./scripts/benchmark.py` — synthetic temp-DB benchmark (ingestion, alerts, analytics, concurrent mixed workload).
- `./scripts/package_release.sh` — builds reproducible `dist/burpguard-1.0.0-release.tar.gz` + `SHA256SUMS` (excludes credentials, runtime data, `.venv`, backups).

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [RELEASE_INSTALL.md](RELEASE_INSTALL.md), and [RELEASE_NOTES.md](RELEASE_NOTES.md).

### Git Checkpoints & Rollback
- Local repository only (no remote). Excluded from tracking via `.gitignore`: `config/`, `backend/data/`, `.venv/`, `extension/target/`, `dist/`, `backups/`, `*.bak`.
- Tags:
  - `phase7-baseline` — pre-Phase 8 snapshot (`55c02dc`).
  - `phase8-baseline` — validated Phase 8 snapshot (`6e6b9e9`).
  - `phase9-baseline` — validated Phase 9 hardening snapshot (`483f8cf`).
  - `phase10-baseline` — validated Phase 10 monitoring & analytics snapshot (`7250358`).
  - `phase11-baseline` — validated Phase 11 release engineering snapshot (`7b75c2f`).
  - `phase12-baseline` / `v1.0.0-rc.1` — validated Phase 12 release candidate.
- Revert working tree changes without removing manual backups:
  ```bash
  git restore <file>
  ```
  Manual snapshots remain preserved under `backups/` and `extension/backups/`.
