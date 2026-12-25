# BurpGuard

Burp Suite Montoya extension and local Flask/SQLite backend for passive authentication-failure monitoring and brute-force alerting within the authorized `*.web-security-academy.net` lab scope.

## Architecture

- **`extension/`** (Java 21, Maven, Montoya API `2026.7`, no extra runtime dependencies):
  - `BurpGuard` — extension entry point; shares one `BackendClient`, registers HTTP handler, themed Suite tab (`"BurpGuard"`), and unloading handler.
  - `TrafficHandler` — passive `HttpHandler` for in-scope `POST /login` traffic on `*.web-security-academy.net`; classifies `"Invalid username"` responses as `FAILURE`, else `UNKNOWN`.
  - `AuthEvent` — validated event DTO and JSON serializer.
  - `BackendClient` — `java.net.http.HttpClient` (`NO_PROXY`, `Redirect.NEVER`, short timeouts, `X-BurpGuard-Token` header); separate concurrency guards for event ingestion (`32`) and alert polling (`2`); 256 KiB bounded alert responses.
  - `AlertRecord`, `AlertResponse`, `AlertParser` — immutable alert DTOs and strict stdlib JSON parser.
  - `DashboardPanel` — native Swing dashboard tab with EDT-safe updates, backend health status, sortable alert table, manual refresh, optional 10s auto-refresh, and clean executor shutdown on unload.
- **`backend/`** (Python 3.13, Flask `3.1.3`, SQLite):
  - `app.py` — `create_app(token=None, db_path=None)` factory (import-safe, no credential/DB side effects at import time); protects all `/api/*` routes via constant-time `X-BurpGuard-Token` check.
  - Endpoints: `GET /health` (unauthenticated), `POST /api/events` (authenticated, 16 KiB limit), `GET /api/alerts` (authenticated, parameterized SQL, bounded pagination `limit` `1..200`, `offset` `0..100000`, optional `host`/`severity`/`detection_type` filters).
  - `validator.py` — strict schema and lab-domain validation.
  - `storage.py`, `alert_storage.py`, `detector.py`, `detection_config.py` — SQLite persistence with explicit connection closing, threshold `5` failures in `60s`, and `120s` per-host cooldown suppression (re-alert permitted at exactly `120s`).

## Dependencies

- **Backend:** See [backend/requirements.txt](backend/requirements.txt) (pinned to the existing `.venv` baseline; Python `3.13`).
- **Extension:** Java `21`, Maven `3.9+`, `net.portswigger.burp.extensions:montoya-api:2026.7` (`provided` scope).

## Usage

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

### Git Checkpoints & Rollback
- Local repository only (no remote). Excluded from tracking via `.gitignore`: `config/`, `backend/data/`, `.venv/`, `extension/target/`, `backups/`, `*.bak`.
- Tags:
  - `phase7-baseline` — pre-Phase 8 snapshot (`55c02dc`).
  - `phase8-baseline` — validated Phase 8 checkpoint.
- Revert working tree changes without removing manual backups:
  ```bash
  git restore <file>
  ```
  Manual snapshots remain preserved under `backups/` and `extension/backups/`.
