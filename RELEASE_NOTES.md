# BurpGuard `v1.0.1` Release Notes

**Baseline:** `v1.0.1` (from `v1.0.0` / `phase12-baseline` `4342d98`).

## Changes in `v1.0.1`
- Added MIT `LICENSE` (Copyright (c) 2026 Pavithra P) and documented third-party licenses including `montoya-api:2026.7` (`provided` scope, not redistributed).
- Generalized hardcoded local paths in `README.md` and expanded usage, screenshots placeholders, validation, troubleshooting, and authorized-use documentation.
- Synchronized Maven, documentation, and reproducible release packaging metadata to `1.0.1` and included `LICENSE` inside the release archive.

## Prior Summary (`v1.0.0`)
- Passive Montoya API `2026.7` Burp Suite extension for authorized `*.web-security-academy.net` `POST /login` monitoring.
- Authenticated Flask/SQLite backend (`create_app` factory, import-safe, constant-time token auth on `/api/*`).
- Sliding-window brute-force detection (defaults: `5` failures / `60s` window / `120s` cooldown) with concurrent race protection.
- Authenticated `GET /api/events`, `GET /api/alerts`, `GET /api/analytics`, and `GET`/`PUT /api/settings` with strict validation, security headers, HPP protection, and JSON error handling.
- Native Swing dashboard: summary metrics, host/severity/outcome/time-range filters, **Alerts** & **Event History** tables, **Activity Timeline** chart, **Settings** tab, safe metadata-only CSV export, and clean unload lifecycle.
- Idempotent Kali Linux setup/start/health/validation/benchmark/release scripts with reproducible tarball + `SHA256SUMS`.

## Phase 12 Audit Fixes
- Fixed `storage.parse_utc_timestamp()` to reject naive date-only `Z` strings (e.g., `"2026-12-25Z"`) and replace only the trailing `Z` with `+00:00` while verifying `tzinfo` and zero UTC offset.
- Fixed `DashboardPanel.exportActiveTabCsv()` to require **Alerts** or **Event History** tab before exporting instead of silently defaulting on **Timeline** / **Settings**.
- Expanded regression tests for malformed JSON primitives, corrupt settings recovery, invalid Unicode/trailing JSON, backend outage handling, post-shutdown safety, and naive UTC timestamps.

## Recovery & Rollback
1. Stop backend (`Ctrl+C`) and unload extension in Burp Suite.
2. Restore prior release archive or switch to a previous local Git tag (`phase11-baseline`, `phase10-baseline`, `phase9-baseline`, `phase8-baseline`, `phase7-baseline`).
3. Runtime state (`config/backend.token`, `backend/data/burpguard.db`, `backend/data/detection_settings.json`) and manual `backups/` remain untouched across code rollbacks.
