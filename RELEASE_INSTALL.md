# BurpGuard Release Installation Guide

This package contains a reproducible release of BurpGuard `1.0.1` with **no** credentials, runtime database, virtualenv, Montoya dependency JAR, or backup files.

## Prerequisites
- Kali Linux (or Linux x86_64)
- Python `3.13+` with `Flask==3.1.3` installed (see `backend/requirements.txt`)
- Burp Suite with Java `21` runtime

## 1. Verify Checksums
```bash
sha256sum -c burpguard-1.0.1-release.tar.gz.sha256
tar -xzf burpguard-1.0.1-release.tar.gz
cd burpguard-1.0.1-release
sha256sum -c SHA256SUMS
```

## 2. Initialize Directories & Token (Idempotent)
```bash
./scripts/setup.sh
```
Creates `config/` and `backend/data/` (`0700`) and generates a CSPRNG `config/backend.token` (`0600`) only if missing. Existing tokens and databases are never overwritten or printed.

> Note: BurpGuard's Java extension reads `~/BurpGuard/config/backend.token`. For live use with Burp Suite, install under `~/BurpGuard` or copy the token into `~/BurpGuard/config/backend.token` with mode `0600`.

## 3. Install Python Dependencies (Offline/Approved Environment)
```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
```

## 4. Start & Health-Check Backend
```bash
./scripts/start_backend.sh
# In another shell:
./scripts/health_check.sh
```

## 5. Run Backend Tests (Isolated Temp DB)
```bash
.venv/bin/python -B -m unittest discover -s backend/tests -v
```

## 6. Load Extension in Burp Suite
1. Open **Extensions → Installed → Add** (Extension type: **Java**).
2. Select `extension/burpguard-1.0.1.jar`.
3. Add your authorized `*.web-security-academy.net` lab host to **Target → Scope**.
4. Open the **BurpGuard** Suite tab and confirm `Backend: Online`.

## Rollback
Unload the extension in Burp Suite, stop `backend/app.py`, and restore the previous JAR/backend release or Git checkpoint tag (`phase10-baseline`, `phase9-baseline`, `phase8-baseline`, `phase7-baseline`). Existing runtime data under `backend/data/` and `config/backend.token` are preserved across code rollbacks.
