#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --root)
            ROOT_DIR="$2"
            shift 2
            ;;
        *)
            echo "Usage: $0 [--root <dir>]" >&2
            exit 2
            ;;
    esac
done

PY_BIN="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PY_BIN}" ]]; then
    PY_BIN="$(command -v python3 || true)"
fi
if [[ -z "${PY_BIN}" ]]; then
    echo "[start] ERROR: Python interpreter not found." >&2
    exit 1
fi

TOKEN_FILE="${ROOT_DIR}/config/backend.token"
if [[ ! -f "${TOKEN_FILE}" ]]; then
    echo "[start] ERROR: Missing ${TOKEN_FILE}. Run scripts/setup.sh first." >&2
    exit 1
fi

APP_FILE="${ROOT_DIR}/backend/app.py"
if [[ ! -f "${APP_FILE}" ]]; then
    echo "[start] ERROR: Missing ${APP_FILE}." >&2
    exit 1
fi

echo "[start] Launching BurpGuard backend on http://127.0.0.1:5000"
exec "${PY_BIN}" -B "${APP_FILE}"
