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

echo "[setup] Target root: ${ROOT_DIR}"

if [[ ! -d "${ROOT_DIR}/backend" ]]; then
    echo "[setup] ERROR: backend directory not found under ${ROOT_DIR}" >&2
    exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "[setup] ERROR: python3 not found" >&2; exit 1; }
command -v java >/dev/null 2>&1 || echo "[setup] WARNING: java not found (required for Burp extension/tests)"
command -v mvn >/dev/null 2>&1 || echo "[setup] WARNING: mvn not found (required to build from source)"

mkdir -p -m 700 "${ROOT_DIR}/config" "${ROOT_DIR}/backend/data"
chmod 700 "${ROOT_DIR}/config" "${ROOT_DIR}/backend/data"

TOKEN_FILE="${ROOT_DIR}/config/backend.token"
if [[ -f "${TOKEN_FILE}" ]]; then
    echo "[setup] Existing token preserved at ${TOKEN_FILE} (contents not inspected)."
else
    python3 -B -c "
import os, secrets, sys
path = sys.argv[1]
token = secrets.token_hex(32)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w', encoding='ascii') as f:
    f.write(token + '\n')
" "${TOKEN_FILE}"
    echo "[setup] Created new CSPRNG token at ${TOKEN_FILE} (mode 0600, value hidden)."
fi

VENV_PY="${ROOT_DIR}/.venv/bin/python"
if [[ -x "${VENV_PY}" ]]; then
    echo "[setup] Checking virtualenv Flask availability..."
    if "${VENV_PY}" -B -c "import importlib.metadata; print('[setup] Flask', importlib.metadata.version('Flask'))"; then
        "${VENV_PY}" -B -m pip check
    else
        echo "[setup] WARNING: Flask missing in .venv; install manually from backend/requirements.txt." >&2
    fi
else
    echo "[setup] Note: .venv not present at ${ROOT_DIR}/.venv (create offline or use existing Python with Flask 3.1.3)."
fi

echo "[setup] Complete."
