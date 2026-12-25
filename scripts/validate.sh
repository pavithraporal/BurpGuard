#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY_BIN="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${PY_BIN}" ]]; then
    PY_BIN="$(command -v python3)"
fi

MONTOYA_JAR="${HOME}/.m2/repository/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar"
if [[ ! -f "${MONTOYA_JAR}" ]]; then
    echo "[validate] ERROR: Cached montoya-api jar not found at ${MONTOYA_JAR}" >&2
    exit 1
fi

echo "=== 1/5 Backend import-safety check ==="
"${PY_BIN}" -B -c "
import pathlib, sqlite3, sys
orig_read, orig_conn = pathlib.Path.read_text, sqlite3.connect
def forbid(*a, **kw):
    raise AssertionError(f'Import-time side effect detected: {a!r}')
pathlib.Path.read_text = forbid
sqlite3.connect = forbid
sys.path.insert(0, '${ROOT_DIR}/backend')
import app, storage, detector, alert_storage, validator, detection_config
print('IMPORT_SAFETY_OK')
"

echo "=== 2/5 Backend unittest suite ==="
"${PY_BIN}" -B -m unittest discover -s "${ROOT_DIR}/backend/tests" -v

echo "=== 3/5 Offline Maven clean package ==="
(cd "${ROOT_DIR}/extension" && mvn -o clean package)

echo "=== 4/5 Standalone Java self-tests ==="
CP="${ROOT_DIR}/extension/target/test-classes:${ROOT_DIR}/extension/target/classes:${MONTOYA_JAR}"
java -Djava.awt.headless=true -cp "${CP}" com.burpguard.BurpGuardSelfTest

echo "=== 5/5 Isolated cross-language E2E ==="
"${PY_BIN}" -B -c "
import subprocess, sys, tempfile, threading
from pathlib import Path
from werkzeug.serving import make_server
sys.path.insert(0, '${ROOT_DIR}/backend')
from app import create_app
token = 'b' * 63 + '9'
with tempfile.TemporaryDirectory() as tmp:
    app = create_app(token=token, db_path=Path(tmp) / 'e2e.db')
    srv = make_server('127.0.0.1', 0, app, threaded=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = subprocess.run(
            ['java', '-Djava.awt.headless=true', '-cp', '${CP}',
             'com.burpguard.BurpGuardSelfTest', f'http://127.0.0.1:{port}', token],
            check=True, text=True, capture_output=True
        )
        print(res.stdout.strip())
    finally:
        srv.shutdown()
        srv.server_close()
"

echo "[validate] ALL VALIDATION CHECKS PASSED."
