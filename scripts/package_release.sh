#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="1.0.1"
RELEASE_NAME="burpguard-${VERSION}-release"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="${DIST_DIR}/${RELEASE_NAME}"
JAR_SRC="${ROOT_DIR}/extension/target/burpguard-${VERSION}.jar"
ARCHIVE="${DIST_DIR}/${RELEASE_NAME}.tar.gz"

if [[ ! -f "${JAR_SRC}" ]]; then
    echo "[release] ERROR: ${JAR_SRC} missing. Run mvn -o clean package first." >&2
    exit 1
fi

rm -rf "${STAGE_DIR}" "${ARCHIVE}" "${ARCHIVE}.sha256"
mkdir -p "${STAGE_DIR}/extension" "${STAGE_DIR}/backend/tests" "${STAGE_DIR}/scripts"

cp "${JAR_SRC}" "${STAGE_DIR}/extension/"
cp "${ROOT_DIR}/backend/alert_storage.py" \
   "${ROOT_DIR}/backend/app.py" \
   "${ROOT_DIR}/backend/detection_config.py" \
   "${ROOT_DIR}/backend/detector.py" \
   "${ROOT_DIR}/backend/storage.py" \
   "${ROOT_DIR}/backend/validator.py" \
   "${ROOT_DIR}/backend/requirements.txt" \
   "${STAGE_DIR}/backend/"
cp "${ROOT_DIR}/backend/tests/test_api.py" \
   "${ROOT_DIR}/backend/tests/test_detection.py" \
   "${ROOT_DIR}/backend/tests/test_phase10.py" \
   "${ROOT_DIR}/backend/tests/test_validator.py" \
   "${STAGE_DIR}/backend/tests/"
cp "${ROOT_DIR}/scripts/setup.sh" \
   "${ROOT_DIR}/scripts/start_backend.sh" \
   "${ROOT_DIR}/scripts/health_check.sh" \
   "${STAGE_DIR}/scripts/"
chmod 755 "${STAGE_DIR}/scripts/"*.sh
cp "${ROOT_DIR}/LICENSE" "${ROOT_DIR}/README.md" "${ROOT_DIR}/ARCHITECTURE.md" "${ROOT_DIR}/RELEASE_INSTALL.md" "${ROOT_DIR}/THREAT_MODEL.md" "${ROOT_DIR}/RELEASE_NOTES.md" "${STAGE_DIR}/"

(
    cd "${STAGE_DIR}"
    find . -type f ! -name 'SHA256SUMS' | sort | xargs sha256sum > SHA256SUMS
)

tar --sort=name --mtime='UTC 2026-12-25 00:00:00' --owner=0 --group=0 --numeric-owner \
    -C "${DIST_DIR}" -cf - "${RELEASE_NAME}" | gzip -n > "${ARCHIVE}"
(cd "${DIST_DIR}" && sha256sum "${RELEASE_NAME}.tar.gz" > "${RELEASE_NAME}.tar.gz.sha256")

echo "[release] Built: ${ARCHIVE}"
cat "${ARCHIVE}.sha256"
