#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="${COMWECHAT_DBKEYPROBE_BUILDER_IMAGE:-comwechat-dbkeyprobe-builder}"
REBUILD_IMAGE=0

usage() {
  cat <<'EOF'
Usage: ./build.sh [--rebuild-image]

  --rebuild-image  Rebuild the Docker builder image before compiling
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rebuild-image)
      REBUILD_IMAGE=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if ! command -v docker >/dev/null 2>&1; then
  echo "docker command not found" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is unavailable" >&2
  exit 1
fi

if [[ "${REBUILD_IMAGE}" -eq 1 ]] || ! docker image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
  docker build -f "${SCRIPT_DIR}/Dockerfile.builder" -t "${IMAGE_NAME}" "${SCRIPT_DIR}"
fi

docker run --rm \
  -u "$(id -u):$(id -g)" \
  -v "${SCRIPT_DIR}:/workspace" \
  -w /workspace \
  "${IMAGE_NAME}" \
  make release

ls -lh \
  "${SCRIPT_DIR}/build/DbKeyProbe.dll" \
  "${SCRIPT_DIR}/build/DbKeyProbeInjector.exe"
