#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

IMAGE_NAME="${IMAGE_NAME:-cyberrecon}"
IMAGE_TAG="${IMAGE_TAG:-latest}"
OUTPUT_DIR="${OUTPUT_DIR:-${PROJECT_ROOT}/output}"

mkdir -p "${OUTPUT_DIR}"

docker run --rm \
  -v "${OUTPUT_DIR}:/app/output" \
  -e LOG_LEVEL="${LOG_LEVEL:-INFO}" \
  -e TIMEOUT="${TIMEOUT:-5}" \
  -e THREADS="${THREADS:-50}" \
  "${IMAGE_NAME}:${IMAGE_TAG}" "$@"
