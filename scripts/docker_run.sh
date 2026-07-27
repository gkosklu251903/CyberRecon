#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

IMAGE_NAME="${IMAGE_NAME:-cyberrecon}"
IMAGE_TAG="${IMAGE_TAG:-latest}"
OUTPUT_DIR="${OUTPUT_DIR:-${PROJECT_ROOT}/output}"

mkdir -p "${OUTPUT_DIR}"

# Only forward CYBERRECON_* env vars the caller actually set. Env vars outrank
# --profile in the config precedence chain, so presetting a default here would
# silently override every profile's values.
docker_env_args=()
for var in CYBERRECON_LOG_LEVEL CYBERRECON_TIMEOUT CYBERRECON_THREADS; do
  if [ -n "${!var:-}" ]; then
    docker_env_args+=(-e "${var}=${!var}")
  fi
done

docker run --rm \
  -v "${OUTPUT_DIR}:/app/output" \
  -v "${PROJECT_ROOT}/config:/app/config" \
  -v "${PROJECT_ROOT}/wordlists:/app/wordlists" \
  "${docker_env_args[@]}" \
  "${IMAGE_NAME}:${IMAGE_TAG}" "$@"
