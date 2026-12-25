#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="localhost/eddie-rs-dev:1.93.0"

podman build --file "${PROJECT_DIR}/Containerfile" --tag "${IMAGE}" "${PROJECT_DIR}"
podman run --rm \
    --env CARGO_HOME=/cache/cargo \
    --volume eddie-rs-cargo-cache:/cache/cargo:Z \
    --volume "${PROJECT_DIR}:/src:Z" \
    --workdir /src \
    "${IMAGE}" \
    cargo build

# Namespace réseau neuf et jetable : aucune interface de l’hôte n’est modifiée.
podman run --rm \
    --cap-add NET_ADMIN \
    --cap-add NET_RAW \
    --network none \
    --volume "${PROJECT_DIR}:/src:Z" \
    --workdir /src \
    "${IMAGE}" \
    bash ./scripts/e2e-inside.sh
