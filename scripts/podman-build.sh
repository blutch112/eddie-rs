#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="localhost/eddie-rs-dev:1.93.0"

podman build --file "${PROJECT_DIR}/Containerfile" --tag "${IMAGE}" "${PROJECT_DIR}"
podman run --rm \
    --env CARGO_HOME=/cache/cargo \
    --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    --volume eddie-rs-cargo-cache:/cache/cargo:Z \
    --volume "${PROJECT_DIR}:/src:Z" \
    --workdir /src \
    "${IMAGE}" \
    bash -c "RUSTFLAGS='-C relocation-model=static' cargo build --release --locked --target x86_64-unknown-linux-musl --target-dir /src/target/musl-static && cp /src/target/musl-static/x86_64-unknown-linux-musl/release/eddie-rs /src/target/musl-static/x86_64-unknown-linux-musl/release/eddie-rs-helper /src/target/release/"
