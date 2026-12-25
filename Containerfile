FROM docker.io/library/rust:1.93.0-bookworm@sha256:d0a4aa3ca2e1088ac0c81690914a0d810f2eee188197034edf366ed010a2b382

RUN rustup component add clippy rustfmt \
    && rustup target add x86_64-unknown-linux-musl

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 wireguard-tools nftables systemd systemd-resolved dbus musl-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
