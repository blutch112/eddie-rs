# AGENTS.md — eddie-rs

Guidelines for coding agents working on this repository. All documentation,
code comments, commit messages and user-facing source strings are in
**English**.

## Project

eddie-rs is a defensive Rust rewrite of a Linux WireGuard VPN client focused
on AirVPN. Goal: a client that is **more secure and faster** than the
original Eddie (see `README.md` and `SECURITY.md` for the rationale). OpenVPN
is deliberately out of scope; WireGuard only.

## Build and test

Never install Rust globally. Everything runs in a pinned Podman container:

```bash
podman build -t localhost/eddie-rs-dev:1.93.0 -f Containerfile .
podman run --rm --env CARGO_HOME=/cache/cargo \
  --volume eddie-rs-cargo-cache:/cache/cargo:Z \
  --volume "$PWD":/src:Z --workdir /src \
  localhost/eddie-rs-dev:1.93.0 \
  bash -c "cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test --all-targets"
bash scripts/podman-e2e.sh   # privileged E2E: helper, WireGuard, DNS, nftables
bash scripts/podman-build.sh # release binaries
```

Before finishing any change: `cargo fmt`, `cargo clippy --all-targets -- -D
warnings`, full `cargo test --all-targets`, and `scripts/podman-e2e.sh` when
touching the helper, IPC, routing, DNS or firewall. Also run
`bash scripts/security-check.sh` and `cargo test --test security` when
touching security-sensitive code. CI (`.github/workflows/`: ci.yml,
security.yml, release.yml) must stay green and be updated when the process
evolves; security invariants live in `scripts/security-check.sh` and
`tests/security.rs` and must be updated with any security property change.

## Architecture

- `src/main.rs` — CLI entry point, command implementations.
- `src/cli.rs` — clap command builder shared by the binary, completion
  generator and tests.
- `src/helper/` — root helper (single UID via `SO_PEERCRED`, no shell, fixed
  executable paths, journaled state, fail-closed cleanup).
- `src/airvpn/` — AirVPN protocol (pinned RSA-4096 bootstrap, fail-closed
  `act=connect`, protected 0600 files).
- `src/selector.rs` — automatic fastest-server selection.
- `src/i18n.rs` + `src/i18n/catalog/` — runtime i18n (English source,
  exact-match catalogs).
- `src/completions.rs` — completion script generation only (pre-generated
  scripts committed in `examples/completions/`, installed by `install.sh`;
  includes the bash workaround for the clap_complete hyphenated-name bug,
  covered by `tests/completions_bash.rs` and `tests/completions_fresh.rs`).
  There is no `completions` CLI command by design. After changing `src/cli.rs`,
  regenerate: `EDDIE_RS_LANG=en EDDIE_RS_REGENERATE_COMPLETIONS=1 cargo test
  --test completions_fresh`.

## Non-negotiable rules

- No security regression: helper stays single-UID, no shell, no
  client-supplied arbitrary routes/paths/commands; `--keep-lan` discovery
  stays helper-side only; fail-closed behavior is preserved.
- Never log or print credentials, private/preshared keys, XML bodies or IPC
  payloads. Secret files are written 0600, `O_NOFOLLOW`, atomic rename.
- User-facing strings: English source wrapped in `tr!`/`trf!`, with a catalog
  entry added in the same change (see `CONTRIBUTING.md`).
- Do not commit real account identifiers, key names or exit IPs in docs or
  tests; use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24).
- Commits and issues are written in English. Do not commit or push unless
  explicitly asked.
