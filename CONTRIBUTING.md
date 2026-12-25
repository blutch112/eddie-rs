# Contributing to eddie-rs

Thank you for your interest in contributing. This project is security-sensitive
VPN software: please read the security rules below before writing code.

## Development setup

Rust is never installed globally on the maintainer's machine; all builds and
tests run in a pinned Podman container:

```bash
# Build the dev image (once)
podman build -t localhost/eddie-rs-dev:1.93.0 -f Containerfile .

# Format, clippy (warnings denied) and the full test suite
podman run --rm --env CARGO_HOME=/cache/cargo \
  --volume eddie-rs-cargo-cache:/cache/cargo:Z \
  --volume "$PWD":/src:Z --workdir /src \
  localhost/eddie-rs-dev:1.93.0 \
  bash -c "cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test --all-targets"

# Privileged end-to-end scenario (root helper, WireGuard, DNS, nftables)
bash scripts/podman-e2e.sh

# Release build
bash scripts/podman-build.sh
```

Helper scripts `scripts/podman-test`, `scripts/podman-build` and
`scripts/podman-e2e.sh` wrap these commands.

## Pull request checklist

The CI workflow (`.github/workflows/ci.yml`) runs on every push and pull
request and must stay green:

- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --all-targets -- -D warnings` passes.
- [ ] `cargo test --all-targets` passes, including new tests for any new
      feature or bug fix.
- [ ] `bash scripts/podman-e2e.sh` passes when your change touches the helper,
      the IPC protocol, routing, DNS or firewall code.
- [ ] Documentation is updated (`README.md`, and the French translation
      `README.fr.md` when user-facing behavior changes).
- [ ] This file and the CI workflow are updated when the development process
      itself evolves (new checks, new commands, new supported platforms).

## Internationalization (i18n)

- **English is the source language.** Every user-facing string in the code
  must be written in English and wrapped with `tr!("...")` or
  `trf!("... {0} ...", arg)` (see `src/i18n.rs`). Never hardcode French or any
  other language in the source.
- French translations live in `src/i18n/catalog/fr_*.rs` as exact-match
  `(english, french)` pairs. When you add or change a user-facing string, add
  or update its catalog entry in the same pull request.
- The catalog is an exact-match lookup: dynamic strings simply fall back to
  English. Keep patterns stable and use positional placeholders `{0}`, `{1}`.
- The language is detected once at startup from `EDDIE_RS_LANG`, `LC_ALL`,
  `LC_MESSAGES`, `LANG` (values starting with `fr` select French, anything
  else selects English).
- To contribute another language, add a new catalog module following
  `docs/TRANSLATIONS.md` and extend the detection in `src/i18n.rs`.

## Security rules (non-negotiable)

- The root helper stays minimal: single-UID authorization via `SO_PEERCRED`,
  no shell, fixed executable paths, no client-supplied arbitrary routes,
  paths or commands, state written before each command, fail-closed cleanup.
- `--keep-lan` network discovery must remain helper-side only.
- Never log credentials, private/preshared keys, XML bodies or IPC payloads.
  Logs may contain hosts, timings, counts and selection decisions only.
- New files holding secrets or configuration must be written mode `0600`,
  without following symlinks, atomically (see `src/airvpn/files.rs`).
- Any change to the trust model (bootstrap keys, `act=connect` fail-closed
  behavior, cache validation) must be explained in the PR description and
  reflected in `SECURITY.md`.

## Logging

User-facing diagnostics use the `tracing` crate. Verbosity is controlled by
`-v`/`-vv`/`-vvv` and `--log-file <path>` (mode `0600`); `RUST_LOG` overrides
the default directives. Add `tracing::debug!`/`info!` events when introducing
new network or system interactions so future issues can be debugged.
