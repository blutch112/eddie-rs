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

Helper scripts `scripts/podman-test.sh`, `scripts/podman-build.sh` and
`scripts/podman-e2e.sh` wrap these commands.

## Pull request checklist

The CI workflow (`.github/workflows/ci.yml`) runs on every push and pull
request and must stay green:

- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --all-targets -- -D warnings` passes.
- [ ] `cargo test --all-targets` passes, including new tests for any new
      feature or bug fix (see `tests/completions_bash.rs` for an example of
      functional, end-to-end testing of generated artifacts).
- [ ] `bash scripts/podman-e2e.sh` passes when your change touches the helper,
      the IPC protocol, routing, DNS or firewall code.
- [ ] Documentation is updated (`README.md`, `SECURITY.md`) when user-facing
      behavior changes. Documentation is written in **English only**.
- [ ] When the CLI definition (`src/cli.rs`) changes, the pre-generated
      completion scripts are refreshed (see below) and committed.
- [ ] `bash scripts/security-check.sh` and `cargo test --test security` pass
      (the security workflow, see below).
- [ ] This file and the CI workflow are updated when the development process
      itself evolves (new checks, new commands, new supported platforms).

## Completion scripts

There is deliberately **no `completions` CLI command**: the bash/zsh/fish
scripts are pre-generated, committed in `examples/completions/` and installed
directly by `install.sh` (which probes distribution-specific target
directories). Two test suites guard them:

- `tests/completions_fresh.rs` fails when a committed script no longer matches
  the current CLI definition;
- `tests/completions_bash.rs` sources the generated bash script in a real bash
  and simulates readline completion at every level (this also protects the
  workaround for the clap_complete 4.6 bash generator bug with hyphenated bin
  names, see `src/completions.rs`).

After changing the CLI, regenerate the scripts (English locale required, the
scripts embed help texts):

```bash
EDDIE_RS_LANG=en EDDIE_RS_REGENERATE_COMPLETIONS=1 cargo test --test completions_fresh
```

## Security checks

`.github/workflows/security.yml` runs on every push and pull request (plus a
weekly dependency re-audit) and must stay green:

- `scripts/security-check.sh`: static tripwires mapping each security
  property of `SECURITY.md` to a greppable invariant (no shell, SO_PEERCRED,
  single UID, root-owned executables, pinned RSA key, fail-closed default,
  0600/`O_NOFOLLOW` files, no secrets in logging statements).
- `tests/security.rs`: runtime invariants (fail-closed `act=connect` default,
  single-UID dedication, normalized socket path, 4096-bit pinned key,
  refused manifest RSA rotation, no key material in log files).
- `cargo-audit`: dependency vulnerabilities (RustSec advisory database).
- gitleaks: secret scanning of the full git history.

When a security property evolves, update the tripwires, the invariant tests
and `SECURITY.md` in the same pull request.

## Internationalization (i18n) of the application

Translating the **application** is the most valuable contribution for users.
Documentation stays in English; only the program's user-facing strings are
translated.

- **English is the source language.** Every user-facing string in the code
  must be written in English and wrapped with `tr!("...")` or
  `trf!("... {0} ...", arg)` (see `src/i18n.rs`). Never hardcode French or any
  other language in the source.
- The language is detected once at startup, in order: `EDDIE_RS_LANG`,
  `LC_ALL`, `LC_MESSAGES`, `LANG`. Values starting with `fr` select French;
  anything else (including unset) selects English.
- Translations are **exact-match catalogs** in `src/i18n/catalog/`:

  | File | Area |
  | --- | --- |
  | `fr_main.rs` | CLI (`src/cli.rs`, `src/main.rs`), server selection, completion installation |
  | `fr_airvpn.rs` | AirVPN module (`src/airvpn/`) |
  | `fr_helper.rs` | root helper, IPC, client, profiles, error prefixes |

  Each entry is a `(english, french)` pair. The lookup is exact: a string
  missing from the catalog, or a dynamic string, gracefully falls back to
  English. Helper messages travel over IPC and are translated on the client
  side by exact match only; dynamic helper messages therefore stay in English.
  Log messages intentionally remain plain English (canonical debugging
  language) and are not translated.
- When you add or change a user-facing string, add or update its catalog
  entry in the same pull request. Keep patterns stable and use positional
  placeholders `{0}`, `{1}`.

### Adding a new language

1. Copy a catalog file, e.g. `src/i18n/catalog/fr_main.rs` to
   `src/i18n/catalog/de_main.rs`, and translate the second element of each
   pair (keep the English keys and the `{0}` placeholders untouched).
2. Register the module in `src/i18n/catalog.rs` and chain it in `lookup()`.
3. Extend language detection in `src/i18n.rs` (`detect_value`).
4. Add a test in `src/i18n.rs` and update the table above.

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

## Releases

Tagging `v*` triggers `.github/workflows/release.yml`, which builds the
release binaries, generates `SHA256SUMS`, packs a tarball (binaries,
`install.sh`, `examples/`) and publishes a GitHub release. `install.sh`
verifies `SHA256SUMS` before installing when the file is present, and supports
both a source checkout (`target/release/`) and the flat release tarball
layout. When changing the installer or the release layout, update this section
and the installation chapter of `README.md` in the same pull request.
