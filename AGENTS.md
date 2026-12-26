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
bash scripts/podman-test.sh    # fmt, clippy -D warnings, full test suite
bash scripts/podman-e2e.sh     # privileged E2E: helper, WireGuard, DNS, nftables
bash scripts/podman-build.sh   # static musl release binaries in target/release/
bash scripts/security-check.sh # static security tripwires
```

Before finishing any change: `cargo fmt`, `cargo clippy --all-targets -- -D
warnings`, full `cargo test --all-targets`, and `scripts/podman-e2e.sh` when
touching the helper, IPC, routing, DNS or firewall. Also run
`bash scripts/security-check.sh` and `cargo test --test security` when
touching security-sensitive code. CI (`.github/workflows/`: ci.yml,
security.yml, release.yml) must stay green and be updated when the process
evolves; security invariants live in `scripts/security-check.sh` and
`tests/security.rs` and must be updated with any security property change.
Keep `README.md`, `SECURITY.md`, `docs/TECHNICAL.md` and the documented test
counts in sync with behavior changes.

## Architecture

- `src/main.rs` — CLI entry point, command implementations.
- `src/cli.rs` — clap command builder shared by the binary, completion
  generator and tests.
- `src/helper/` — root helper (single UID via `SO_PEERCRED`, no shell, fixed
  executable paths, journaled state, fail-closed cleanup).
- `src/helper/ebpf.rs` — fixed hand-assembled eBPF socket-marking program
  for application split tunneling and inverse split tunneling (23
  instructions, comm buffer pre-zeroed for kernel 6.1 strscpy semantics;
  legacy BPF_PROG_ATTACH with kept fds; attach guarded by BPF_PROG_QUERY —
  the socket-creation slot must be verified empty, existing attachments are
  never replaced blindly — then attached with BPF_F_ALLOW_OVERRIDE so later
  default flags=0 attaches are refused with EPERM; the mark constant
  `0xca6d` / `0xca6e` and the allowed-UID gate are patched in by the helper,
  never user input; comm matching is best-effort inside the dedicated UID,
  see issue #6).
- `src/helper/wireguard.rs` — tunnel apply/cleanup: dedicated routing table,
  policy rules (full-tunnel diversion 32764, application diversion, inverse
  split exclude pair 32760/32761 with fail-closed `unreachable`), Network
  Lock and full-tunnel DNS redirect (nftables, with a `meta mark != 0xca6e`
  guard in split mode), uplink DNS pinning in application mode, journaled
  state.
- `src/apps.rs` — application selection for both split-tunnel modes (XDG
  .desktop scan, interactive UI, `apps.toml` for `apps` / `split.toml`
  with key `excluded` for `split`).
- `src/airvpn/` — AirVPN protocol (pinned RSA-4096 bootstrap, fail-closed
  `act=connect`, protected 0600 files).
- `src/selector.rs` — automatic fastest-server selection.
- `src/logging.rs` — dual-sink logging (stderr verbosity + optional 0600
  log file); never logs secrets.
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
- The helper sandbox stays intact: `ProtectSystem=strict` in
  `examples/eddie-rs-helper.service` keeps `/etc` read-only for the helper.
  **The helper never writes system files** — `resolv.conf` included. DNS and
  routing fixes go through netlink/nftables (CAP_NET_ADMIN), not file
  writes. The full-tunnel DNS redirect (`dns_nat` dnat chain) must stay:
  full-tunnel and inverse-split modes only (never application mode), built
  from the validated profile DNS servers and the trust-checked `resolv.conf`
  parse, no leak to the uplink resolver, no redirect for loopback stubs,
  with a `meta mark != 0xca6e` guard on the dnat rules in inverse-split
  mode so excluded applications keep resolving directly, table journaled
  and removed on disconnect. The inverse-split exclude rules must keep
  their fail-closed `unreachable` companion (priority 32761) so marked
  traffic never falls through into the tunnel, and the split mark `0xca6e`
  must stay distinct from the WireGuard mark `0xca6c` and the application
  mark `0xca6d` (a stale marking program must be inert in every other
  mode).
- Never log or print credentials, private/preshared keys, XML bodies or IPC
  payloads. Secret files are written 0600, `O_NOFOLLOW`, atomic rename.
- User-facing strings: English source wrapped in `tr!`/`trf!`, with a catalog
  entry added in the same change (see `CONTRIBUTING.md`).
- Do not commit real account identifiers, key names or exit IPs in docs or
  tests; use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24).
- Releases: binaries are **static musl** (`x86_64-unknown-linux-musl` with
  `-C relocation-model=static`, built in the pinned container or by
  `.github/workflows/release.yml` — never linked against the CI host glibc,
  which breaks older distributions). `Cargo.toml` `version` must match the
  git tag, and `eddie-rs --version` must be verified against the tag before
  publishing. Tagging `v*` triggers the release workflow (tests, static
  build, tarball + `SHA256SUMS`, GitHub release).
- Commits and issues are written in English. Do not commit or push unless
  explicitly asked.

## Workflow (security audit recommendation)

- **Every change to `main` must go through a dedicated branch and a pull
  request.** Direct pushes to `main` are prohibited. `main` is protected:
  required status checks (CI build, security invariants, cargo-audit,
  gitleaks), pull request with one approving review for non-admin actors,
  linear history, no force pushes, no branch deletion.
- Branch names are descriptive (`fix/issue-<n>-<topic>`, `ci/<topic>`,
  `docs/<topic>`). Reference the issue number in the pull request
  description; security fixes are tracked in the GitHub issues.
- Before opening a pull request, run the local gates and keep them green:
  `cargo fmt`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test --all-targets`, `bash scripts/security-check.sh`, and
  `bash scripts/podman-e2e.sh` when touching the helper, IPC, routing, DNS
  or firewall. The reviewer merges the pull request; agents never merge.
