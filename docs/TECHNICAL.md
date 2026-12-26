# Technical documentation

Implementation details for contributors and curious users. For day-to-day use,
see [README.md](../README.md); for the threat model, see
[SECURITY.md](../SECURITY.md); for building and contributing, see
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Architecture

```text
eddie-rs (user UID)
    │ line-delimited JSON, 64 KiB maximum
    ▼
Unix socket /run/eddie-rs/helper.sock
    │ SO_PEERCRED + a single allowed UID
    ▼
eddie-rs-helper (root, reduced capabilities)
    ├── ip : link, addresses, MTU, routes and policy routing
    ├── wg : kernel WireGuard configuration
    ├── resolvectl : per-interface DNS and restoration
    └── nft : optional Network Lock
```

The helper **never spawns a shell**. Executables are looked up in fixed system
locations, with a minimal `PATH`. Profiles and requests are never logged in
cleartext. The service unit pins the capability set
(`CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_BPF CAP_PERFMON`, enforced by
`scripts/security-check.sh`) and sets `RuntimeDirectoryPreserve=yes` so the
journaled state survives a service restart.

## Features (implementation notes)

- validation of standard WireGuard `.conf` profiles, with a single `[Peer]`;
- 32-byte Base64 keys, addresses/CIDR, MTU, `ListenPort`, keepalive and
  numeric-IP endpoint;
- rejection of unknown or active directives: `PostUp`, `PostDown`, `PreUp`,
  `PreDown`, `SaveConfig`, `Table` and user-supplied `FwMark`;
- connect, disconnect and status through a dedicated root helper restricted to
  a single UID;
- mandatory DNS, covered by `AllowedIPs` and restored on disconnect;
- IPv4/IPv6 routes exclusively in the dedicated table 51820, never replacing
  the main table;
- root state journaled before each command (`state.json`, mode `0600`),
  aggregated rollback and `degraded` status on residual resources;
- `flock` lock preventing two helpers from sharing the same state;
- WireGuard configuration passed through a sealed `memfd`, with no key file on
  disk;
- credentials and key cache in `0600` with `O_NOFOLLOW`, atomic writes,
  zeroized secrets, including temporary copies (parser maps, encoders,
  generated configuration — best-effort, see `SECURITY.md`);
- runtime internationalization: all user-facing strings are English in the
  source and translated at runtime (French catalog in `src/i18n/catalog/`);
  the language is detected from `EDDIE_RS_LANG`/`LC_ALL`/`LC_MESSAGES`/`LANG`;
- logging for debugging: `-v`/`-vv`/`-vvv` on stderr and `--log-file <path>`
  (mode `0600`), without any secret.

## Building and testing with Podman

No Rust installation is needed on the host. The build image is pinned by
version and by digest in `Containerfile`, and the Cargo dependencies are
locked in `Cargo.lock`.

```bash
./scripts/podman-test.sh       # unit, integration, mock AirVPN and CLI tests
./scripts/podman-e2e.sh        # tunnel, DNS, routes, keep-lan, nftables, app-mode fail-closed
./scripts/podman-build.sh      # release binaries with Cargo.lock
./scripts/security-check.sh    # static security tripwires
```

The E2E pass starts a private D-Bus bus and `systemd-resolved`, generates
disposable keys, connects with `--kill-switch`, checks the interface, routes,
DNS and nftables, then disconnects and checks removal. A pre-existing LAN
route overlapping `AllowedIPs` must remain intact in the main table. A
dedicated scenario connects with `--keep-lan --kill-switch` and checks the
connected subnet handling. An application-mode scenario verifies that
`connect --apps` fails closed and rolls back every resource where bpf(2) is
unavailable (rootless container), and that an empty selection is refused
client-side. A split-mode scenario verifies the same fail-closed rollback
for `connect --split` (interface, exclude rules at priorities 32760/32761,
diversion rule, `dns_nat` table, journaled state), the client-side refusal
of an empty exclusion selection and the `--split`/`--apps` mutual
exclusion. The host network is not modified.

The binaries are produced in `target/release/`: `eddie-rs` and
`eddie-rs-helper`. They are built for `x86_64-unknown-linux-musl` with
`-C relocation-model=static`: fully static, non-PIE executables that run on
any x86_64 Linux distribution regardless of its glibc version. (Rust defaults
to static PIE on musl, which keeps an INTERP segment pointing at the musl
loader and fails to exec on systems without musl; `relocation-model=static`
produces a true static binary. Cargo does not invalidate its cache when
RUSTFLAGS change, so the musl build uses a dedicated `target/musl-static`
directory.) The GitHub release workflow builds the same way and publishes
`eddie-rs-<tag>-x86_64-unknown-linux-musl.tar.gz` plus `SHA256SUMS`.

## Installation details

`install.sh` is idempotent and uses `sudo` only for the installation steps:

- verifies `SHA256SUMS` next to the binaries when present;
- checks the runtime dependencies (`ip`, `resolvectl`, `wg`) and tells the
  user what to install when something is missing;
- installs the binaries (`/usr/local/bin/eddie-rs`,
  `/usr/local/sbin/eddie-rs-helper`);
- creates the `eddie-rs` system group, adds your user to it, and writes
  `/etc/eddie-rs/helper.toml` (`root:root`, mode `0644`) with the detected
  GID and your UID in `allowed_uids` — an existing file is never overwritten
  (the helper serves exactly one UID);
- installs and enables the provided systemd service;
- installs the three pre-generated completion scripts (mode `0644`) into the
  first existing probed directory: bash (`/usr/share/bash-completion/completions`
  or `/etc/bash_completion.d`), zsh (`/usr/share/zsh/site-functions` or
  `/usr/local/share/zsh/site-functions`), fish
  (`/usr/share/fish/vendor_completions.d` or `/etc/fish/completions`);
- copies `examples/airvpn.toml` and `examples/airvpn-credentials.toml`
  (mode `0600`) into `~/.config/eddie-rs/` when absent.

Known limit: the script does not restart an already-running helper after an
upgrade — restart it manually (`sudo systemctl restart eddie-rs-helper`) so
the new binary takes over.

## Command reference (detailed)

Global options: `--socket <path>` (helper Unix socket, default
`/run/eddie-rs/helper.sock`), `--config <file>` (AirVPN configuration file,
default `~/.config/eddie-rs/airvpn.toml`, `$XDG_CONFIG_HOME` respected),
`-v`/`-vv`/`-vvv` (logging verbosity) and `--log-file <path>` (debug log file,
mode `0600`).

### `init`

```bash
eddie-rs init
# Asks for the AirVPN login and password (hidden prompt, never echoed nor
# logged), writes ~/.config/eddie-rs/airvpn-credentials.toml (mode 0600),
# then authenticates.
```

Options: `--login <login>` (non-interactive login, required with
`--password-stdin`), `--password-stdin` (read the password from stdin, for
scripts), `--force` (replace an existing credentials file), `--no-login`
(only write the credentials file).

### `login` and `servers`

`login` fetches the manifest and the user node **before any write**, then
persists them as a pair (user node first, manifest last) so two cache
generations are never mixed. It displays a summary table and warns when the
server requests re-authentication (`force_reauth_ts`).

```bash
eddie-rs servers                    # all servers from the cached manifest
eddie-rs servers --country de       # filter by country code
eddie-rs servers --search aldebaran # substring on name or city
eddie-rs servers --limit 10         # cap the displayed rows
eddie-rs servers --refresh          # reload the manifest for display only
```

`--refresh` never persists: only `login` writes the cache. In normal mode, a
stale manifest **blocks** `connect` — an exceeded `next_update` deadline as
well as a missing, zero or negative value (no valid freshness deadline,
issue #14); only `skip_connect_check = true` allows working offline with an
old cache.

### `connect`

```bash
eddie-rs connect                                   # fastest server overall
eddie-rs connect ch                                # fastest server in Switzerland
eddie-rs connect Aldebaran                         # a specific server
eddie-rs connect Aldebaran --key <name> --port 443 # choose key and UDP port
eddie-rs connect Aldebaran --keep-lan              # keep the LAN outside
eddie-rs connect Aldebaran --kill-switch           # Network Lock
eddie-rs connect --apps                            # per-application VPN
eddie-rs connect --profile ~/.config/eddie-rs.conf # local .conf profile
```

Options: `--key <name>` (default: the `key` configuration setting, else
`Default`, else the only available key; duplicated keys are refused),
`--port <udp>` (default: first WireGuard mode of the manifest), `--keep-lan`,
`--kill-switch`, `--apps` (conflicts with `--kill-switch`, `--keep-lan` and
`--split`), `--split` (inverse split tunnel, conflicts with `--kill-switch`
and `--apps`; `--keep-lan` remains allowed).
`--profile` conflicts with the server argument.

**Automatic selection.** With no argument, or with a 2-letter country code,
`connect` ranks usable candidates (valid entry IPs, not flagged as closed) by
**measured RTT**: the `ping` binary probes a shortlist of 12 servers
concurrently, each probe bounded to a few seconds, without a shell and
without root. If `ping` is unavailable or no probe answers, a **load
heuristic** falls back (fewest current users, then highest AirVPN base
score). Automatic selection requires a determined key: `--key`, the
configured default, or the account's only key. "Fastest" approximates
"nearest": only network latency is used, no geographic data.

Before connecting, the client checks that the cached keys belong to the
configured account, that the manifest is fresh, and asks AirVPN for
connection authorization (`act=connect`, **fail-closed**: unreadable
credentials, network error or unexpected answer block the connection; only
the explicit troubleshooting setting `skip_connect_check = true` overrides
this).

### `profiles` and `account`

```bash
eddie-rs profiles                     # list the account's WireGuard keys
eddie-rs profiles default Yoga        # use the "Yoga" key by default
eddie-rs profiles default --clear     # remove the default
eddie-rs account                      # subscription info, no private keys
```

The default key is stored as `key = "<name>"` in the configuration file
(rewritten mode `0600`, other settings and comments preserved). The AirVPN
API is **read-only**: keys cannot be created or renamed remotely.

### `status`

`status` distinguishes four states: connected (recent handshake), interface
present awaiting handshake, disconnected, and degraded (residual resources
after a failed cleanup — re-run `disconnect`).

### Shell completions

There is no `completions` command by design: the bash/zsh/fish scripts are
pre-generated, committed in `examples/completions/` and installed directly by
`install.sh`. `tests/completions_fresh.rs` fails if a committed script drifts
from the CLI definition, and `tests/completions_bash.rs` exercises the
generated bash script functionally in a real bash (every level, options
included).

## `--keep-lan` semantics

Disabled by default. When enabled:

- the **root helper discovers the directly-connected subnets itself**
  (`ip -o route show table main scope link`, IPv4 and IPv6) before any
  firewall or route change; the client supplies no prefix. Discovery is
  capped at 64 subnets, deduplicated, excludes the tunnel interface and
  validates device names;
- each discovered subnet is added to the **dedicated routing table 51820 via
  its physical device**, so LAN traffic stays outside the tunnel while the
  default route goes through the tunnel;
- **LAN wins on an exact prefix match**: if a discovered subnet exactly
  matches an `AllowedIP`, no tunnel route is added for that prefix;
- with `--kill-switch`, the nftables Network Lock gets an **accept rule per
  discovered subnet**, in addition to loopback, the tunnel interface and the
  marked WireGuard flow to the endpoint;
- all these routes are recorded in the root state and removed on
  `disconnect`; the original main-table routes are never modified.

Only directly-connected (`scope link`) subnets are preserved: a LAN reachable
through a gateway is not.

## Application split tunneling (`apps`, `connect --apps`)

By default the tunnel carries **all** traffic. With `--apps`, only the
selected applications use the VPN; everything else stays on the direct
connection.

```bash
eddie-rs apps                    # interactive checkbox list (requires a terminal)
eddie-rs apps list               # table: application, process name, VPN yes/no
eddie-rs apps enable firefox chromium
eddie-rs apps disable chromium
eddie-rs apps clear
eddie-rs connect --apps          # only selected applications use the VPN
```

Mechanism:

- `eddie-rs apps` scans the standard XDG `.desktop` directories and shows an
  interactive checkbox list. The selection (process names) is saved in
  `apps.toml` next to the AirVPN configuration, mode `0600`.
- On `connect --apps`, the root helper loads a **fixed, hand-assembled eBPF
  program** (23 instructions, no user-supplied bytecode) and attaches it to
  the root cgroup v2 at the socket-creation hook. For every new socket, the
  program first checks the current UID against the single `allowed_uids`
  entry of `helper.toml` patched into the bytecode (`bpf_get_current_uid_gid`,
  issue #6): a process of a **different UID is never marked**, whatever its
  name. For processes of the allowed UID, it looks up the process name
  (comm, 15 characters max) in a hash map holding the selection and, on
  match, sets the socket mark `0xca6d`. The comm buffer is pre-zeroed so
  the lookup key is deterministic on every kernel (older kernels use
  `strscpy`, which does not pad the buffer).
- A policy rule `fwmark 0xca6d lookup 51820` (priority 32764, IPv4 and IPv6)
  diverts only marked traffic into the WireGuard table. Unmarked traffic
  never touches the tunnel.
- The helper keeps the program and map descriptors open for the session and
  detaches the program on `disconnect`. Before attaching, it **queries the
  root cgroup socket-creation hook** (`BPF_PROG_QUERY`, no CAP_SYS_ADMIN
  needed) and **fails closed** if any program is already attached there —
  an existing attachment (foreign or stale) is never replaced blindly; the
  error lists the attached program ids for manual detachment (bpftool) or a
  reboot. The attach itself carries `BPF_F_ALLOW_OVERRIDE` (slot verified
  empty): on the kernel's single-slot semantics (a new attach replaces the
  existing program iff the flags match, mismatch → EPERM — verified on
  kernels 6.1/6.8/7.2), a later default flags=0 attach by another component
  is refused with EPERM instead of silently replacing our program.
  `BPF_F_REPLACE` is unusable for this attach type (EINVAL on 6.1/6.8/7.2).
  After a helper crash the stale program stays attached but inert and must
  be detached manually or cleared by a reboot before the next app-mode
  connect.
- **DNS pinning**: a marked process creates its DNS query socket with the
  application mark, so queries to a non-loopback resolver would be diverted
  into the tunnel. The helper therefore pins each non-loopback nameserver of
  `resolv.conf(5)` as a host route (/32, /128) in the dedicated table via its
  main-table device and gateway — the same mechanism as `--keep-lan`.
  Loopback resolvers (the systemd-resolved stub) need no pin: the local table
  (priority 0) already wins. Discovery is best effort per server (cap 8
  servers, file ≤ 64 KiB, not group/other-writable), journaled and removed on
  `disconnect`.

Limitations, by design:

- matching is on the **process name** (comm), not the binary path: wrapper
  launchers (flatpak, snap, `env` wrappers) may show a different name than
  expected — check `eddie-rs apps list` (column "Binary (process name)");
- **comm matching is best-effort, not a security boundary** (issue #6): the
  UID gate confines marking to the dedicated user, but any process of that
  user can rename its comm (`prctl(PR_SET_NAME)`) to impersonate a
  selected application and escape `--apps` routing; 15-byte truncation
  also allows name collisions;
- only **new** sockets are marked: restart an application after connecting if
  it was already running;
- `--apps` refuses `--kill-switch` and `--keep-lan`;
- a selected application can send arbitrary traffic to the pinned resolver
  addresses directly (a /32 surface per server) — accepted and documented in
  [SECURITY.md](../SECURITY.md);
- requires kernel >= 5.8 with cgroup v2; the helper service carries
  `CAP_BPF` and `CAP_PERFMON` for this feature.

## Inverse split tunneling (`split`, `connect --split`)

The inverse of application mode: by default **all** traffic uses the tunnel;
with `--split`, the applications selected with `eddie-rs split` keep the
direct connection.

```bash
eddie-rs split                    # interactive checkbox list (requires a terminal)
eddie-rs split list               # table: application, process name, Outside VPN yes/no
eddie-rs split enable firefox chromium
eddie-rs split disable chromium
eddie-rs split clear
eddie-rs connect --split          # everything through the VPN except the excluded apps
```

The exclusion selection is persisted in `split.toml` (key `excluded`, mode
`0600`) next to `apps.toml`, with the same protections and validation.

Mechanism:

- On `connect --split`, the root helper loads the same **fixed,
  hand-assembled eBPF program** as application mode, with a different mark
  constant patched in: `SPLIT_FW_MARK` `0xca6e` (see `src/helper/ebpf.rs`)
  instead of `0xca6d`. The mark and the allowed-UID gate are constants
  chosen by the helper, never user input; the program stays 23 fixed
  instructions, and the UID gate (issue #6) confines marking to the
  dedicated user.
- Two policy rules per address family keep marked (excluded) traffic on the
  direct connection, at priorities **before** the tunnel diversion rule
  (32764):
  - priority **32760**: `fwmark 0xca6e lookup main` — excluded traffic is
    looked up in the main table (direct connection);
  - priority **32761**: `fwmark 0xca6e unreachable` — **fail-closed
    companion**: when the main-table lookup fails (no direct route), the
    answer is `unreachable` instead of falling through to the tunnel
    diversion rule. An excluded application can never leak into the VPN.
- The tunnel diversion rule keeps its full-tunnel shape
  (`not fwmark 0xca6c lookup 51820`): everything unmarked goes through the
  tunnel, routes and DNS included (`resolvectl` with the `~.` domain, like
  full-tunnel mode).
- **Mark separation (crash safety)**: `0xca6e` is distinct from the
  WireGuard interface mark `0xca6c` and from the application mark `0xca6d`.
  A marking program left behind by a crashed helper is therefore inert in
  every later mode: in full-tunnel mode the diversion rule
  `not fwmark 0xca6c` still matches `0xca6e`-marked sockets and sends them
  into the tunnel (no leak out of the VPN); the next app-mode or split-mode
  attach fails closed with a clear error instead of replacing the stale
  program blindly (issue #6).
- **DNS**: split mode is a full tunnel for everything else, so the
  uplink-mode `dns_nat` redirect exists too — but its rules carry a
  `meta mark != 0xca6e` guard in split mode: the direct DNS queries of
  excluded applications are neither redirected into the tunnel nor
  mis-routed (a redirected query would skip the tunnel table because of the
  mark and leak towards the uplink gateway). On uplink-mode systems
  (`resolv.conf` lists the real resolvers), excluded applications resolve
  directly through the main table. On stub-resolver systems
  (systemd-resolved, `127.0.0.53`), the excluded application queries the
  loopback stub and the **shared** system resolver forwards the query
  through the tunnel resolver: the DNS resolution of excluded applications
  transits the VPN there (documented limitation, see
  [SECURITY.md](../SECURITY.md)); only their IP traffic bypasses the tunnel.
- Both exclude rules and the diversion rule are journaled in the root state
  (one entry per family stands for the exclude pair) and removed on
  `disconnect`; the eBPF program is detached like in application mode.
- `--split` refuses `--kill-switch` (the Network Lock would block the direct
  traffic of excluded applications) and `--apps` (mutually exclusive,
  re-enforced helper-side); an empty selection is refused client-side;
  `--keep-lan` remains allowed (LAN subnets stay outside the tunnel for the
  tunneled traffic too).

Limitations, by design (same as application mode): matching is on the
process name (comm) — best-effort inside the dedicated UID since issue #6:
a same-UID process can spoof an excluded comm and keep the direct route,
while a process of a **different UID can never be marked**; only **new**
sockets are marked (restart excluded applications after connecting),
wrapper launchers may show a different name; requires kernel >= 5.8 with
cgroup v2.

## Local WireGuard profiles

The profile must be a regular file owned by you, in `0600`, with no symbolic
link. The shipped example uses documentation ranges only (endpoint
`192.0.2.10`) — never real account data:

```bash
cp examples/wg-example.conf ~/.config/eddie-rs.conf
chmod 600 ~/.config/eddie-rs.conf
# Replace the dummy values with those of your provider.

eddie-rs validate --profile ~/.config/eddie-rs.conf
eddie-rs connect --profile ~/.config/eddie-rs.conf
```

## AirVPN provider (WireGuard only)

The client reproduces Eddie's flow: `act=manifest` for the server and mode
list, `act=user` for the account's WireGuard keys/addresses, `act=connect`
for the authorization before connecting, then generation of a profile that
goes through **exactly the same validations** as local `.conf` profiles and
through the same root helper.

### Configuration

`install.sh` copies the example files into `~/.config/eddie-rs/`. The
credentials file is refused if it is a symbolic link, if it does not belong to
you or if its permissions are broader than `0600`. The configuration file is
also protected (`O_NOFOLLOW`, user-or-root owner, no group/other write)
because it controls the bootstrap URLs and the trusted RSA key. The cache
(`~/.config/eddie-rs/cache/user.xml`) **contains the account's WireGuard
private keys**: it is written in `0600` via a randomly-named temporary file
in `O_EXCL` then atomic rename, and must not be shared or committed.

### Bootstrap security choices

Eddie contacts its bootstraps over plain HTTP with an RSA-4096 + AES-256-CBC
envelope **without MAC**, and accepts an RSA key replaced by the remote
manifest. The AirVPN endpoints do not present a valid TLS certificate for
their names/IPs (verified), so strict HTTPS is not usable there as-is. This
client:

- **pins the AirVPN RSA-4096 key** shipped with Eddie into the binary: an
  attacker on the HTTP channel can neither decrypt the credentials nor
  impersonate the server without breaking RSA/AES;
- **refuses any key rotation proposed by the manifest**, without exception:
  a legitimate rotation is done manually via `rsa_modulus`/`rsa_exponent`;
- uses the AES session key **only once per contacted host**, follows **no
  redirect**, accepts only **HTTP 200**, bounds the response size and the
  number of XML nodes, refuses DTDs and validates the decrypted XML before
  use;
- offers `require_tls = true` to only use `https://` URLs with strict TLS
  verification (for a custom bootstrap);
- applies **fail-closed** on `act=connect` (see above);
- sends `version = "305"` by default: this is the **protocol version filtered
  by AirVPN** ("Incompatible version" otherwise), validated on the real
  service; update it if AirVPN raises the minimum accepted version.

Residual risk assumed and documented in [SECURITY.md](../SECURITY.md):
AES-CBC without MAC remains malleable (XML validation is **not** proof of
authenticity) and the HTTP channel allows denial of service.

### Differences with Eddie on this flow

- numeric-IP endpoints only: any non-numeric `ips_entry` entry makes the
  server unusable (no silent filtering, no DNS resolution);
- endpoints restricted to IPs outside dangerous categories: loopback,
  private, link-local, broadcast, multicast, ULA and IPv4-mapped are refused;
  interface addresses must be host `/32` or `/128` IPs;
- bounded XML: DTD refused, 200,000 nodes and 64 nesting levels maximum;
- `entry_index` is interpreted **per address family**, like Eddie, with
  configurable `entry_ip_layer` (`ipv4-ipv6` by default), and the explicit
  `support_ipv4`/`support_ipv6` flags are respected;
- the DNS provided by AirVPN is applied by the helper (Eddie removes it from
  the WireGuard configuration by default);
- key selection without silent fallback (see `connect` above);
- `act=connect` **fail-closed**, with a required `<connect>` root, and the
  key cache is bound to the account;
- manifest freshness is enforced (`next_update` blocks `connect` in normal
  mode, including a missing or non-positive deadline) and `force_reauth_ts`
  blocks profile generation;
- the client honestly identifies as `eddie-rs_<version>` in `software`.

## NetworkManager

Coexistence with NetworkManager is validated on Fedora 45 Workstation: the
helper configures DNS **per interface** through `resolvectl` (the AirVPN
servers on `eddie-rs0`, with the `~.` routing domain), so it does not
conflict with NetworkManager's own DNS configuration, and `disconnect`
reverts everything.

## Full-tunnel DNS on uplink-mode systems

The `resolvectl` configuration covers applications that resolve through
systemd-resolved (stub-mode `resolv.conf`, e.g. `127.0.0.53`). On systems
where `resolv.conf(5)` lists the uplink resolvers directly (cloud images,
minimal setups), applications read the file themselves and send their
queries to those uplink servers — which the full-tunnel diversion rule
pushes into the tunnel, where the uplink resolvers never answer.

The helper detects that mode (trust-checked `resolv.conf` parse, same
rules as the application-mode DNS pinning: not group/other-writable,
64 KiB cap, 8 servers cap, loopback skipped) and, in full-tunnel mode
only, adds a `dns_nat` chain to the same atomic nftables transaction:
`type nat hook output priority -100` with `dnat` rules redirecting each
uplink resolver (udp and tcp, port 53, per address family) to the tunnel
DNS server of the same family. Properties:

- **no file is modified**: the helper sandbox (`ProtectSystem=strict`)
  stays intact, and `resolv.conf` is never written by eddie-rs (on
  resolved-managed systems, resolved itself regenerates its own uplink
  file when the tunnel link gets DNS servers — standard behavior);
- **no DNS leak**: queries end up at the tunnel DNS servers through the
  tunnel, never at the uplink resolver;
- conntrack rewrites the replies back to the original resolver address,
  so applications see normal answers;
- a loopback stub triggers no redirect (resolved already routes those
  queries to the tunnel DNS); application mode keeps DNS direct by
  design and creates no table; a family without a tunnel DNS server of
  the same family is skipped rather than redirected to a wrong-family
  address;
- the table is journaled (`firewall` state) and deleted on `disconnect`,
  exactly like the Network Lock.

## Intentional differences with Eddie

- a single peer and numeric-IP endpoint, without DNS resolution;
- mandatory DNS to avoid a silent leak;
- profile `AllowedIPs` preserved instead of being globally overwritten;
- fixed `FwMark` and routing table, reserved for the helper;
- marked policy routing instead of taking over all of Eddie's custom routes;
- **`--keep-lan` instead of manual LAN routes**: the directly-connected
  subnets are discovered by the root helper itself;
- **OpenVPN is out of scope**: the project deliberately stays focused on
  WireGuard;
- not yet: blocking handshake wait in `connect`, GUI, SSH/SSL tunnels or
  automatic update.

## Validation performed

- 174 unit, CLI and integration tests under Podman (clippy `-D warnings`,
  `cargo fmt --check` clean), plus the privileged E2E namespace and the
  static security tripwires — all re-run in CI on every push
  (`.github/workflows/ci.yml`, `.github/workflows/security.yml`);
- real AirVPN account on Fedora 45, Ubuntu 24.04 and Debian 12 VMs: login,
  real manifest (252 servers, 3 WireGuard UDP modes), profile generation,
  real WireGuard handshake, IPv4/IPv6 exits, automatic fastest-server
  selection, Network Lock with `--keep-lan`, NetworkManager coexistence,
  application split tunneling (selected binary exits via AirVPN while
  non-selected traffic stays direct, including on Debian 12 in uplink DNS
  mode), helper restart recovery;
- issue #6 battery on the same three VMs (real `connect --apps`/`--split`
  sessions, server Achernar): cross-UID process with the excluded/selected
  comm no longer marked (UID gate verified on kernels 6.1, 6.8 and 7.2),
  same-UID comm spoofing still marked (documented best-effort limit),
  foreign attachment on the root cgroup socket-creation hook → connect
  fails closed with the query-guard error listing the program id, default
  flags=0 foreign attach refused with EPERM while our program is attached,
  helper crash (`kill -9`) → stale program inert, next connect fails closed
  until manual detach (bpftool) or reboot, deliberate override attach by
  root still replaces our program (documented residual risk);
- full-tunnel DNS validated on Debian 12 (uplink-mode `resolv.conf`:
  dnat redirect created for both families, names resolved through the
  tunnel, `https://example.com` returns 200 through the tunnel,
  `resolv.conf` never written by the helper) and on Ubuntu 24.04 (stub
  mode: no redirect created, resolution through resolved, 200 through
  the tunnel);
- release tarball installation verified in its flat layout with the
  `SHA256SUMS` check.

Honest remaining limits: no GUI; the helper serves a single UID by design;
split-tunnel application matching is best-effort on the process comm inside
that UID (a same-UID process can spoof a selected/excluded name via
`prctl(PR_SET_NAME)` — issue #6; cross-UID marking is impossible since the
UID gate); a privileged process deliberately attaching with the kernel's
override flag can still replace the marking program (root can already
reconfigure routing and nftables); the AES-CBC-without-MAC malleability of
the AirVPN bootstrap protocol (details in [SECURITY.md](../SECURITY.md)).
All examples and tests use documentation IP ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) — never real account data.
