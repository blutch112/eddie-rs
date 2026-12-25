# eddie-rs

[https://github.com/blutch112/eddie-rs](https://github.com/blutch112/eddie-rs) — a defensive Rust rewrite of a Linux VPN client inspired by Eddie/AirVPN, focused on WireGuard (OpenVPN is deliberately out of scope). Distributed under **GPL-3.0-or-later**, like the Eddie it is inspired by.

**The goal: a client that is more secure AND faster than the original Eddie.**

Why more secure than Eddie:

- the AirVPN RSA-4096 bootstrap key is **pinned in the binary** — Eddie accepts a new RSA key delivered by the remote manifest, which lets an on-path attacker substitute their own key and capture credentials;
- the `act=connect` authorization is **fail-closed** — Eddie deliberately ignores its failures;
- a **minimal root helper** (single UID authorized via `SO_PEERCRED`, no shell, fixed executable paths, journaled state, fail-closed cleanup) instead of a full root application;
- WireGuard keys reach the kernel through a **sealed `memfd`** — no key file ever touches the disk;
- **bounded responses and XML** (4 MiB, 200,000 nodes, 64 depth levels, no DTD) and strictly validated profiles;
- credentials, cache and configuration protected (`0600`, `O_NOFOLLOW`, atomic writes, zeroized secrets);
- an optional **nftables Network Lock** (`--kill-switch`), and `--keep-lan` whose LAN discovery happens **helper-side only**.

Why faster than Eddie:

- a **lightweight native Rust CLI binary** — no Qt, no GUI framework, instant startup;
- **automatic fastest-server selection**: `eddie-rs connect` (or `eddie-rs connect ch` for a country) ranks usable servers by measured RTT with bounded concurrent probes;
- **fast disconnect/restore**: routes, DNS and firewall are restored in one pass from the journaled state.

> **Status: functional, validated with a real AirVPN account on real VMs running Fedora 45, Ubuntu 24.04 LTS and Debian 12**: login, real manifest (252 servers, 3 WireGuard UDP modes), profile generation with an account key, real WireGuard handshake and IPv4/IPv6 exits via AirVPN, automatic fastest-server selection (Menkalinan, ~30-40 ms overall; Kaveh for `ch`), default key management. The Network Lock was validated on all three distros with `--keep-lan` (policy drop, endpoint flow allowed, LAN subnet allowed, full restore on disconnect), and NetworkManager coexistence on Fedora 45 Workstation. This is not a full Eddie replacement: no GUI, WireGuard only.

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

The helper **never spawns a shell**. Executables are looked up in fixed system locations, with a minimal `PATH`. Profiles and requests are never logged in cleartext.

## Features

- validation of standard WireGuard `.conf` profiles, with a single `[Peer]`;
- 32-byte Base64 keys, addresses/CIDR, MTU, `ListenPort`, keepalive and numeric-IP endpoint;
- rejection of unknown or active directives: `PostUp`, `PostDown`, `PreUp`, `PreDown`, `SaveConfig`, `Table` and user-supplied `FwMark`;
- connect, disconnect and status through a dedicated root helper restricted to a single UID;
- mandatory DNS, covered by `AllowedIPs` and restored on disconnect;
- IPv4/IPv6 routes exclusively in the dedicated table, never replacing the main table;
- `--keep-lan` option: directly-connected subnets, discovered by the root helper itself, stay outside the tunnel (LAN wins on exact prefix match, nftables accept rules with the kill switch);
- **application split tunneling** (`eddie-rs apps` + `connect --apps`): only the selected applications use the VPN, everything else (DNS included) stays direct. An interactive checkbox list of installed applications (from `.desktop` files), a fixed hand-assembled eBPF program marks the sockets of selected processes by name (comm) at creation, and a `fwmark` policy rule diverts only that traffic into the tunnel table;
- optional, atomic nftables Network Lock (`--kill-switch`), removed last to preserve a fail-closed state if cleanup fails;
- root state journaled before each command, aggregated rollback and `degraded` status on residual resources;
- `flock` lock preventing two helpers from sharing the same state;
- status distinguishing interface present, recent handshake and degraded state;
- WireGuard configuration passed through a sealed `memfd`, with no key file on disk;
- **AirVPN** integration: authentication (`act=user`), server manifest (`act=manifest`), connection authorization (`act=connect`, fail-closed) and generation of a validated profile reusing the existing helper;
- interactive credential setup (`eddie-rs init`, hidden password prompt);
- **default WireGuard key** selected from the account's existing keys (`eddie-rs profiles`, `eddie-rs profiles default <name>` / `--clear`), persisted in the configuration;
- **automatic server selection**: `eddie-rs connect` connects to the fastest server (measured RTT via bounded concurrent `ping` probes, load-heuristic fallback), `eddie-rs connect ch` restricts to a country;
- **account information** (`eddie-rs account`): login, subscription expiration, key addresses and DNS — read-only, never any private key;
- **shell completions** for bash, zsh and fish: pre-generated scripts committed in `examples/completions/`, installed directly by `install.sh` (kept in sync with the CLI by `tests/completions_fresh.rs`, functionally tested by `tests/completions_bash.rs`);
- **runtime internationalization**: all user-facing strings are English in the source and translated at runtime (French catalog included in `src/i18n/catalog/`); the language is detected from `EDDIE_RS_LANG`/`LC_ALL`/`LC_MESSAGES`/`LANG`;
- **logging** for debugging: `-v`/`-vv`/`-vvv` on stderr and `--log-file <path>` (mode `0600`), without any secret;
- AirVPN bootstrap with **pinned** RSA key, manifest key rotations refused by default, no HTTP redirect followed, bounded responses and strict XML;
- credentials and key cache in `0600` with `O_NOFOLLOW`, secrets zeroized;
- 142 tests: unit tests with a fake system executor, a mock AirVPN server replaying the encrypted protocol, CLI/integration tests and a privileged E2E in a disposable namespace;
- CI workflow (format, clippy `-D warnings`, tests), **security workflow** (static tripwires, runtime invariants, `cargo-audit`, gitleaks — see `.github/workflows/security.yml`) and release workflow (tagged `v*` builds, checksums and publishes the release tarball); contribution guide in `CONTRIBUTING.md`.

## Runtime prerequisites

- Linux with WireGuard in the kernel;
- `iproute2`, `wireguard-tools` and `systemd-resolved`;
- `nftables` only if the Network Lock is used;
- kernel **>= 5.8** with **cgroup v2** (`CONFIG_CGROUP_BPF`) only for application split tunneling (`connect --apps`);
- a dedicated group, e.g. `eddie-rs`, to authorize the socket without giving root to users.

## Building and testing with Podman

No Rust installation is needed on the host. The build image is pinned by version and by digest in `Containerfile`, and the Cargo dependencies are locked in `Cargo.lock`.

```bash
./scripts/podman-test.sh       # 118 tests: unit, integration, mock AirVPN and CLI
./scripts/podman-e2e.sh        # tunnel, DNS, routes, keep-lan and nftables in a disposable namespace
./scripts/podman-build.sh      # release binaries with Cargo.lock
```

The E2E pass starts a private D-Bus bus and `systemd-resolved`, generates disposable keys, connects with `--kill-switch`, checks the interface, routes, DNS and nftables, then disconnects and checks removal. A pre-existing LAN route overlapping `AllowedIPs` must remain intact in the main table. A dedicated scenario connects with `--keep-lan --kill-switch` and checks that the connected subnet is copied into the dedicated table via its physical device, that the default route goes through the tunnel, that the Network Lock explicitly allows the discovered subnet, and that disconnect removes the copy while leaving the original main-table route intact. The host network is not modified.

The binaries are then produced in `target/release/`:

- `eddie-rs`;
- `eddie-rs-helper`.

## Installation

### From a release tarball (recommended)

Download the tarball and its checksum file from the [releases page](https://github.com/blutch112/eddie-rs/releases), replacing `<version>` with the release tag (e.g. `v0.2.0`):

```bash
curl -LO https://github.com/blutch112/eddie-rs/releases/download/<version>/eddie-rs-<version>-x86_64-unknown-linux-gnu.tar.gz
curl -LO https://github.com/blutch112/eddie-rs/releases/download/<version>/SHA256SUMS
sha256sum -c SHA256SUMS
tar xzf eddie-rs-<version>-x86_64-unknown-linux-gnu.tar.gz
cd eddie-rs-<version>
./install.sh
```

The tarball contains the two binaries, `install.sh`, `examples/` and a `SHA256SUMS` file for the binaries, which `install.sh` verifies again before installing. This flat layout was verified end-to-end, including the checksum check.

### From a source checkout

```bash
./install.sh
```

If the release binaries are missing, the script builds them with Podman first (no global Rust installation).

### What `install.sh` does

In both cases the script is idempotent and uses `sudo` only for the installation steps:

- verifies `SHA256SUMS` next to the binaries when present;
- checks the runtime dependencies (`ip`, `resolvectl`, `wg`);
- installs the binaries (`/usr/local/bin/eddie-rs`, `/usr/local/sbin/eddie-rs-helper`);
- creates the `eddie-rs` system group, adds your user to it, and writes `/etc/eddie-rs/helper.toml` (`root:root`, mode `0644`) with the detected GID and your UID in `allowed_uids` — an existing file is never overwritten (the helper serves exactly one UID);
- installs and enables the provided systemd service;
- installs the three pre-generated completion scripts (mode `0644`) into the first existing probed directory: bash (`/usr/share/bash-completion/completions` or `/etc/bash_completion.d`), zsh (`/usr/share/zsh/site-functions` or `/usr/local/share/zsh/site-functions`), fish (`/usr/share/fish/vendor_completions.d` or `/etc/fish/completions`);
- copies `examples/airvpn.toml` and `examples/airvpn-credentials.toml` (mode `0600`) into `~/.config/eddie-rs/` when absent.

Then reconnect your user session (group membership) and run `eddie-rs init` (see below).

## Usage

### Command overview

| Command | Description |
|---|---|
| `eddie-rs init [--login <login>] [--password-stdin] [--force] [--no-login]` | Write the AirVPN credentials (hidden prompt), then authenticate |
| `eddie-rs login` | Authenticate and cache the manifest and the account keys |
| `eddie-rs servers [--country <code>] [--search <text>] [--limit <n>] [--refresh]` | List AirVPN servers in a table, with filters |
| `eddie-rs connect [server\|cc] [--key <name>] [--port <udp>] [--keep-lan] [--kill-switch] [--apps]` | Connect: fastest server overall, fastest in country `cc`, or a given server |
| `eddie-rs connect --profile <file> [--keep-lan] [--kill-switch] [--apps]` | Connect with a local WireGuard `.conf` profile |
| `eddie-rs disconnect` | Remove the tunnel and restore DNS, routes and firewall |
| `eddie-rs status` | Show the tunnel state without revealing keys |
| `eddie-rs validate --profile <file>` | Validate a local `.conf` profile without connecting |
| `eddie-rs profiles` | List the account's WireGuard keys and the default marker |
| `eddie-rs profiles default <name> \| --clear` | Set or clear the default WireGuard key |
| `eddie-rs account` | Show account information (read-only, no secrets) |
| `eddie-rs apps` | Interactive checkbox list of installed applications to route via the VPN |
| `eddie-rs apps list \| enable <names...> \| disable <names...> \| clear` | Show or edit the application selection |

Global options: `--socket <path>` (helper Unix socket, default `/run/eddie-rs/helper.sock`), `--config <file>` (AirVPN configuration file, default `~/.config/eddie-rs/airvpn.toml`, `$XDG_CONFIG_HOME` respected), `-v`/`-vv`/`-vvv` (logging verbosity: info, debug, trace) and `--log-file <path>` (debug log file, mode `0600`).

### First-time setup: `init` and `login`

```bash
eddie-rs init
# Asks for the AirVPN login and password (hidden prompt, never echoed nor logged),
# writes ~/.config/eddie-rs/airvpn-credentials.toml (mode 0600), then authenticates.
```

`init` options:

- `--login <login>`: provide the login non-interactively (required when `--password-stdin` is used);
- `--password-stdin`: read the password from stdin instead of the terminal (for scripts);
- `--force`: replace an existing credentials file (otherwise `init` refuses);
- `--no-login`: only write the credentials file, without authenticating afterwards.

```bash
eddie-rs login       # authenticate and cache the manifest + keys
eddie-rs servers     # list the servers from the cache
```

`login` fetches the manifest and the user node **before any write**, then persists them as a pair (the user node first, the manifest last) so two cache generations are never mixed. It displays a summary table (authentication, WireGuard key names, server/mode counts) and warns when the server requests re-authentication (`force_reauth_ts`).

### Listing servers: `servers`

```bash
eddie-rs servers                    # all servers from the cached manifest
eddie-rs servers --country de       # filter by country code (e.g. de, nl, ch)
eddie-rs servers --search aldebaran # substring on name or city, case-insensitive
eddie-rs servers --limit 10         # cap the number of rows displayed
eddie-rs servers --refresh          # reload the manifest for display only (never persisted)
```

The output prints the WireGuard UDP ports, then a table (server, country, city, entry IP, status: available / unavailable / invalid entry), then the count of shown/matched/total servers. `--refresh` does not write the cache: only `login` persists the manifest **and** the keys of the same generation. In normal mode, a stale manifest (`next_update` exceeded) **blocks** `connect`; only `skip_connect_check = true` allows working offline with an old cache.

### Connecting: `connect`

```bash
eddie-rs connect                                   # fastest server overall (needs a default key)
eddie-rs connect ch                                # fastest server in Switzerland
eddie-rs connect Aldebaran                         # a specific server
eddie-rs connect Aldebaran --key <key-name> --port 443   # choose the account key and UDP port
eddie-rs connect Aldebaran --keep-lan              # keep directly-connected LAN subnets outside the tunnel
eddie-rs connect Aldebaran --kill-switch           # enable the nftables Network Lock
eddie-rs connect --profile ~/.config/eddie-rs.conf # local .conf profile instead of an AirVPN server
eddie-rs status
eddie-rs disconnect
```

`connect` options: `--key <name>` (AirVPN key name; default: the `key` configuration setting, else `Default`, else the only available key; duplicated keys are refused), `--port <udp>` (default: first WireGuard mode of the manifest), `--keep-lan`, `--kill-switch`, `--apps` (application split tunneling, see below; conflicts with `--kill-switch` and `--keep-lan`). `--profile` conflicts with the server argument.

**Automatic selection.** With no argument, or with a 2-letter country code, `connect` selects the server automatically among usable candidates (valid entry IPs, not flagged as closed). Selection ranks by **measured RTT**: the `ping` binary probes a shortlist of 12 servers concurrently, each probe bounded to a few seconds, without a shell and without root. If `ping` is unavailable or no probe answers, a **load heuristic** falls back (fewest current users, then highest AirVPN base score). The chosen server, country and selection reason are printed. Automatic selection requires a determined key: `--key`, the configured default (see below), or the account's only key. "Fastest" approximates "nearest": no geographic distance data is used, only network latency. Validated on the real service: Menkalinan selected overall at 31.5 ms, Kaveh at 54.6 ms for country `ch`.

Before connecting, the client checks that the cached keys belong to the configured account, that the manifest is fresh, and asks AirVPN for connection authorization (`act=connect`, **fail-closed**: unreadable credentials, network error or unexpected answer block the connection; only the explicit troubleshooting setting `skip_connect_check = true` overrides this).

### Profiles and default key: `profiles`

```bash
eddie-rs profiles                     # list the account's WireGuard keys (name, default, IPs, DNS)
eddie-rs profiles default Yoga        # use the "Yoga" key by default (persisted in airvpn.toml)
eddie-rs profiles default --clear     # remove the default
```

The default key is stored as `key = "<name>"` in the configuration file (rewritten mode `0600`, other settings and comments preserved) and is used by every `connect` without `--key`. The name must match an existing key of the cached account node. The AirVPN API is **read-only**: keys cannot be created or renamed remotely; only the local default selection is modifiable.

### Account information: `account`

```bash
eddie-rs account
```

Displays the login, subscription expiration, last authentication timestamp and the WireGuard keys table (addresses and DNS, default marker). **Private and preshared keys are never displayed.** Remote modification is not supported by the AirVPN API; use `profiles default` for the local default key.

### `--keep-lan` semantics

Disabled by default. When enabled:

- the **root helper discovers the directly-connected subnets itself** (`ip -o route show table main scope link`, IPv4 and IPv6) before any firewall or route change; the client supplies no prefix. Discovery is capped at 64 subnets, deduplicated, excludes the tunnel interface and validates device names;
- each discovered subnet is added to the **dedicated routing table 51820 via its physical device**, so LAN traffic stays outside the tunnel while the default route goes through the tunnel;
- **LAN wins on an exact prefix match**: if a discovered subnet exactly matches an `AllowedIP`, no tunnel route is added for that prefix;
- with `--kill-switch`, the nftables Network Lock gets an **accept rule per discovered subnet** (`oifname != "eddie-rs0" ip/ip6 daddr <subnet> accept`), in addition to loopback, the tunnel interface and the marked WireGuard flow to the endpoint;
- all these routes are recorded in the root state and removed on `disconnect`; the original main-table routes are never modified.

Only directly-connected (`scope link`) subnets are preserved: a LAN reachable through a gateway is not.

### Application split tunneling: `apps` and `connect --apps`

By default the tunnel carries **all** traffic. With `--apps`, only the applications you selected use the VPN; everything else — including DNS — stays on the direct connection.

```bash
eddie-rs apps                    # interactive checkbox list of installed applications
eddie-rs apps list               # table: application, process name, VPN yes/no
eddie-rs apps enable firefox chromium
eddie-rs apps disable chromium
eddie-rs apps clear
eddie-rs connect --apps          # connect: only selected applications use the VPN
eddie-rs connect ch --apps       # works with automatic server selection too
```

How it works:

- `eddie-rs apps` scans the standard XDG `.desktop` directories and shows an interactive checkbox list (requires a terminal). The selection (process names) is saved in `apps.toml` next to your AirVPN configuration, mode `0600`.
- On `connect --apps`, the root helper loads a **fixed, hand-assembled eBPF program** (16 instructions, no user-supplied bytecode) and attaches it to the root cgroup v2 at the socket-creation hook. For every new socket, the program looks up the process name (comm, 15 characters max) in a hash map holding your selection and, on match, sets the socket mark `0xca6d`.
- A policy rule `fwmark 0xca6d lookup 51820` (priority 32764, IPv4 and IPv6) diverts only marked traffic into the WireGuard table. Unmarked traffic never touches the tunnel.
- The helper keeps the program and map descriptors open for the session and detaches the program on `disconnect`. The attach uses `BPF_F_ALLOW_OVERRIDE`, so a program left behind by a crashed or restarted helper is **replaced** (never stacked) on the next `connect --apps`.

Limitations, by design:

- matching is on the **process name** (comm), not the binary path: two different binaries with the same process name are treated identically, and wrapper launchers (flatpak, snap, `env` wrappers) may show a different name than expected — check `eddie-rs apps list` (column "Binary (process name)");
- only **new** sockets are marked: restart an application after connecting if it was already running;
- `--apps` refuses `--kill-switch` and `--keep-lan` (the Network Lock would block the direct traffic of non-selected applications); the two features are mutually exclusive;
- DNS stays on the direct connection in app mode: the system resolver is not a selected application. To keep that true for selected applications too, the helper **pins the uplink DNS servers** listed in `resolv.conf(5)` as host routes (/32, /128) via their main-table device (and gateway) in the dedicated table — the same mechanism as `--keep-lan`. Loopback resolvers (the systemd-resolved stub `127.0.0.53`) need no pin: the local table (priority 0) already wins over the fwmark rule. Discovery is best effort per server (cap 8, file ≤ 64 KiB, not group/other-writable), journaled and removed on `disconnect`;
- requires kernel >= 5.8 with cgroup v2; the helper service carries `CAP_BPF` and `CAP_PERFMON` for this feature (see [SECURITY.md](SECURITY.md)).

Validated on the real service (Fedora 45, Ubuntu 24.04 and Debian 12 VMs, real account): a selected test binary exits through the AirVPN IP while a non-selected `curl` keeps the real public IP, across connect/disconnect cycles and helper restarts — including on Debian 12 whose `resolv.conf` points directly at an uplink resolver (uplink mode), thanks to the DNS pinning.

### Other commands

```bash
eddie-rs validate --profile ~/.config/eddie-rs.conf # validate a profile without connecting
eddie-rs status                                     # state table
eddie-rs disconnect
```

`status` distinguishes four states: connected (recent handshake), interface present awaiting handshake, disconnected, and degraded (residual resources after a failed cleanup — re-run `disconnect`).

**Shell completions.** There is no `completions` command by design: the bash/zsh/fish scripts are pre-generated, committed in `examples/completions/` and installed directly by `install.sh` (see [Installation](#installation)). `tests/completions_fresh.rs` fails if a committed script drifts from the CLI definition, and `tests/completions_bash.rs` sources the bash script in a real bash and simulates readline completion at every level, options included — verified functionally on the Fedora 45, Ubuntu 24.04 and Debian 12 VMs. `install.sh` probes several standard target directories per shell and creates the primary one when missing, so completions work across distro variants (e.g. minimal Debian cloud images without zsh/fish installed).

**Warning:** the Network Lock applies `policy drop` and only allows, outside the tunnel, loopback, the marked WireGuard flow to the endpoint IP and UDP port, and — with `--keep-lan` — the discovered directly-connected subnets. It can cut access to the LAN, DHCP and other services. Test it first in a disposable environment and keep an out-of-tunnel recovery means.

### Internationalization and logging

All user-facing strings are **English in the source** and translated at runtime; a **French** catalog is included in `src/i18n/catalog/`. The language is detected at startup from `EDDIE_RS_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG` (values starting with `fr` select French, anything else English). This documentation is written in English only; to contribute another application language, see [CONTRIBUTING.md](CONTRIBUTING.md) and the catalogs in `src/i18n/catalog/`.

Logging helps debug future issues: `-v` (info), `-vv` (debug), `-vvv` (trace) on stderr, `--log-file <path>` writes debug-level events to a file created in mode `0600`; `RUST_LOG` overrides the directives. **Never** any credential, key, XML body or IPC payload is logged — only hosts, timings, counts and selection decisions.

## Local WireGuard profiles

The profile must be a regular file owned by you, in `0600`, with no symbolic link. The shipped example uses documentation ranges only (endpoint `192.0.2.10`) — never real account data:

```bash
cp examples/wg-example.conf ~/.config/eddie-rs.conf
chmod 600 ~/.config/eddie-rs.conf
# Replace the dummy values with those of your provider.

eddie-rs validate --profile ~/.config/eddie-rs.conf
eddie-rs connect --profile ~/.config/eddie-rs.conf
eddie-rs status
eddie-rs disconnect
```

To enable the Network Lock:

```bash
eddie-rs connect --profile ~/.config/eddie-rs.conf --kill-switch
```

## AirVPN provider (WireGuard only)

The client reproduces Eddie's flow: `act=manifest` for the server and mode list, `act=user` for the account's WireGuard keys/addresses, `act=connect` for the authorization before connecting, then generation of a profile that goes through **exactly the same validations** as local `.conf` profiles and through the same root helper.

### Configuration

`install.sh` copies the example files into `~/.config/eddie-rs/`. To do it manually:

```bash
mkdir -p ~/.config/eddie-rs
cp examples/airvpn.toml ~/.config/eddie-rs/airvpn.toml
cp examples/airvpn-credentials.toml ~/.config/eddie-rs/airvpn-credentials.toml
chmod 600 ~/.config/eddie-rs/airvpn-credentials.toml
# Edit the credentials file with your real AirVPN login/password, or run: eddie-rs init
```

The credentials file is refused if it is a symbolic link, if it does not belong to you or if its permissions are broader than `0600`. The configuration file is also protected (`O_NOFOLLOW`, user-or-root owner, no group/other write) because it controls the bootstrap URLs and the trusted RSA key. The cache (`~/.config/eddie-rs/cache/user.xml`) **contains the account's WireGuard private keys**: it is written in `0600` via a randomly-named temporary file in `O_EXCL` then atomic rename, and must not be shared or committed.

### Bootstrap security choices

Eddie contacts its bootstraps over plain HTTP with an RSA-4096 + AES-256-CBC envelope **without MAC**, and accepts an RSA key replaced by the remote manifest. The AirVPN endpoints do not present a valid TLS certificate for their names/IPs (verified), so strict HTTPS is not usable there as-is. This client:

- **pins the AirVPN RSA-4096 key** shipped with Eddie into the binary: an attacker on the HTTP channel can neither decrypt the credentials nor impersonate the server without breaking RSA/AES;
- **refuses any key rotation proposed by the manifest**, without exception or option: a legitimate rotation is done manually via `rsa_modulus`/`rsa_exponent` (512-byte module required);
- uses the AES session key **only once per contacted host**, follows **no redirect**, accepts only **HTTP 200**, bounds the response size and the number of XML nodes, refuses DTDs and validates the decrypted XML (syntax + semantics) before use;
- offers `require_tls = true` to only use `https://` URLs with strict TLS verification (for a custom bootstrap);
- applies **fail-closed** on `act=connect`: unreadable credentials, network error or unexpected answer block the connection (only `skip_connect_check = true`, an explicit troubleshooting setting, allows overriding);
- sends `version = "305"` by default: this is the **protocol version filtered by AirVPN** ("Incompatible version" otherwise), validated on the real service; update it if AirVPN raises the minimum accepted version. The `software` identifier (`eddie-rs_<version>`) is not filtered by the server.

Residual risk assumed and documented in [SECURITY.md](SECURITY.md): AES-CBC without MAC remains malleable (XML validation is **not** proof of authenticity) and the HTTP channel allows denial of service.

### Differences with Eddie on this flow

- numeric-IP endpoints only: any non-numeric `ips_entry` entry makes the server unusable (no silent filtering that would shift `entry_index`, no DNS resolution);
- endpoints restricted to IPs outside dangerous categories: loopback, private, link-local, broadcast, multicast, ULA and IPv4-mapped are refused (documentation ranges and CGNAT are not filtered); interface addresses must be host `/32` or `/128` IPs, also without loopback, unspecified, multicast or link-local (private addresses are allowed, which is the normal case inside a tunnel);
- bounded XML: DTD refused, 200,000 nodes and 64 nesting levels maximum;
- `entry_index` is interpreted **per address family**, like Eddie, with configurable `entry_ip_layer` (`ipv4-ipv6` by default), and the explicit `support_ipv4`/`support_ipv6` flags are respected;
- the DNS provided by AirVPN is applied by the helper (Eddie removes it from the WireGuard configuration by default);
- key selection without silent fallback: `--key` or configuration `key`, else `Default`, else the only available key; duplicated keys are refused;
- `act=connect` **fail-closed** (see above), with a required `<connect>` root, and the key cache is bound to the account: a `login` different from the configured credentials is refused, **including** with `skip_connect_check` (which only disables the network call);
- manifest freshness is enforced (`next_update`: blocks `connect` in normal mode) and `force_reauth_ts` blocks profile generation;
- the client honestly identifies as `eddie-rs_<version>` in `software` (not filtered by the server, observed on the real service) and sends `version = "305"` by default: **this is the protocol version that is filtered** by AirVPN ("Incompatible version" otherwise), validated on the real service; update it if AirVPN raises the minimum version;
- **validated on the real service with a real account** (Fedora 45, Ubuntu 24.04 LTS and Debian 12 VMs): login, real manifest (252 servers, 3 WireGuard UDP modes), profile generation with an account key, real WireGuard handshake, bidirectional traffic and IPv4/IPv6 exits via the chosen server (AirVPN ranges); the AirVPN DNS is applied by resolvectl; automatic selection measured Menkalinan at ~30-40 ms overall and Kaveh for country `ch`.

## NetworkManager

Coexistence with NetworkManager is validated on Fedora 45 Workstation: NetworkManager stays running and connected while the tunnel is up. The helper configures DNS **per interface** through `resolvectl` (the AirVPN servers on `eddie-rs0`, with the `~.` routing domain), so it does not conflict with NetworkManager's own DNS configuration, and `disconnect` reverts everything.

## Intentional differences with Eddie

- a single peer and numeric-IP endpoint, without DNS resolution;
- mandatory DNS to avoid a silent leak;
- profile `AllowedIPs` preserved instead of being globally overwritten;
- fixed `FwMark` and routing table, reserved for the helper;
- marked policy routing instead of taking over all of Eddie's custom routes;
- **`--keep-lan` instead of manual LAN routes**: the directly-connected subnets are discovered by the root helper itself;
- **OpenVPN is out of scope**: the project deliberately stays focused on WireGuard;
- not yet: blocking handshake wait in `connect`, GUI, SSH/SSL tunnels or automatic update.

## Security and limits

See [SECURITY.md](SECURITY.md) for the full threat model. Validated: 124 tests under Podman (clippy `-D warnings`, `cargo fmt --check` clean), the privileged E2E namespace (WireGuard, DNS, routes, nftables, keep-lan), and a real AirVPN account on real Fedora 45, Ubuntu 24.04 and Debian 12 VMs — including the Network Lock with `--keep-lan`, NetworkManager coexistence, automatic server selection, and the flat release tarball installation with its `SHA256SUMS` check. Honest remaining limits: no GUI; the helper serves a single UID by design; the AES-CBC-without-MAC malleability of the AirVPN bootstrap protocol (details in [SECURITY.md](SECURITY.md)). All examples and tests use documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) — never real account data.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): the Podman-based build/test workflow, the CI checks that must stay green (`.github/workflows/ci.yml`), the security non-regression workflow (`.github/workflows/security.yml`: static tripwires, runtime invariants, dependency audit, secret scanning), the release workflow (`.github/workflows/release.yml`, triggered by `v*` tags), the i18n catalog rules (`src/i18n/catalog/`) and the non-negotiable security rules. This documentation is written in **English only**; application translations are contributed through the catalogs in `src/i18n/catalog/`. The CI workflow, the release workflow and this documentation must be updated together with any evolution of the development process.

## License and attribution

Eddie is Copyright (C) 2014-2026 AirVPN and distributed under GPLv3. This project is an independent rewrite inspired by its behavior, provided under **GPL-3.0-or-later**. See `LICENSE`. Repository: [https://github.com/blutch112/eddie-rs](https://github.com/blutch112/eddie-rs).
