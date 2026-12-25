# eddie-rs

A defensive Rust rewrite of a Linux VPN client inspired by Eddie/AirVPN. The project is distributed under **GPLv3 or later**, like the Eddie it is inspired by.

> **Language:** this documentation is also available in [French](README.fr.md). English is the default documentation language; see [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md) to add a translation.

> **Status: functional, validated with a real AirVPN account on a real Fedora 45 VM**: login, real manifest (252 servers, 3 WireGuard UDP modes), profile generation with an account key, real WireGuard handshake and IPv4/IPv6 exit via AirVPN, automatic fastest-server selection, default key management. The helper was also validated on the VM (full apply and cleanup, default route preserved). This is not yet a full Eddie replacement (no GUI, no OpenVPN).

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

## MVP features

- validation of standard WireGuard `.conf` profiles, with a single `[Peer]`;
- 32-byte Base64 keys, addresses/CIDR, MTU, `ListenPort`, keepalive and numeric-IP endpoint;
- rejection of unknown or active directives: `PostUp`, `PostDown`, `PreUp`, `PreDown`, `SaveConfig`, `Table` and user-supplied `FwMark`;
- connect, disconnect and status through a dedicated root helper restricted to a single UID;
- mandatory DNS, covered by `AllowedIPs` and restored on disconnect;
- IPv4/IPv6 routes exclusively in the dedicated table, never replacing the main table;
- `--keep-lan` option: directly-connected subnets, discovered by the root helper itself, stay outside the tunnel (LAN wins on exact prefix match, nftables accept rules with the kill switch);
- optional, atomic nftables Network Lock (`--kill-switch`), removed last to preserve a fail-closed state if cleanup fails;
- root state journaled before each command, aggregated rollback and `degraded` status on residual resources;
- `flock` lock preventing two helpers from sharing the same state;
- status distinguishing interface present, recent handshake and degraded state;
- WireGuard configuration passed through `memfd`, with no key file on disk;
- **AirVPN** integration: authentication (`act=user`), server manifest (`act=manifest`), connection authorization (`act=connect`) and generation of a validated profile reusing the existing helper;
- interactive credential setup (`eddie-rs init`, hidden password prompt) and shell completions (`eddie-rs completions`) for bash, zsh and fish, with one-command installation (`completions <shell> --install`, system-wide via sudo or `--user` without root, distribution-specific target directories probed automatically);
- **default WireGuard key** selected from the account's existing keys (`eddie-rs profiles`, `eddie-rs profiles default <name>` / `--clear`), persisted in the configuration;
- **automatic server selection**: `eddie-rs connect` connects to the fastest server (measured RTT via bounded concurrent `ping` probes, load-heuristic fallback), `eddie-rs connect ch` restricts to a country;
- **account information** (`eddie-rs account`): login, subscription expiration, key addresses and DNS — read-only, never any private key;
- **runtime internationalization**: all user-facing strings are English in the source and translated at runtime (French catalog included); the language is detected from `EDDIE_RS_LANG`/`LC_ALL`/`LC_MESSAGES`/`LANG`;
- **logging** for debugging: `-v`/`-vv`/`-vvv` on stderr and `--log-file <path>` (mode `0600`), without any secret;
- CI workflow (format, clippy `-D warnings`, tests, release build) and contribution guide in `CONTRIBUTING.md`;
- AirVPN bootstrap with **pinned** RSA key, manifest key rotations refused by default, no HTTP redirect followed, bounded responses and strict XML;
- credentials and key cache in `0600` with `O_NOFOLLOW`, secrets zeroized;
- unit tests with a fake system executor, a mock AirVPN server replaying the encrypted protocol and E2E in a disposable namespace.

## Runtime prerequisites

- Linux with WireGuard in the kernel;
- `iproute2`, `wireguard-tools` and `systemd-resolved`;
- `nftables` only if the Network Lock is used;
- a dedicated group, e.g. `eddie-rs`, to authorize the socket without giving root to users.

## Building and testing with Podman

No Rust installation is needed on the host. The build image is pinned by version and by digest in `Containerfile`, and the Cargo dependencies are locked in `Cargo.lock`.

```bash
./scripts/podman-test.sh       # unit tests, mock AirVPN and CLI
./scripts/podman-e2e.sh        # tunnel, DNS, routes, keep-lan and nftables in a disposable namespace
./scripts/podman-build.sh      # release binaries with Cargo.lock
```

The E2E pass starts a private D-Bus bus and `systemd-resolved`, generates disposable keys, connects with `--kill-switch`, checks the interface, routes, DNS and nftables, then disconnects and checks removal. A pre-existing LAN route overlapping `AllowedIPs` must remain intact in the main table. A dedicated scenario connects with `--keep-lan --kill-switch` and checks that the connected subnet is copied into the dedicated table via its physical device, that the default route goes through the tunnel, that the Network Lock explicitly allows the discovered subnet, and that disconnect removes the copy while leaving the original main-table route intact. The host network is not modified.

The binaries are then produced in `target/release/`:

- `eddie-rs`;
- `eddie-rs-helper`.

## Installation

### One-command installer

From a source checkout:

```bash
./install.sh
```

The script is idempotent and uses `sudo` only for the installation steps:

- builds the release binaries with Podman if they are missing (no global Rust installation);
- verifies `SHA256SUMS` next to the binaries when present;
- checks the runtime dependencies (`ip`, `resolvectl`, `wg`);
- installs the binaries, creates the `eddie-rs` system group and adds your user to it;
- writes `/etc/eddie-rs/helper.toml` (`root:root`, mode `0644`) with the detected GID/UID — an existing file is never overwritten;
- installs and enables the provided systemd service;
- installs the bash/zsh/fish completions when the target directories exist;
- copies `examples/airvpn.toml` and `examples/airvpn-credentials.toml` (mode `0600`) into `~/.config/eddie-rs/` when absent.

Then reconnect your user session (group membership) and run `eddie-rs init` (see below).

### Manual installation

Adapt the paths to your distribution. The following commands are an example, not an automatic installer.

```bash
sudo install -m 0755 target/release/eddie-rs /usr/local/bin/eddie-rs
sudo install -m 0755 target/release/eddie-rs-helper /usr/local/sbin/eddie-rs-helper
sudo install -d -m 0755 /etc/eddie-rs
sudo groupadd --system eddie-rs
sudo usermod -a -G eddie-rs "$USER"
```

Create `/etc/eddie-rs/helper.toml` as `root:root` with mode `0644`, replacing the values with those of your system:

```toml
socket_path = "/run/eddie-rs/helper.sock"
socket_gid = 998
allowed_uids = [1000]
```

- `socket_gid`: GID of the `eddie-rs` group (`getent group eddie-rs`);
- `allowed_uids`: exactly one user UID (`id -u`); the helper is dedicated to that user.

Then install the provided service:

```bash
sudo install -m 0644 examples/eddie-rs-helper.service /etc/systemd/system/eddie-rs-helper.service
sudo systemctl daemon-reload
sudo systemctl enable --now eddie-rs-helper.service
```

Reconnect your user session after being added to the group.

## Usage

### Command overview

| Command | Description |
|---|---|
| `eddie-rs init [--login <login>] [--password-stdin] [--force] [--no-login]` | Write the AirVPN credentials (hidden prompt), then authenticate |
| `eddie-rs login` | Authenticate and cache the manifest and the account keys |
| `eddie-rs servers [--country <code>] [--search <text>] [--limit <n>] [--refresh]` | List AirVPN servers in a table, with filters |
| `eddie-rs connect [server\|cc] [--key <name>] [--port <udp>] [--keep-lan] [--kill-switch]` | Connect: fastest server overall, fastest in country `cc`, or a given server |
| `eddie-rs connect --profile <file> [--keep-lan] [--kill-switch]` | Connect with a local WireGuard `.conf` profile |
| `eddie-rs disconnect` | Remove the tunnel and restore DNS, routes and firewall |
| `eddie-rs status` | Show the tunnel state without revealing keys |
| `eddie-rs validate --profile <file>` | Validate a local `.conf` profile without connecting |
| `eddie-rs profiles` | List the account's WireGuard keys and the default marker |
| `eddie-rs profiles default <name> \| --clear` | Set or clear the default WireGuard key |
| `eddie-rs account` | Show account information (read-only, no secrets) |
| `eddie-rs completions <bash\|zsh\|fish> [--install] [--user]` | Generate or install a shell completion script |

Global options: `--socket <path>` (helper Unix socket, default `/run/eddie-rs/helper.sock`), `--config <file>` (AirVPN configuration file, default `~/.config/eddie-rs/airvpn.toml`, `$XDG_CONFIG_HOME` respected), `-v`/`-vv`/`-vvv` (logging verbosity) and `--log-file <path>` (debug log file, mode `0600`).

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

`connect` options: `--key <name>` (AirVPN key name; default: the `key` configuration setting, else `Default`, else the only available key; duplicated keys are refused), `--port <udp>` (default: first WireGuard mode of the manifest), `--keep-lan`, `--kill-switch`. `--profile` conflicts with the server argument.

**Automatic selection.** With no argument, or with a 2-letter country code, `connect` selects the server automatically among usable candidates (valid entry IPs, not flagged as closed). Selection ranks by **measured RTT**: the `ping` binary probes a shortlist of 12 servers concurrently, each probe bounded to a few seconds, without a shell and without root. If `ping` is unavailable or no probe answers, a **load heuristic** falls back (fewest current users, then highest AirVPN base score). The chosen server, country and selection reason are printed. Automatic selection requires a determined key: `--key`, the configured default (see below), or the account's only key. "Fastest" approximates "nearest": no geographic distance data is used, only network latency.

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

### Shell completions: `completions`

```bash
eddie-rs completions bash                 # print the script to stdout
eddie-rs completions zsh --install        # install system-wide (re-runs through sudo if needed)
eddie-rs completions fish --install --user   # install for the current user only, no root
```

Installation probes several standard target directories to handle distribution variants: bash (`/usr/share/bash-completion/completions`, `/etc/bash_completion.d`), zsh (`/usr/share/zsh/site-functions`, `/usr/local/share/zsh/site-functions`; user: `~/.zfunc` with an `fpath` note), fish (`/usr/share/fish/vendor_completions.d`, `/etc/fish/completions`; user: `~/.config/fish/completions`). User installation respects `XDG_DATA_HOME`/`XDG_CONFIG_HOME`.

### Internationalization and logging

All user-facing strings are **English in the source** and translated at runtime; a **French** catalog is included. The language is detected at startup from `EDDIE_RS_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG` (values starting with `fr` select French, anything else English). See [docs/TRANSLATIONS.md](docs/TRANSLATIONS.md) to contribute another language.

Logging helps debug future issues: `-v` (info), `-vv` (debug), `-vvv` (trace) on stderr, `--log-file <path>` writes debug-level events to a file created in mode `0600`; `RUST_LOG` overrides the directives. **Never** any credential, key, XML body or IPC payload is logged — only hosts, timings, counts and selection decisions.

### `--keep-lan` semantics

Disabled by default. When enabled:

- the **root helper discovers the directly-connected subnets itself** (`ip -o route show table main scope link`, IPv4 and IPv6) before any firewall or route change; the client supplies no prefix. Discovery is capped at 64 subnets, deduplicated, excludes the tunnel interface and validates device names;
- each discovered subnet is added to the **dedicated routing table 51820 via its physical device**, so LAN traffic stays outside the tunnel while the default route goes through the tunnel;
- **LAN wins on an exact prefix match**: if a discovered subnet exactly matches an `AllowedIP`, no tunnel route is added for that prefix;
- with `--kill-switch`, the nftables Network Lock gets an **accept rule per discovered subnet** (`oifname != "eddie-rs0" ip/ip6 daddr <subnet> accept`), in addition to loopback, the tunnel interface and the marked WireGuard flow to the endpoint;
- all these routes are recorded in the root state and removed on `disconnect`; the original main-table routes are never modified.

Only directly-connected (`scope link`) subnets are preserved: a LAN reachable through a gateway is not.

### Other commands

```bash
eddie-rs validate --profile ~/.config/eddie-rs.conf # validate a profile without connecting
eddie-rs status                                     # state table
eddie-rs disconnect
eddie-rs completions bash                           # generate a completion script
```

`status` distinguishes four states: connected (recent handshake), interface present awaiting handshake, disconnected, and degraded (residual resources after a failed cleanup — re-run `disconnect`).

**Warning:** the Network Lock applies `policy drop` and only allows, outside the tunnel, loopback, the marked WireGuard flow to the endpoint IP and UDP port, and — with `--keep-lan` — the discovered directly-connected subnets. It can cut access to the LAN, DHCP and other services. Test it first in a disposable environment and keep an out-of-tunnel recovery means.

## Local WireGuard profiles

The profile must be a regular file owned by you, in `0600`, with no symbolic link:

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
- **validated on the real service with a real account** (Fedora 45 VM): login, real manifest (252 servers, 3 WireGuard UDP modes), profile generation with an account key, real WireGuard handshake, bidirectional traffic and IPv4/IPv6 exits via the chosen server (AirVPN ranges); the AirVPN DNS is applied by resolvectl.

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

See [SECURITY.md](SECURITY.md) (French version: [SECURITY.fr.md](SECURITY.fr.md)). Kernel, nftables and systemd-resolved behavior was validated in the provided E2E namespace **and on a real Fedora 45 VM** (full apply and cleanup of a dummy tunnel, default route preserved), and the AirVPN flow was validated against the **real service with a real account** (login, 252-server manifest, profile generation, WireGuard handshake, IPv4/IPv6 exits). Still to test in real conditions: the Network Lock (`--kill-switch`) on a real machine, NetworkManager and the hardened systemd service.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): Podman-based build/test workflow, the CI checks that must stay green (`.github/workflows/ci.yml`), the i18n catalog rules and the non-negotiable security rules. The CI workflow and this documentation must be updated together with any evolution of the development process.

## License and attribution

Eddie is Copyright (C) 2014-2026 AirVPN and distributed under GPLv3. This project is an independent rewrite inspired by its behavior, provided under GPLv3 or later. See `LICENSE`.
