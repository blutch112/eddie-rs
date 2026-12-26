# eddie-rs

A simple, fast and security-focused VPN client for **AirVPN** on Linux.
A modern rewrite of [Eddie](https://github.com/AirVPN/Eddie), **WireGuard only**
(OpenVPN is deliberately out of scope). GPL-3.0-or-later, like Eddie.

## Why eddie-rs?

- **Simple** — one command to install, one command to connect. No GUI, no Qt,
  instant startup.
- **Fast** — connects to the fastest server automatically, restores your
  network instantly on disconnect.
- **Security-first** — your AirVPN credentials are protected by a key pinned
  in the binary (Eddie accepts a key delivered by the server, which an
  attacker on the network can replace to steal them), the connection
  authorization fails closed, and the helper handles the generated
  WireGuard configuration only in memory (sealed memfd). The AirVPN cache
  and user-supplied profiles can hold private keys on disk, always stored
  mode 0600.
- **Proven** — validated with a real AirVPN account on Fedora, Ubuntu and
  Debian.

## Features

- Connect to the **fastest server** automatically, or pick one by name or country
- **Keep your LAN reachable** while connected (`--keep-lan`)
- **Kill switch**: block everything outside the VPN (`--kill-switch`)
- **Per-application VPN**: only the apps you choose use the tunnel (`eddie-rs apps`)
- **Inverse split tunnel**: everything uses the VPN except the apps you exclude (`eddie-rs split`)
- Shell completions for **bash, zsh and fish**, installed automatically
- Interface in **English and French**, detected from your system language
- Also works with your own WireGuard `.conf` profiles (any provider)

## Requirements

Linux with WireGuard in the kernel. The installer checks for the needed tools
(`ip`, `resolvectl`, `wg`) and tells you exactly what to install with your
package manager if something is missing. Per-application VPN and inverse
split tunnel need a recent kernel (>= 5.8).

## Installation

Download the latest tarball from the
[releases page](https://github.com/blutch112/eddie-rs/releases), then
(replace `<version>` with the release tag, e.g. `v0.4.0`):

```bash
curl -LO https://github.com/blutch112/eddie-rs/releases/download/<version>/eddie-rs-<version>-x86_64-unknown-linux-musl.tar.gz
curl -LO https://github.com/blutch112/eddie-rs/releases/download/<version>/SHA256SUMS
sha256sum -c SHA256SUMS
tar xzf eddie-rs-<version>-x86_64-unknown-linux-musl.tar.gz
cd eddie-rs-<version>
./install.sh
```

The binaries are **statically linked** (musl): they run on any x86_64 Linux
distribution, whatever its glibc version.

The script verifies the checksums, installs the binaries and the systemd
service, creates the `eddie-rs` group (reconnect your session afterwards)
and installs the shell completions. From a source checkout, `./install.sh`
works too (it builds with Podman, no Rust installation needed).

## Quick start

```bash
eddie-rs init                  # enter your AirVPN login and password (hidden prompt)
eddie-rs profiles              # list the WireGuard keys of your account
eddie-rs profiles default Yoga # choose the key to use by default (once)
eddie-rs connect               # connect to the fastest server
eddie-rs status                # check the connection
eddie-rs disconnect            # restore your normal network
```

## Commands

| Command | What it does |
|---|---|
| `eddie-rs init` | Save your AirVPN credentials and sign in |
| `eddie-rs login` | Sign in again and refresh the server list |
| `eddie-rs servers [--country cc] [--search text]` | Browse the AirVPN servers |
| `eddie-rs connect [server\|cc]` | Connect: fastest server, fastest in country `cc`, or a named server |
| `eddie-rs connect --profile file.conf` | Connect with your own WireGuard profile |
| `eddie-rs disconnect` | Disconnect and restore everything |
| `eddie-rs status` | Show the connection state |
| `eddie-rs profiles [default name]` | List your account keys, choose the default one |
| `eddie-rs account` | Show your subscription info (never any private key) |
| `eddie-rs apps` | Choose which applications use the VPN |
| `eddie-rs split` | Choose which applications stay outside the VPN |
| `eddie-rs validate --profile file.conf` | Check a profile without connecting |

## Options in practice

**Keep your LAN reachable** — `eddie-rs connect --keep-lan`
Your directly-connected networks (home LAN, printer…) stay outside the tunnel.

**Block everything outside the VPN** — `eddie-rs connect --kill-switch`
If the tunnel drops, nothing leaks. Warning: this can also cut your LAN and
DHCP — test it first and keep a way to recover.

**Only some applications use the VPN** — `eddie-rs apps` then `eddie-rs connect --apps`
Pick the applications from a checkbox list; everything else keeps using your
normal connection. Restart the apps after connecting. Cannot be combined with
`--kill-switch` or `--keep-lan`.

**Everything through the VPN except some applications** — `eddie-rs split` then `eddie-rs connect --split`
The inverse mode: all traffic goes through the tunnel, except the excluded
applications which keep your normal connection. Restart the apps after
connecting. Cannot be combined with `--kill-switch` or `--apps`; `--keep-lan`
remains allowed. Note: on systems using the systemd-resolved stub resolver,
the DNS resolution of excluded applications still goes through the tunnel
resolver (the system resolver is shared) — only their IP traffic bypasses
the VPN. See [SECURITY.md](SECURITY.md) for the full model.

## Learn more

- [SECURITY.md](SECURITY.md) — the full security model and its limits
- [docs/TECHNICAL.md](docs/TECHNICAL.md) — architecture and implementation details
- [CONTRIBUTING.md](CONTRIBUTING.md) — build, test and contribute

## License

GPL-3.0-or-later. Eddie is Copyright (C) 2014-2026 AirVPN; this is an
independent rewrite inspired by its behavior.
[https://github.com/blutch112/eddie-rs](https://github.com/blutch112/eddie-rs)
