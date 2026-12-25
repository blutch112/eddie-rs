# eddie-rs security model

## Boundaries

1. **User profile**: file opened with `O_NOFOLLOW`, current owner, `0600` mode, 64 KiB maximum size, strict parser, one peer, validated keys and numeric-IP endpoint. Each DNS must be covered by an `AllowedIPs` of the same family; loopback is refused.
2. **IPC**: line-delimited JSON limited to 64 KiB, one message per connection, timeout and `SO_PEERCRED`. `allowed_uids` contains exactly one UID; an unauthorized client is refused before its request is read.
3. **Root helper**: fixed interface `eddie-rs0`, mark `51820`, table `51820`, priority `32764` and nftables table `inet eddie_rs`. Path ancestors are root-owned and not writable by group or others. The socket is removed only if its inode is unchanged.
4. **System execution**: no shell, canonical root-owned executables with approved ancestors, minimal environment, 15-second timeout and stderr not returned to the client. `nft` is discovered lazily and required only for the Network Lock.
5. **Secrets**: masked `Debug` structures, zeroization on drop and WireGuard configuration in a sealed `memfd` inherited by `wg`, with no key file on disk.
6. **Root state**: `state.json` in `0600`, written atomically before each command. It records the intent then the routes, rules, DNS, firewall and link to reconcile. No automatic cleanup of an unknown resource is performed. A `flock` on `helper.lock` forbids two concurrent instances.
7. **AirVPN bootstrap**: RSA-4096 public key **pinned** in the binary (size checked in **bits**, not in encoded bytes), rotation proposed by the manifest refused without exception (manual rotation only, 4096 bits required), a fresh AES session key per contacted host, no HTTP redirect followed, only HTTP 200 accepted, response size capped (4 MiB by default, 16 MiB maximum), XML parsed without DTD or entity expansion with a cap of 200,000 nodes **and 64 depth levels** (iterative check), and semantically validated before generating a profile. Credentials and cache (`user.xml` containing the private keys) are read with `O_NOFOLLOW`, current owner and mandatory `0600` mode, into a `Zeroizing<Vec<u8>>` from read time; the configuration file (which controls bootstrap URLs and the RSA key) is read with `O_NOFOLLOW`, user-or-root owner and no group/other write. Parent directories must be owned by the user (or by root for the configuration) and not writable by group or others. Writes use a randomly-named temporary file in `O_CREAT|O_EXCL|O_NOFOLLOW`, forced to `0600` after `fstat`, then atomic rename; an existing directory is never chmod'ed. Secrets are zeroized (`Zeroizing`, `Drop`), their `Debug` is masked and credentials TOML errors reproduce no source excerpt.

## AirVPN bootstrap: accepted residual risks

Eddie's protocol relies on HTTP without TLS with an RSA PKCS#1 v1.5 + AES-256-CBC envelope **without MAC**, the same key and IV in both directions. Since the AirVPN endpoints do not present a valid certificate for their names/IPs, strict HTTPS is not usable there as-is (verified finding). The client's choices:

- **What is protected**: since the RSA key is pinned, an active attacker on the HTTP channel cannot decrypt the credentials (they are in `D`, encrypted with a session key wrapped for the real AirVPN key) nor forge an arbitrary answer without breaking RSA or AES. Eddie's flaw that accepted a **new RSA key coming from the manifest** is closed: any rotation is refused, so an attacker cannot substitute their own key to recover the credentials at the next login.
- **What remains risky**: AES-CBC without MAC is malleable and **XML validation is not proof of authenticity** (targeted modifications of the decrypted XML are not cryptographically detectable; strict parsing, caps and profile validations reduce the impact without eliminating it); an on-path attacker can block or corrupt answers (denial of service); confidentiality rests on RSA PKCS#1 v1.5 and AES-CBC, not on TLS. An evolution towards AEAD with distinct nonces per direction would require a change on the AirVPN server side.
- **RSA dependency**: the client only performs RSA **public-key encryption** (wrapping the session key for the server), never RSA decryption, so the Marvin timing attack (RUSTSEC-2023-0071, PKCS#1 v1.5 decryption oracle) does not apply to its code path. The `rsa` crate is nevertheless kept on the patched release line (>= 0.10, which hardens decryption against Marvin), and the security workflow audits dependencies on every push and weekly.
- **Options**: `require_tls = true` only uses `https://` URLs with strict TLS verification (custom bootstrap); a legitimate key rotation is done manually with `rsa_modulus`/`rsa_exponent` (RSA-4096 required).
- **`act=connect` fail-closed**: unlike Eddie (which deliberately ignores failures), unreadable credentials, network error, invalid XML or unexpected root **block** the connection; only an explicit server refusal (`message`) was already blocking. The `skip_connect_check = true` setting only disables the network call: comparing the cache login with the credentials is still performed when those are readable. This check is not a security barrier anyway: the WireGuard handshake remains the only effective mechanism.
- **Cache**: the manifest and the user node are fetched before any write, the user is written before the manifest, and `servers --refresh` no longer persists a manifest alone (display only): the cache is only written by `login`, as a pair. Documented residual window: a crash between the two writes can leave a mixed pair, mitigated by the login comparison and `force_reauth_ts`. `force_reauth_ts` blocks profile generation and `next_update` **blocks `connect`** in normal mode (computed in i128 without overflow); only `skip_connect_check` allows a stale cache offline.
- **Address validation**: endpoints without loopback, private, link-local, broadcast, multicast, ULA nor IPv4-mapped (documentation/CGNAT ranges not filtered, documented choice); interface addresses in `/32` or `/128` without loopback, unspecified, multicast nor link-local; non-numeric `ips_entry` entries = unusable server; `support_ipv4`/`support_ipv6` flags respected.
- **Accepted and documented limits**: resolution of intermediate components of parent paths remains that of the kernel (no `openat2`/`RESOLVE_NO_SYMLINKS` at this stage; exploitation assumes a local attacker who already has write rights in the ancestors); CBC padding timing offers no demonstrable remote oracle (fresh session key per attempt, generic errors); the login remains visible in `Debug` (it is not a secret in the password sense).
- **Validation on the real service with a real account (Fedora 45, Ubuntu 24.04 LTS and Debian 12 VMs)**: successful login, real 252-server manifest with 3 WireGuard UDP modes, profile generated with an account key, real WireGuard handshake with bidirectional traffic, IPv4 and IPv6 exits via AirVPN and AirVPN DNS applied; automatic selection measured Menkalinan at ~30-40 ms overall and Kaveh for country `ch`. Earlier, with dummy credentials: RSA/AES envelope accepted, `version = "305"` required ("Incompatible version" otherwise), `software` not filtered, authentication reached ("Wrong login/password"). The helper was also validated on these VMs (apply and cleanup of a bounded dummy tunnel, default route and connectivity preserved).
- **Remaining limits**: the Network Lock (`--kill-switch`) is now validated on all three VMs together with `--keep-lan` (policy drop, endpoint flow allowed, discovered LAN subnet allowed, full restore on disconnect), and NetworkManager coexistence on Fedora 45 Workstation. `--keep-lan` discovery remains helper-side only (see below). What remains: the AES-CBC malleability described above, the single-UID helper design, and the absence of a GUI.

## Routing and rollback

All `AllowedIPs` routes are added with `ip route add` in the dedicated table `51820`, never with `replace` in the main table. WireGuard packets marked `0xca6c` bypass this table and keep their original physical route, even if an `AllowedIPs` overlaps the endpoint.

On failure, the helper only tries to remove the recorded resources. The Network Lock is removed last: if a critical step fails, the link and firewall are kept to avoid a silent fallback to the normal network. Apply, rollback and persistence errors are aggregated without short-circuiting, the `degraded` state is kept and `disconnect` must be re-run.

## Network Lock

The Network Lock is disabled by default. When requested, a single `nft -f -` transaction installs an `output` chain with `policy drop` before the routes and DNS. It only allows:

- loopback;
- the `eddie-rs0` interface;
- outside the tunnel, the flow with mark `0xca6c`, to the endpoint IP and its exact UDP port;
- with `--keep-lan`, each directly-connected subnet discovered by the helper (`ip`/`ip6 daddr <subnet> accept`);
- with `--except`, each user-excluded prefix (same accept-rule mechanism).

This can interrupt LAN, DHCP and other communications. Removal restores nftables and DNS first, then deletes the recorded routes, rules and link. Validated on the real Fedora 45, Ubuntu 24.04 and Debian 12 VMs with `--keep-lan`: policy drop applied, the marked endpoint flow allowed, the discovered LAN subnet allowed, and `disconnect` restoring routes, DNS and firewall completely.

## `--keep-lan`

Disabled by default. When requested, the **root helper discovers the directly-connected subnets itself**: `ip -o route show table main scope link` for IPv4 and IPv6, before any firewall or route change; the client supplies no prefix. Discovery is capped at 64 subnets (refused beyond), deduplicated, excludes the tunnel interface and validates device names (alphanumeric, `_`, `-`, `.`, 64 characters maximum); default routes and lines without a `dev` are ignored.

Each discovered subnet is added to the dedicated table `51820` via its physical device, and **wins on an exact prefix match** with an `AllowedIP` (no tunnel route is added for that prefix). With the Network Lock, an nftables accept rule is added per discovered subnet. All these routes are recorded in `state.json` and removed on `disconnect`; the main table is never modified. Only `scope link` routes are considered: a LAN reachable through a gateway (not directly connected) is not preserved.

## Split tunneling (`--only` / `--except`)

Disabled by default (full tunnel). The unprivileged client only states an intent (a list of prefixes); the **root helper re-validates everything authoritatively** before any system change:

- **canonicalization**: host bits are truncated (`IpNet::trunc`), so only canonical networks are ever rendered into routes, policy rules or nftables statements;
- **deduplication and cap**: at most 32 prefixes, enforced both in the client parser and in the helper;
- **default-route refusal**: `0.0.0.0/0` and `::/0` are refused in both modes — excluding them would bypass the tunnel entirely, including them would silently disable the DNS protection of a full tunnel;
- **mode invariants**: `--only` is refused with `--kill-switch` (the Network Lock would block the direct traffic the split requires) and with `--keep-lan`; the CLI refuses the combination and the helper re-refuses it, before any system command;
- **no client-supplied device or gateway**: exclusion rules are `to <prefix> lookup main` at the fixed priority 32763 (consulted before the diversion rule 32764), so excluded traffic resolves in the main table; inclusion rewrites the interface `AllowedIPs` to exactly the included prefixes, which also restricts WireGuard cryptokey routing on receive;
- **DNS**: in inclusion mode the helper deliberately does not touch `resolvectl` — name resolution stays on the direct connection (an inherent, documented split-tunneling trade-off: queries are visible to the local network). In exclusion mode DNS keeps going through the tunnel;
- **Network Lock interaction**: with `--except` + `--kill-switch`, each excluded prefix gets an nftables accept rule, exactly like a discovered LAN subnet;
- **journaling**: every rule and route is recorded in `state.json` before the command that creates it and removed on `disconnect`; the fail-closed rollback is unchanged. Exclusion rules are installed *after* the tunnel routes so intermediate states fail closed towards the tunnel.

Validated on the real Fedora 45, Ubuntu 24.04 and Debian 12 VMs with a real account: A/B exit-IP proofs (a curl pinned to an included prefix exits via AirVPN while other traffic shows the real IP; a curl pinned to an excluded prefix shows the real IP while other traffic exits via AirVPN), kernel-level `ip route get` checks, Network Lock accept rules, refusal of contradictory combinations before any system change, and complete cleanup on `disconnect`.

## Automatic server selection

`connect` without a server name (or with a 2-letter country code) selects a server automatically. Security properties:

- candidates are restricted to usable servers (valid numeric entry IPs, not flagged as closed); the existing endpoint validation applies unchanged to the selected server;
- latency probing uses the system `ping` binary found in `PATH`, executed **without a shell**, with **numeric IPs only** (no option injection: the IP is parsed as `IpAddr` before use), a bounded probe count and an 8-second hard timeout per probe; probing runs as the unprivileged user and needs no root;
- the shortlist is capped at 12 servers and probes run concurrently, so selection stays time-bounded;
- without `ping`, or if all probes fail, a load heuristic (fewest users, then base score) is used — manifest attributes only, no network action;
- the AirVPN `act=connect` authorization and all fail-closed checks still apply to the selected server, exactly as for an explicit name.

Validated on the real service: Menkalinan selected overall at 31.5 ms, Kaveh at 54.6 ms for country `ch`.

## Default key, account data and completion scripts

- `profiles default <name>` validates the name against the cached account keys, then rewrites the configuration with `toml_edit` (other settings and comments preserved) through the same protected write path as the credentials: mode `0600`, no symlink following, random temporary file in `O_EXCL`, atomic rename. The configuration file keeps its read protections (`O_NOFOLLOW`, user-or-root owner, no group/other write).
- `account` and `profiles` only read the cached user node; private and preshared keys are never printed (their `Debug` stays masked).
- **Completion scripts**: there is no `completions` CLI command by design. The bash/zsh/fish scripts are pre-generated, committed in `examples/completions/` and installed directly by `install.sh` (mode `0644`) into fixed, probed system directories; no runtime code path writes them. `tests/completions_fresh.rs` guarantees they stay in sync with the CLI definition, and `tests/completions_bash.rs` exercises the generated bash script functionally in a real bash (every level, options included).

## Logging and internationalization

- Logging (`-v`, `--log-file`) never includes credentials, private/preshared keys, XML bodies or IPC payloads: only hosts, timings, counts and selection decisions. The log file is created in append mode with permissions forced to `0600`, even if it already existed.
- Translations are an exact-match catalog: a missing or dynamic string falls back to English. Catalog entries are data, not code; they cannot alter control flow. Log messages intentionally remain plain English (canonical debugging language) and are not translated. Application translations are contributed through `src/i18n/catalog/` (see `CONTRIBUTING.md`); the documentation itself is English only.

## Validation performed and limits

- 135 unit, CLI and integration tests pass under Podman (see `scripts/podman-test.sh`); Clippy passes with `-D warnings` and `cargo fmt --check` is clean. The same checks run in CI on every push and pull request (`.github/workflows/ci.yml`). A dedicated **security workflow** (`.github/workflows/security.yml`) guards against security regressions on every push and pull request: static tripwires on the invariants of this document (`scripts/security-check.sh`: no shell, SO_PEERCRED, single UID, root-owned executables, pinned RSA key, fail-closed default, 0600/O_NOFOLLOW files, no secrets in logging, split-tunnel prefix cap/canonicalization/default-route refusal), runtime invariants (`tests/security.rs`: fail-closed default, single-UID dedication, normalized socket path, 4096-bit pinned key, refused RSA rotation, no key material in logs), a `cargo-audit` dependency audit (also weekly), and gitleaks secret scanning of the full history. Tagging `v*` triggers the release workflow (`.github/workflows/release.yml`), which re-runs the tests before packaging the release tarball with `SHA256SUMS`.
- The E2E script validates in a disposable namespace the WireGuard creation, IPv4/IPv6 addresses, dedicated policy routing, resolved, the nftables transaction and the cleanup.
- The E2E also checks that a pre-existing LAN route overlapping `AllowedIPs` stays in the main table during and after the tunnel, and that a `--keep-lan --kill-switch` scenario copies the connected subnet into the dedicated table via its physical device, allows it in nftables, and removes the copy on disconnect while the original route stays intact.
- The E2E split-tunnel scenarios verify with real kernel lookups (`ip route get`) that `--only` routes exactly the included prefixes via the tunnel while other traffic falls through to the main table, that `--except` resolves excluded prefixes via the main table while everything else uses the tunnel, that DNS is untouched in inclusion mode, that the Network Lock allows excluded prefixes, that contradictory combinations and default routes are refused before any system change, and that `disconnect` removes every rule.
- The AirVPN module is validated by fixtures and a **mock server** that opens the RSA envelope, decrypts the parameters (`act`, `login`, `password`, `software`…) and encrypts its answers with the client's session key, including **through a real local HTTP server** to cover the transport; the tests also cover the NIST AES-256-CBC vectors, padding, corrupted or oversized answers, redirects, refused RSA rotations, file and directory permissions, secret leaks in `Debug` and TOML errors, invalid generated profiles (loopback/private/link-local/mapped endpoint, missing DNS, invalid keys, non-host interface prefix) and the fail-closed `act=connect`.
- An independent review of the module led to fixing: fail-open `act=connect`, `Debug` exposing secrets, source excerpts in TOML errors, unprotected configuration read, improvable cache write, missing cache freshness, silently filtered `ips_entry` entries and incomplete endpoint validation.
- **Real-account validation on Fedora 45, Ubuntu 24.04 and Debian 12 VMs**: login, real manifest (252 servers, 3 WireGuard UDP modes), profile generation with an account key, real WireGuard handshake with bidirectional traffic, IPv4/IPv6 exits and AirVPN DNS applied; automatic selection measured Menkalinan at ~30-40 ms overall and Kaveh for `ch`; helper apply and cleanup validated on the same VMs (default route preserved).
- **Network Lock on the real VMs**: validated with `--keep-lan` — `policy drop` applied, the marked endpoint flow allowed, the discovered LAN subnet allowed, and `disconnect` restoring everything.
- **Split tunneling on the real VMs** (Fedora 45, Ubuntu 24.04, Debian 12): `--only` and `--except` validated with A/B exit-IP proofs (pinned curl to an included prefix exits via AirVPN while other traffic shows the real IP; pinned curl to an excluded prefix shows the real IP while other traffic exits via AirVPN), kernel `ip route get` checks, exclusion rules at priority 32763, Network Lock accept rules for excluded prefixes, refusal of `--only`+`--kill-switch`, `--only`+`--keep-lan` and default routes in split lists, and complete cleanup on `disconnect`.
- **NetworkManager coexistence** validated on Fedora 45 Workstation: NetworkManager stays running and connected, per-interface DNS via `resolvectl`, no conflict.
- **Release tarball installation** verified in its flat layout (binaries next to `install.sh`) with the `SHA256SUMS` check; the bash completion script was verified functionally on the VM at every level, options included.
- **Honest remaining limits**: no GUI; the helper serves a single UID by design; the AES-CBC-without-MAC malleability described in the residual risks section remains. Examples and tests use documentation IP ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), never real account data.
- The sequential helper avoids races between its own clients, but does not protect against another root administrator modifying the same resources.
- Rust does not by itself fix logic or configuration errors.

## Reporting

Do not publish a profile containing a real private key. Provide a dummy profile and the relevant code lines.
