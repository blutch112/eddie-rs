#!/usr/bin/env bash
# Static security tripwires, run by .github/workflows/security.yml on every
# push and pull request. They complement tests/security.rs (runtime
# invariants) and the rest of the test suite: each check maps to a security
# property documented in SECURITY.md. If a check fails, a security property
# has regressed and the change must be reviewed before merging.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
FAIL=0

require() { # require <description> <pattern> <file>
    local desc="$1" pattern="$2" file="$3"
    if grep -qE "${pattern}" "${file}"; then
        echo "OK   : ${desc}"
    else
        echo "FAIL : ${desc} (pattern not found in ${file}: ${pattern})"
        FAIL=1
    fi
}

forbid() { # forbid <description> <pattern> <paths...>
    local desc="$1" pattern="$2"
    shift 2
    if grep -rnE "${pattern}" "$@" >/dev/null 2>&1; then
        echo "FAIL : ${desc}"
        grep -rnE "${pattern}" "$@" | head -5
        FAIL=1
    else
        echo "OK   : ${desc}"
    fi
}

echo "=== Helper attack surface ==="
# The helper must never spawn a shell.
forbid "no shell is spawned anywhere" 'Command::new\("(sh|bash|dash|zsh|fish)"\)' src/
forbid "no shell -c invocation" '"-c"' src/helper/
# Peer credentials and single-UID dedication must remain enforced.
require "SO_PEERCRED peer identification" 'SO_PEERCRED' src/helper/system.rs
require "single-UID dedication" 'allowed_uids\.len\(\) != 1' src/helper/config.rs
require "root-only startup" 'must be run as root' src/helper/server.rs
# Executables must stay root-owned with approved ancestors.
require "root-owned executable validation" 'metadata\.uid\(\) == 0' src/helper/system.rs
require "ancestor validation" 'fn validate_root_ancestors' src/helper/system.rs
# The capability set is pinned: any addition weakens the least-privilege
# posture and must be reviewed. CAP_BPF and CAP_PERFMON are required by the
# application split-tunneling feature (bpf(2) map/prog/attach and the
# bpf_get_current_comm helper, kernel >= 5.8).
require "helper capability set stays pinned" 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_BPF CAP_PERFMON' examples/eddie-rs-helper.service
# The journaled state must survive a service restart, otherwise a restarted
# helper can no longer disconnect a tunnel it did not start.
require "runtime directory survives service restarts" 'RuntimeDirectoryPreserve=yes' examples/eddie-rs-helper.service

echo "=== AirVPN trust model ==="
# The bootstrap RSA key must stay pinned and rotations refused.
require "pinned RSA-4096 modulus" 'AIRVPN_RSA_MODULUS_B64' src/airvpn/crypto.rs
require "rotation refusal wired in connect flow" 'check_rsa_rotation' src/main.rs
require "fail-closed act=connect default" 'skip_connect_check: file\.skip_connect_check\.unwrap_or\(false\)' src/airvpn/config.rs
# Secret files must keep their protections.
require "0600 secret file writes" '0o600' src/airvpn/files.rs
require "O_NOFOLLOW on secret reads" 'O_NOFOLLOW' src/airvpn/files.rs

echo "=== Logging hygiene ==="
# No secret field may appear in a tracing statement (single-line check;
# tests/security.rs additionally verifies at runtime that key material never
# reaches the log file).
forbid "no password in tracing statements" '(trace|debug|info|warn|error)!\(.*password' src/
forbid "no private key in tracing statements" '(trace|debug|info|warn|error)!\(.*private_key' src/
forbid "no preshared key in tracing statements" '(trace|debug|info|warn|error)!\(.*preshared' src/

echo "=== Application split tunneling (eBPF) ==="
# The socket-marking program is fixed hand-assembled bytecode: no
# user-supplied instruction ever reaches the kernel. The only user input is
# the comm name list, validated and capped helper-side. The app mark stays
# distinct from the WireGuard mark, and the inverse-split mark stays
# distinct from both, so a program left behind by a crashed helper is inert
# in every other mode. Issue #6: the program gates the comm lookup on the
# single allowed UID patched into the bytecode (cross-UID marking is
# impossible), and the attach is guarded: BPF_PROG_QUERY verifies the root
# cgroup socket-creation slot is empty before attaching (an existing
# attachment — foreign or stale — is never replaced blindly; the query needs
# no CAP_SYS_ADMIN, verified on kernels 6.1/6.8/7.2 with the helper's exact
# capability set). The attach then carries BPF_F_ALLOW_OVERRIDE so a later
# default (flags=0) attach by another component is refused with EPERM instead
# of silently replacing our program. BPF_F_REPLACE is refused by the kernel
# with EINVAL for this attach type (verified on 6.1/6.8/7.2) and must not
# come back.
require "application list cap enforced helper-side" 'MAX_APPS' src/helper/ebpf.rs
require "fixed hand-assembled program" 'fn build_program' src/helper/ebpf.rs
require "app names validated helper-side" 'fn valid_app_name' src/profile.rs
require "app mark distinct from wireguard mark" 'APP_FW_MARK' src/helper/ebpf.rs
require "split mark distinct from wireguard and app marks" 'SPLIT_FW_MARK' src/helper/ebpf.rs
require "split mark separation invariant tested" 'marks_are_pairwise_distinct' src/helper/ebpf.rs
require "marking program gates on the allowed UID" 'BPF_FUNC_GET_CURRENT_UID_GID' src/helper/ebpf.rs
require "UID gate invariant tested" 'program_is_fixed_and_patches_only_the_map_fd_mark_and_uid' src/helper/ebpf.rs
require "dedicated UID plumbed from the helper config" 'allowed_uid' src/helper/server.rs
require "attach guard queries the cgroup slot before attaching" 'fn query_marking_attachments' src/helper/ebpf.rs
require "bpf query command wired for the attach guard" 'BPF_PROG_QUERY' src/helper/ebpf.rs
require "attach guard fails closed on an occupied slot" 'already attached to the root cgroup socket-creation hook' src/helper/ebpf.rs
require "attach flag pinned after the empty-slot check" 'BPF_F_ALLOW_OVERRIDE' src/helper/ebpf.rs
forbid "BPF_F_REPLACE is unusable for cgroup sock_create (EINVAL on 6.1/6.8/7.2)" 'BPF_F_REPLACE' src/helper/ebpf.rs
require "uplink DNS pin count capped" 'MAX_DNS_SERVERS' src/helper/wireguard.rs
require "resolv.conf trust checked before DNS pinning" 'group/other-writable resolv.conf' src/helper/wireguard.rs

echo "=== Inverse split tunnel (connect --split) ==="
# Excluded applications are marked 0xca6e and looked up in the main table
# at a priority before the tunnel diversion rule, with a fail-closed
# `unreachable` companion so a failed main-table lookup never falls through
# into the tunnel. The dns_nat redirect carries a meta mark guard in split
# mode so excluded applications keep resolving directly.
require "split exclude rule looks up the main table" 'fn split_main_rule_args' src/helper/wireguard.rs
require "split fail-closed unreachable companion" 'fn split_unreachable_rule_args' src/helper/wireguard.rs
require "split rule priorities ordered before diversion" 'SPLIT_RULE_PRIORITY_UNREACHABLE' src/profile.rs
require "dns redirect guarded against the excluded mark" 'meta mark != ' src/helper/wireguard.rs
require "split and apps mutually exclusive helper-side" 'mutually exclusive' src/helper/wireguard.rs

echo "=== Full-tunnel DNS (uplink queries redirected into the tunnel) ==="
# On uplink-mode systems, applications reading resolv.conf directly send
# DNS queries to the uplink resolvers, which the diversion rule pushes into
# the tunnel where they never answer. The full-tunnel connect redirects
# those queries to the tunnel DNS servers with an nftables dnat chain: no
# file is modified (the helper sandbox ProtectSystem=strict stays intact)
# and no query leaks to the uplink resolver. The redirect uses only
# validated profile DNS servers and trust-checked resolv.conf parses, and
# the table is journaled for cleanup like the Network Lock.
require "dns redirect chain is a nat output chain" 'type nat hook output priority -100' src/helper/wireguard.rs
require "dns redirect built in configure_nftables" 'fn configure_nftables' src/helper/wireguard.rs
require "dns redirect discovered from trust-checked resolv.conf" 'fn discover_dns_servers' src/helper/wireguard.rs
require "nft table journaled for cleanup" 'state.firewall = true' src/helper/wireguard.rs
forbid "helper never rewrites resolv.conf" 'fn configure_resolv_conf|fn replace_file|ResolvConfBackup' src/helper/wireguard.rs
require "helper sandbox keeps /etc read-only" 'ProtectSystem=strict' examples/eddie-rs-helper.service

echo "=== Zeroization of temporary secret copies (issue #11) ==="
# Zeroization must cover the temporary copies, not only the final
# structures: serialized credentials TOML, parsed credentials fields,
# Base64 association encoders, profile parser maps and read buffer, key
# validation decode, generated wg config and the POST body/ciphertext.
require "parsed credentials file zeroizes on drop" 'impl Drop for CredentialsFile' src/airvpn/credentials.rs
require "credentials TOML serialization is zeroized" 'let content = Zeroizing::new\(' src/airvpn/credentials.rs
require "assoc encoders zeroize Base64 temporaries" 'Zeroizing::new\(BASE64.encode' src/airvpn/crypto.rs
require "profile parser maps hold zeroizing values" 'BTreeMap<String, Zeroizing<String>>' src/profile.rs
require "profile read buffer is zeroized from the start" 'let mut content = Zeroizing::new' src/profile.rs
require "wg config output is a zeroizing buffer" 'fn to_wg_config\(&self\) -> Zeroizing<String>' src/profile.rs
require "key validation decodes into a zeroizing buffer" 'BASE64.decode\(value\).map\(Zeroizing::new\)' src/profile.rs
require "POST body carrying credentials is zeroized" 'let body = Zeroizing::new' src/airvpn/mod.rs
require "bootstrap response ciphertext is zeroized" 'let ciphertext = Zeroizing::new' src/airvpn/mod.rs

echo
if [[ "${FAIL}" -eq 0 ]]; then
    echo "All static security tripwires passed."
else
    echo "SECURITY TRIPWIRE FAILURE: review the change before merging."
fi
exit "${FAIL}"
