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

echo "=== Split tunneling ==="
# Client-supplied prefixes are re-validated by the root helper before any
# system change: capped, canonicalized, default route refused, and the
# contradictory include + kill-switch combination refused.
require "split-tunnel prefix cap enforced helper-side" 'MAX_SPLIT_PREFIXES' src/helper/wireguard.rs
require "split prefixes canonicalized helper-side" 'fn normalize_split_prefixes' src/helper/wireguard.rs
require "default route refused in split lists" 'fn refuse_default_route' src/helper/wireguard.rs
require "include + kill-switch refused helper-side" 'only cannot be combined with --kill-switch' src/helper/wireguard.rs
require "exclusion rules use a fixed priority" 'EXCLUDE_RULE_PRIORITY' src/helper/wireguard.rs

echo
if [[ "${FAIL}" -eq 0 ]]; then
    echo "All static security tripwires passed."
else
    echo "SECURITY TRIPWIRE FAILURE: review the change before merging."
fi
exit "${FAIL}"
