#!/usr/bin/env bash
set -euo pipefail

# Pin the CLI language: script greps assert English source strings.
export EDDIE_RS_LANG=en

SOCKET=/run/eddie-rs/helper.sock
HELPER_PID=""
RESOLVED_PID=""
DBUS_PID=""

cleanup() {
    set +e
    if [[ -S "${SOCKET}" ]]; then
        ./target/debug/eddie-rs --socket "${SOCKET}" disconnect >/dev/null 2>&1
    fi
    if [[ -n "${HELPER_PID}" ]]; then kill "${HELPER_PID}" 2>/dev/null; fi
    if [[ -n "${RESOLVED_PID}" ]]; then kill "${RESOLVED_PID}" 2>/dev/null; fi
    if [[ -n "${DBUS_PID}" ]]; then kill "${DBUS_PID}" 2>/dev/null; fi
    rm -f /tmp/eddie-rs-e2e.conf
    ip route del 198.51.100.0/24 dev lo >/dev/null 2>&1
}
trap cleanup EXIT

fail_with_logs() {
    echo "E2E failure; non-sensitive network diagnostics:" >&2
    ./target/debug/eddie-rs --socket "${SOCKET}" status >&2 || true
    ip rule show pref 32764 >&2 || true
    ip rule show pref 32763 >&2 || true
    ip route show 198.51.100.0/24 >&2 || true
    ip route show table 51820 198.51.100.0/24 >&2 || true
    resolvectl dns eddie-rs0 >&2 || true
    nft list table inet eddie_rs >&2 || true
    echo "Helper journal:" >&2
    tail -80 /tmp/eddie-rs-helper.log >&2 || true
    exit 1
}

mkdir -p /run/dbus /run/eddie-rs /etc/eddie-rs
DBUS_PID="$(dbus-daemon --system --fork --print-pid)"

RESOLVED_BIN=""
for candidate in /usr/lib/systemd/systemd-resolved /lib/systemd/systemd-resolved; do
    if [[ -x "${candidate}" ]]; then RESOLVED_BIN="${candidate}"; break; fi
done
if [[ -z "${RESOLVED_BIN}" ]]; then
    echo "systemd-resolved not found" >&2
    exit 1
fi
"${RESOLVED_BIN}" >/tmp/eddie-rs-resolved.log 2>&1 &
RESOLVED_PID=$!

ready=0
for _ in $(seq 1 50); do
    if resolvectl status >/dev/null 2>&1; then ready=1; break; fi
    sleep 0.1
done
[[ "${ready}" == 1 ]] || fail_with_logs

cat >/etc/eddie-rs/helper.toml <<'EOF'
socket_path = "/run/eddie-rs/helper.sock"
socket_gid = 0
allowed_uids = [0]
EOF
chmod 600 /etc/eddie-rs/helper.toml

./target/debug/eddie-rs-helper --config /etc/eddie-rs/helper.toml >/tmp/eddie-rs-helper.log 2>&1 &
HELPER_PID=$!
for _ in $(seq 1 50); do
    [[ -S "${SOCKET}" ]] && break
    sleep 0.1
done
[[ -S "${SOCKET}" ]] || fail_with_logs

PRIVATE_KEY="$(wg genkey)"
PEER_PRIVATE="$(wg genkey)"
PEER_PUBLIC="$(printf '%s' "${PEER_PRIVATE}" | wg pubkey)"
PRESHARED_KEY="$(wg genpsk)"
cat >/tmp/eddie-rs-e2e.conf <<EOF
[Interface]
PrivateKey = ${PRIVATE_KEY}
Address = 10.66.66.2/32, fd00::2/128
DNS = 10.66.66.1
MTU = 1420

[Peer]
PublicKey = ${PEER_PUBLIC}
PresharedKey = ${PRESHARED_KEY}
AllowedIPs = 0.0.0.0/0, ::/0, 198.51.100.0/24
Endpoint = 192.0.2.10:51820
PersistentKeepalive = 25
EOF
chmod 600 /tmp/eddie-rs-e2e.conf
unset PRIVATE_KEY PEER_PRIVATE PEER_PUBLIC PRESHARED_KEY

./target/debug/eddie-rs validate --profile /tmp/eddie-rs-e2e.conf
ip route add 198.51.100.0/24 dev lo
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --kill-switch || fail_with_logs
# The helper applies asynchronously: retry the first status check briefly to
# avoid a timing flake right after connect.
status_ok=0
for _ in 1 2 3 4 5; do
    if ./target/debug/eddie-rs --socket "${SOCKET}" status | grep -q 'Interface present'; then
        status_ok=1
        break
    fi
    sleep 1
done
[[ "${status_ok}" -eq 1 ]] || fail_with_logs
ip link show dev eddie-rs0 >/dev/null || fail_with_logs
ip rule show pref 32764 | grep -q . || fail_with_logs
ip route show 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
ip route show table 51820 198.51.100.0/24 | grep -q 'dev eddie-rs0' || fail_with_logs
resolvectl dns eddie-rs0 | grep -q '10.66.66.1' || fail_with_logs
nft list table inet eddie_rs | grep -q 'policy drop' || fail_with_logs
nft list table inet eddie_rs | grep -Eq 'meta mark (== )?0x0*ca6c' || fail_with_logs
nft list table inet eddie_rs | grep -q 'udp dport 51820' || fail_with_logs

./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
if ip link show dev eddie-rs0 >/dev/null 2>&1; then
    echo "Interface still exists after disconnect" >&2
    fail_with_logs
fi
if nft list table inet eddie_rs >/dev/null 2>&1; then
    echo "nftables table still exists after disconnect" >&2
    fail_with_logs
fi
if ip rule show pref 32764 | grep -q .; then
    echo "Policy routing rule still exists after disconnect" >&2
    fail_with_logs
fi
ip route show 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
if [[ -e /run/eddie-rs/state.json ]]; then
    echo "Root state still exists after disconnect" >&2
    fail_with_logs
fi
ip route del 198.51.100.0/24 dev lo

# --- keep-lan scenario: connected subnets stay outside the tunnel ---
ip route add 198.51.100.0/24 dev lo
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --keep-lan --kill-switch || fail_with_logs
# The LAN route is copied into the dedicated table via its physical device (lo here),
# while the default route goes through the tunnel.
ip route show table 51820 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
ip route show table 51820 default | grep -q 'dev eddie-rs0' || fail_with_logs
# The Network Lock explicitly allows this subnet discovered by the helper.
nft list table inet eddie_rs | grep -q 'daddr 198.51.100.0/24 accept' || fail_with_logs
./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
# La route LAN d'origine dans la table principale est intacte, et la table
# dedicated table no longer contains the copy.
ip route show 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
if ip route show table 51820 198.51.100.0/24 | grep -q .; then
    echo "LAN copy still exists in the dedicated table after disconnect" >&2
    fail_with_logs
fi
ip route del 198.51.100.0/24 dev lo

# --- split tunnel include scenario: only the listed prefix uses the tunnel ---
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --only 198.51.100.0/24 || fail_with_logs
# The included prefix is routed via the tunnel in the dedicated table.
ip route show table 51820 198.51.100.0/24 | grep -q 'dev eddie-rs0' || fail_with_logs
# Real kernel lookup: the included prefix resolves via the tunnel...
ip route get 198.51.100.1 | grep -q 'dev eddie-rs0' || fail_with_logs
# ...while any other destination falls through to the main table (this
# namespace has no default route: the lookup fails instead of using the
# tunnel, which proves the fall-through).
if ip route get 203.0.113.1 2>&1 | grep -q 'eddie-rs0'; then
    echo "Non-included traffic leaked into the tunnel" >&2
    fail_with_logs
fi
# No default route in the dedicated table.
if ip route show table 51820 default | grep -q .; then
    echo "Default route present in the dedicated table in include mode" >&2
    fail_with_logs
fi
# Only the IPv4 diversion rule exists (the inclusion list is IPv4-only).
ip rule show pref 32764 | grep -q . || fail_with_logs
if ip -6 rule show pref 32764 | grep -q .; then
    echo "Unexpected IPv6 diversion rule in IPv4-only include mode" >&2
    fail_with_logs
fi
# DNS is deliberately left on the direct connection in include mode.
if resolvectl dns eddie-rs0 2>/dev/null | grep -q '10.66.66.1'; then
    echo "DNS configured on the tunnel in include mode" >&2
    fail_with_logs
fi
./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
if ip rule show pref 32764 | grep -q .; then
    echo "Diversion rule still exists after include-mode disconnect" >&2
    fail_with_logs
fi
if ip route show table 51820 2>/dev/null | grep -q .; then
    echo "Routes still exist in the dedicated table after include-mode disconnect" >&2
    fail_with_logs
fi

# Refusals (fail-closed, before any system change): include + kill-switch,
# and a default route inside a split list.
if ./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --only 198.51.100.0/24 --kill-switch >/dev/null 2>&1; then
    echo "include + kill-switch was not refused" >&2
    fail_with_logs
fi
if ./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --only 0.0.0.0/0 >/dev/null 2>&1; then
    echo "default route in --only was not refused" >&2
    fail_with_logs
fi
if ./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --except ::/0 >/dev/null 2>&1; then
    echo "default route in --except was not refused" >&2
    fail_with_logs
fi
if [[ -e /run/eddie-rs/state.json ]]; then
    echo "Root state exists after refused split applies" >&2
    fail_with_logs
fi

# --- split tunnel exclude scenario: listed prefixes stay on the direct link ---
ip route add 198.51.100.0/24 dev lo
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --except 198.51.100.0/24 --kill-switch || fail_with_logs
# The exclusion rule is installed at its dedicated priority.
ip rule show pref 32763 | grep -q '198.51.100.0/24' || fail_with_logs
# Real kernel lookups: the excluded prefix resolves via the main table
# (dev lo here), everything else via the tunnel.
ip route get 198.51.100.1 | grep -q 'dev lo' || fail_with_logs
ip route get 203.0.113.1 | grep -q 'dev eddie-rs0' || fail_with_logs
# The Network Lock allows the excluded prefix outside the tunnel.
nft list table inet eddie_rs | grep -q 'daddr 198.51.100.0/24 accept' || fail_with_logs
# DNS still goes through the tunnel in exclude mode.
resolvectl dns eddie-rs0 | grep -q '10.66.66.1' || fail_with_logs
./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
if ip rule show pref 32763 | grep -q .; then
    echo "Exclusion rule still exists after disconnect" >&2
    fail_with_logs
fi
ip route del 198.51.100.0/24 dev lo

echo "E2E WireGuard/helper/DNS/nftables : OK"
