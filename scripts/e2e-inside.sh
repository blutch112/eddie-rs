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
    rm -rf /tmp/eddie-rs-e2e-client
    # Restore the container's original resolv.conf.
    if [[ -f /tmp/eddie-rs-e2e-resolv.orig ]]; then
        cat /tmp/eddie-rs-e2e-resolv.orig > /etc/resolv.conf 2>/dev/null
        rm -f /tmp/eddie-rs-e2e-resolv.orig
    fi
    rm -f /tmp/eddie-rs-e2e-resolv.fixture /tmp/eddie-rs-e2e-resolv.stub
    ip route del 198.51.100.0/24 dev lo >/dev/null 2>&1
}
trap cleanup EXIT

fail_with_logs() {
    echo "E2E failure; non-sensitive network diagnostics:" >&2
    ./target/debug/eddie-rs --socket "${SOCKET}" status >&2 || true
    ip rule show pref 32764 >&2 || true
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

# --- resolv.conf fixtures: in full-tunnel mode, DNS queries addressed to
# the uplink resolvers listed here must be redirected (nftables dnat) to
# the tunnel DNS servers; a loopback stub must trigger no redirect. The
# file itself is never modified. ---
cp /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.orig
printf 'nameserver 10.0.2.3\nnameserver fec0::3\nsearch .\n' > /etc/resolv.conf
cp /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture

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
# Full-tunnel connect redirects uplink DNS queries to the tunnel DNS
# servers (dnat chain) and leaves resolv.conf untouched.
nft list table inet eddie_rs | grep -qF 'dnat ip to 10.66.66.1' || fail_with_logs
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture || fail_with_logs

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
# resolv.conf was never modified by the connect/disconnect cycle.
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture || fail_with_logs
ip route del 198.51.100.0/24 dev lo

# --- stub-mode scenario: a loopback resolv.conf triggers no redirect ---
printf 'nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n' > /etc/resolv.conf
cp /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.stub
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --kill-switch || fail_with_logs
# The kill-switch table exists but carries no DNS redirect with a stub.
nft list table inet eddie_rs | grep -q 'policy drop' || fail_with_logs
if nft list table inet eddie_rs | grep -q 'dnat'; then
    echo "DNS redirect created for a loopback stub resolv.conf" >&2
    fail_with_logs
fi
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.stub || fail_with_logs
./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.stub || fail_with_logs
# Back to the uplink fixture for the remaining scenarios.
cat /tmp/eddie-rs-e2e-resolv.fixture > /etc/resolv.conf

# --- keep-lan scenario: connected subnets stay outside the tunnel ---
ip route add 198.51.100.0/24 dev lo
./target/debug/eddie-rs --socket "${SOCKET}" connect --profile /tmp/eddie-rs-e2e.conf --keep-lan --kill-switch || fail_with_logs
# The LAN route is copied into the dedicated table via its physical device (lo here),
# while the default route goes through the tunnel.
ip route show table 51820 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
ip route show table 51820 default | grep -q 'dev eddie-rs0' || fail_with_logs
# The Network Lock explicitly allows this subnet discovered by the helper.
nft list table inet eddie_rs | grep -q 'daddr 198.51.100.0/24 accept' || fail_with_logs
# keep-lan is a full-tunnel mode: the DNS redirect is present too.
nft list table inet eddie_rs | grep -qF 'dnat ip to 10.66.66.1' || fail_with_logs
./target/debug/eddie-rs --socket "${SOCKET}" disconnect || fail_with_logs
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture || fail_with_logs
# La route LAN d'origine dans la table principale est intacte, et la table
# dedicated table no longer contains the copy.
ip route show 198.51.100.0/24 | grep -q 'dev lo' || fail_with_logs
if ip route show table 51820 198.51.100.0/24 | grep -q .; then
    echo "LAN copy still exists in the dedicated table after disconnect" >&2
    fail_with_logs
fi
ip route del 198.51.100.0/24 dev lo

# --- app-mode scenario: bpf(2) is refused in this rootless container, so
# connect --apps must fail closed and roll back every resource it created ---
mkdir -p /tmp/eddie-rs-e2e-client
printf 'apps = ["vpnapp"]\n' >/tmp/eddie-rs-e2e-client/apps.toml
chmod 600 /tmp/eddie-rs-e2e-client/apps.toml
if ./target/debug/eddie-rs --config /tmp/eddie-rs-e2e-client/airvpn.toml --socket "${SOCKET}" \
    connect --profile /tmp/eddie-rs-e2e.conf --apps; then
    echo "app-mode connect unexpectedly succeeded while bpf is unavailable" >&2
    fail_with_logs
fi
if ip link show dev eddie-rs0 >/dev/null 2>&1; then
    echo "Interface still exists after failed app-mode connect" >&2
    fail_with_logs
fi
if ip rule show pref 32764 | grep -q .; then
    echo "Policy routing rule still exists after failed app-mode connect" >&2
    fail_with_logs
fi
if [[ -e /run/eddie-rs/state.json ]]; then
    echo "Root state still exists after failed app-mode connect" >&2
    fail_with_logs
fi
# The dedicated table must be empty too (DNS pins are journaled routes).
if ip route show table 51820 | grep -q . || ip -6 route show table 51820 | grep -q .; then
    echo "Dedicated table still has routes after failed app-mode connect" >&2
    fail_with_logs
fi
# Application mode never redirects DNS, even in uplink mode: no table.
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture || fail_with_logs
if nft list table inet eddie_rs >/dev/null 2>&1; then
    echo "nftables table exists in application mode" >&2
    fail_with_logs
fi
# An empty selection is refused client-side before anything reaches the helper.
printf 'apps = []\n' >/tmp/eddie-rs-e2e-client/apps.toml
chmod 600 /tmp/eddie-rs-e2e-client/apps.toml
if ./target/debug/eddie-rs --config /tmp/eddie-rs-e2e-client/airvpn.toml --socket "${SOCKET}" \
    connect --profile /tmp/eddie-rs-e2e.conf --apps 2>/tmp/eddie-rs-e2e-empty.err; then
    echo "app-mode connect unexpectedly succeeded with an empty selection" >&2
    fail_with_logs
fi
grep -q "no application selected" /tmp/eddie-rs-e2e-empty.err || fail_with_logs
rm -f /tmp/eddie-rs-e2e-empty.err

# --- split-mode scenario: bpf(2) is refused in this rootless container, so
# connect --split must fail closed and roll back every resource it created
# (interface, exclude rules, diversion rule, dns_nat table, journaled
# state) ---
printf 'excluded = ["vpnapp"]\n' >/tmp/eddie-rs-e2e-client/split.toml
chmod 600 /tmp/eddie-rs-e2e-client/split.toml
if ./target/debug/eddie-rs --config /tmp/eddie-rs-e2e-client/airvpn.toml --socket "${SOCKET}" \
    connect --profile /tmp/eddie-rs-e2e.conf --split; then
    echo "split-mode connect unexpectedly succeeded while bpf is unavailable" >&2
    fail_with_logs
fi
if ip link show dev eddie-rs0 >/dev/null 2>&1; then
    echo "Interface still exists after failed split-mode connect" >&2
    fail_with_logs
fi
for pref in 32760 32761 32764; do
    if ip rule show pref "${pref}" | grep -q . || ip -6 rule show pref "${pref}" | grep -q .; then
        echo "Policy routing rule (pref ${pref}) still exists after failed split-mode connect" >&2
        fail_with_logs
    fi
done
if [[ -e /run/eddie-rs/state.json ]]; then
    echo "Root state still exists after failed split-mode connect" >&2
    fail_with_logs
fi
if ip route show table 51820 | grep -q . || ip -6 route show table 51820 | grep -q .; then
    echo "Dedicated table still has routes after failed split-mode connect" >&2
    fail_with_logs
fi
# Split mode builds the dns_nat table on uplink-mode resolv.conf (unlike
# application mode): the rollback must have removed it too.
if nft list table inet eddie_rs >/dev/null 2>&1; then
    echo "nftables table still exists after failed split-mode connect" >&2
    fail_with_logs
fi
cmp -s /etc/resolv.conf /tmp/eddie-rs-e2e-resolv.fixture || fail_with_logs
# An empty exclusion selection is refused client-side before anything
# reaches the helper.
printf 'excluded = []\n' >/tmp/eddie-rs-e2e-client/split.toml
chmod 600 /tmp/eddie-rs-e2e-client/split.toml
if ./target/debug/eddie-rs --config /tmp/eddie-rs-e2e-client/airvpn.toml --socket "${SOCKET}" \
    connect --profile /tmp/eddie-rs-e2e.conf --split 2>/tmp/eddie-rs-e2e-empty.err; then
    echo "split-mode connect unexpectedly succeeded with an empty selection" >&2
    fail_with_logs
fi
grep -q "no application selected" /tmp/eddie-rs-e2e-empty.err || fail_with_logs
rm -f /tmp/eddie-rs-e2e-empty.err
# --split and --apps are mutually exclusive at the CLI level.
if ./target/debug/eddie-rs --config /tmp/eddie-rs-e2e-client/airvpn.toml --socket "${SOCKET}" \
    connect --profile /tmp/eddie-rs-e2e.conf --split --apps 2>/dev/null; then
    echo "connect --split --apps unexpectedly accepted" >&2
    fail_with_logs
fi

echo "E2E WireGuard/helper/DNS/nftables : OK"
