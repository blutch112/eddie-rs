#!/usr/bin/env bash
# eddie-rs one-command installer (Linux, systemd).
#
# Usage from a source checkout:
#   ./install.sh
#
# The script is idempotent: an existing /etc/eddie-rs/helper.toml is never
# overwritten. It uses sudo only for the installation steps, never eval, and
# only installs files whose origin is the local checkout (or a release archive
# accompanied by SHA256SUMS, verified before installation).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_CLIENT="${SCRIPT_DIR}/target/release/eddie-rs"
BIN_HELPER="${SCRIPT_DIR}/target/release/eddie-rs-helper"
SERVICE_FILE="${SCRIPT_DIR}/examples/eddie-rs-helper.service"
TARGET_USER="${SUDO_USER:-$(id -un)}"
TARGET_UID="$(id -u "${TARGET_USER}")"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Linux" ]] || die "This script only supports Linux."
command -v systemctl >/dev/null || die "systemd is required."

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null || die "sudo is required (or run as root)."
    SUDO=(sudo)
fi

# --- 1. Binaries: use the release build, or build them with Podman ----------
if [[ ! -x "${BIN_CLIENT}" || ! -x "${BIN_HELPER}" ]]; then
    log "Release binaries missing: building in Podman (no global installation)."
    command -v podman >/dev/null || die "podman is required to build from sources."
    "${SCRIPT_DIR}/scripts/podman-build.sh"
fi
[[ -x "${BIN_CLIENT}" && -x "${BIN_HELPER}" ]] || die "Binaries not found after the build."

# If a SHA256SUMS file sits next to the binaries, verify before installing.
if [[ -f "${SCRIPT_DIR}/target/release/SHA256SUMS" ]]; then
    log "Verifying binary SHA256 checksums."
    (cd "${SCRIPT_DIR}/target/release" && sha256sum -c SHA256SUMS)
fi

# --- 2. Runtime dependencies -------------------------------------------------
missing=()
for cmd in ip resolvectl; do
    command -v "${cmd}" >/dev/null || missing+=("${cmd}")
done
if ! command -v wg >/dev/null; then
    missing+=(wireguard-tools)
fi
if [[ "${#missing[@]}" -gt 0 ]]; then
    warn "Missing dependencies: ${missing[*]}"
    warn "Install them with your package manager (e.g. dnf install wireguard-tools iproute2 systemd-resolved)."
    die "Prerequisites not satisfied."
fi

# --- 3. Install binaries, group and helper configuration ---------------------
log "Installing binaries and helper (sudo)."
"${SUDO[@]}" install -m 0755 "${BIN_CLIENT}" /usr/local/bin/eddie-rs
"${SUDO[@]}" install -m 0755 "${BIN_HELPER}" /usr/local/sbin/eddie-rs-helper
"${SUDO[@]}" install -d -m 0755 /etc/eddie-rs
"${SUDO[@]}" groupadd --system eddie-rs 2>/dev/null || true
"${SUDO[@]}" usermod -a -G eddie-rs "${TARGET_USER}"

if [[ ! -f /etc/eddie-rs/helper.toml ]]; then
    GID="$(getent group eddie-rs | cut -d: -f3)"
    log "Creating /etc/eddie-rs/helper.toml (GID ${GID}, UID ${TARGET_UID})."
    printf 'socket_path = "/run/eddie-rs/helper.sock"\nsocket_gid = %s\nallowed_uids = [%s]\n' \
        "${GID}" "${TARGET_UID}" | "${SUDO[@]}" tee /etc/eddie-rs/helper.toml >/dev/null
    "${SUDO[@]}" chmod 644 /etc/eddie-rs/helper.toml
else
    log "/etc/eddie-rs/helper.toml already exists: keeping it."
fi

"${SUDO[@]}" install -m 0644 "${SERVICE_FILE}" /etc/systemd/system/eddie-rs-helper.service
"${SUDO[@]}" systemctl daemon-reload
"${SUDO[@]}" systemctl enable --now eddie-rs-helper.service

# --- 4. Shell completions ----------------------------------------------------
# Uses the CLI's own installer, which probes distribution-specific target
# directories. A missing directory only skips that shell.
log "Installing shell completions (bash, zsh, fish) when target directories exist."
for shell in bash zsh fish; do
    "${SUDO[@]}" /usr/local/bin/eddie-rs completions "${shell}" --install || \
        warn "No completion directory for ${shell}: skipped (user install: eddie-rs completions ${shell} --install --user)."
done

# --- 5. User configuration ---------------------------------------------------
USER_CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/eddie-rs"
if [[ -n "${SUDO_USER:-}" ]]; then
    USER_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    USER_CONFIG_DIR="${USER_HOME}/.config/eddie-rs"
fi
mkdir -p "${USER_CONFIG_DIR}"
[[ -f "${USER_CONFIG_DIR}/airvpn.toml" ]] || cp "${SCRIPT_DIR}/examples/airvpn.toml" "${USER_CONFIG_DIR}/airvpn.toml"
if [[ ! -f "${USER_CONFIG_DIR}/airvpn-credentials.toml" ]]; then
    cp "${SCRIPT_DIR}/examples/airvpn-credentials.toml" "${USER_CONFIG_DIR}/airvpn-credentials.toml"
    chmod 600 "${USER_CONFIG_DIR}/airvpn-credentials.toml"
fi

cat <<EOF



Installation complete.

Next steps:
  1. Reconnect your session to pick up the eddie-rs group.
  2. Configure your credentials:   eddie-rs init
     (or edit ${USER_CONFIG_DIR}/airvpn-credentials.toml then chmod 600)
  3. Authenticate:                 eddie-rs login
  4. Choose your default key:      eddie-rs profiles default <key>
  5. Connect (fastest server):     eddie-rs connect
     (or a specific one:           eddie-rs connect <server> --keep-lan)

Helper state: $("${SUDO[@]}" systemctl is-active eddie-rs-helper.service)
EOF
