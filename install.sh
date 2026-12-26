#!/usr/bin/env bash
# eddie-rs one-command installer (Linux, systemd).
#
# Usage from a source checkout:
#   ./install.sh
#
# The script is idempotent: an existing /etc/eddie-rs/helper.toml is never
# overwritten. It uses sudo only for the installation steps, never eval, and
# only installs files whose origin is the local checkout (or a release archive
# accompanied by SHA256SUMS — mandatory for archives — verified before
# installation, plus the cosign keyless signature when cosign is available).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Binaries are looked up in target/release/ (source checkout) or next to this
# script (flat release tarball layout).
if [[ -x "${SCRIPT_DIR}/target/release/eddie-rs" ]]; then
    BIN_DIR="${SCRIPT_DIR}/target/release"
else
    BIN_DIR="${SCRIPT_DIR}"
fi
BIN_CLIENT="${BIN_DIR}/eddie-rs"
BIN_HELPER="${BIN_DIR}/eddie-rs-helper"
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
    if [[ -f "${SCRIPT_DIR}/scripts/podman-build.sh" ]]; then
        log "Release binaries missing: building in Podman (no global installation)."
        command -v podman >/dev/null || die "podman is required to build from sources."
        "${SCRIPT_DIR}/scripts/podman-build.sh"
    else
        die "Binaries not found next to this script; download the release tarball."
    fi
fi
[[ -x "${BIN_CLIENT}" && -x "${BIN_HELPER}" ]] || die "Binaries not found after the build."

# Checksum verification. For the flat release-archive layout (binaries next
# to this script) SHA256SUMS is MANDATORY: installing an unverified archive
# is refused (issue #8). Source checkouts built locally (target/release)
# have no published sums and are verified by the build itself; if a sums
# file is present there, it is still verified.
if [[ "${BIN_DIR}" == "${SCRIPT_DIR}" ]]; then
    [[ -f "${BIN_DIR}/SHA256SUMS" ]] \
        || die "SHA256SUMS not found next to the binaries; refusing to install an unverified release archive."
    log "Verifying binary SHA256 checksums (mandatory for release archives)."
    (cd "${BIN_DIR}" && sha256sum -c SHA256SUMS)
    # Authenticity (issue #8): when the archive carries a cosign keyless
    # signature, verify it — fail closed on any mismatch. The expected
    # signer identity is this repository's release workflow (any v* tag).
    if [[ -f "${BIN_DIR}/SHA256SUMS.sig" && -f "${BIN_DIR}/SHA256SUMS.pem" ]]; then
        if command -v cosign >/dev/null; then
            log "Verifying the cosign signature of SHA256SUMS."
            cosign verify-blob \
                --signature "${BIN_DIR}/SHA256SUMS.sig" \
                --certificate "${BIN_DIR}/SHA256SUMS.pem" \
                --certificate-oidc-issuer "https://github.com/login/oauth2" \
                --certificate-identity-regexp "^https://github\\.com/blutch112/eddie-rs/\\.github/workflows/release\\.yml@refs/tags/v.*$" \
                "${BIN_DIR}/SHA256SUMS"
        else
            warn "cosign not found: the SHA256SUMS signature could NOT be verified (checksums only). Install cosign to verify artifact authenticity."
        fi
    fi
elif [[ -f "${BIN_DIR}/SHA256SUMS" ]]; then
    log "Verifying binary SHA256 checksums."
    (cd "${BIN_DIR}" && sha256sum -c SHA256SUMS)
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
# Pre-generated scripts committed in examples/completions/ (kept in sync with
# the CLI by tests/completions_fresh.rs). Distribution variants are handled by
# probing several standard target directories; when none exists yet (shell not
# installed), the primary directory is created so the completion is ready if
# the shell is installed later.
log "Installing shell completions (bash, zsh, fish)."
copy_completion() { # <source file> <dir 1> <dir 2> <target name>
    local src="$1" name="$4" dir
    for dir in "$2" "$3"; do
        if [[ -d "${dir}" ]]; then
            "${SUDO[@]}" install -m 0644 "${src}" "${dir}/${name}" \
                && log "Installed ${name} in ${dir}." && return 0
        fi
    done
    if "${SUDO[@]}" mkdir -p "$2" \
        && "${SUDO[@]}" install -m 0644 "${src}" "$2/${name}"; then
        log "Installed ${name} in $2 (directory created)."
    else
        warn "Could not install ${name}: manual copy from examples/completions/."
    fi
    return 0
}
copy_completion "${SCRIPT_DIR}/examples/completions/eddie-rs.bash" \
    /usr/share/bash-completion/completions /etc/bash_completion.d eddie-rs
copy_completion "${SCRIPT_DIR}/examples/completions/_eddie-rs" \
    /usr/share/zsh/site-functions /usr/local/share/zsh/site-functions _eddie-rs
copy_completion "${SCRIPT_DIR}/examples/completions/eddie-rs.fish" \
    /usr/share/fish/vendor_completions.d /etc/fish/completions eddie-rs.fish

# --- 5. User configuration ---------------------------------------------------
# Created as the target user, never as root: under `sudo ./install.sh` the
# whole script runs as root, and root-owned files in the user's home would
# lock the user out of their own configuration (issue #13).
USER_CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/eddie-rs"
AS_USER=()
if [[ -n "${SUDO_USER:-}" ]]; then
    USER_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    USER_CONFIG_DIR="${USER_HOME}/.config/eddie-rs"
    # runuser (util-linux) is always available to root; fall back to sudo -u.
    if command -v runuser >/dev/null; then
        AS_USER=(runuser -u "${SUDO_USER}" --)
    else
        AS_USER=(sudo -u "${SUDO_USER}")
    fi
fi
"${AS_USER[@]}" mkdir -p "${USER_CONFIG_DIR}"
if [[ -n "${SUDO_USER:-}" ]]; then
    # Copy as root with explicit ownership and modes: the target user may be
    # unable to read SCRIPT_DIR (e.g. an admin installing from /root or from
    # another user's home), and root-side cp would leave root-owned files in
    # the user's home (issue #13). install -o/-g/-m guarantees both properties.
    TARGET_GROUP="$(id -gn "${SUDO_USER}")"
    # Root must never write through a symlink planted in the user's home.
    for d in "${USER_HOME}/.config" "${USER_CONFIG_DIR}"; do
        [[ -L "${d}" ]] && die "refusing symlinked config path: ${d}"
    done
    # Repair a root-owned config dir left by a 0.5.0 install (issue #13).
    [[ "$(stat -c %u "${USER_CONFIG_DIR}")" == "0" ]] \
        && chown "${SUDO_USER}:${TARGET_GROUP}" "${USER_CONFIG_DIR}"
    [[ "$(stat -c %u "${USER_CONFIG_DIR}")" == "${TARGET_UID}" ]] \
        || die "config dir not owned by ${SUDO_USER}: ${USER_CONFIG_DIR}"
    [[ -f "${USER_CONFIG_DIR}/airvpn.toml" ]] || \
        install -o "${SUDO_USER}" -g "${TARGET_GROUP}" -m 0644 \
            "${SCRIPT_DIR}/examples/airvpn.toml" "${USER_CONFIG_DIR}/airvpn.toml"
    if [[ ! -f "${USER_CONFIG_DIR}/airvpn-credentials.toml" ]]; then
        install -o "${SUDO_USER}" -g "${TARGET_GROUP}" -m 0600 \
            "${SCRIPT_DIR}/examples/airvpn-credentials.toml" "${USER_CONFIG_DIR}/airvpn-credentials.toml"
    fi
    # Repair root-owned existing files left by a 0.5.0 install (issue #13).
    for f in airvpn.toml airvpn-credentials.toml; do
        p="${USER_CONFIG_DIR}/${f}"
        if [[ -f "${p}" && ! -L "${p}" && "$(stat -c %u "${p}")" == "0" ]]; then
            chown "${SUDO_USER}:${TARGET_GROUP}" "${p}"
        fi
    done
else
    [[ -f "${USER_CONFIG_DIR}/airvpn.toml" ]] || cp "${SCRIPT_DIR}/examples/airvpn.toml" "${USER_CONFIG_DIR}/airvpn.toml"
    if [[ ! -f "${USER_CONFIG_DIR}/airvpn-credentials.toml" ]]; then
        cp "${SCRIPT_DIR}/examples/airvpn-credentials.toml" "${USER_CONFIG_DIR}/airvpn-credentials.toml"
        chmod 600 "${USER_CONFIG_DIR}/airvpn-credentials.toml"
    fi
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
