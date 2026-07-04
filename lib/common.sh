#!/usr/bin/env bash
# lib/common.sh - Shared primitives for the RHEL Security Audit Framework
# Read-only by design: this library never mutates the system under audit.
#
# Global invariants:
#   AUDIT_READONLY=1   Asserted at source time. Lint enforces no mutations.
#   No function here writes to the filesystem outside $REPORT_DIR/$OUTPUT_DIR.

# shellcheck disable=SC2034
AUDIT_READONLY=1

# ---------------------------------------------------------------------------
# Strict mode (modules inherit this via audit.sh sourcing common.sh first)
# ---------------------------------------------------------------------------
set -uo pipefail
IFS=$'\n\t'

# ---------------------------------------------------------------------------
# Color helpers (disabled when --no-color or non-tty)
# ---------------------------------------------------------------------------
if [[ "${AUDIT_COLOR:-auto}" == "always" ]] || { [[ "${AUDIT_COLOR:-auto}" == "auto" ]] && [[ -t 1 ]]; }; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_RED=$'\033[31m'
    C_GREEN=$'\033[32m'
    C_YELLOW=$'\033[33m'
    C_BLUE=$'\033[34m'
    C_MAGENTA=$'\033[35m'
    C_CYAN=$'\033[36m'
    C_GRAY=$'\033[90m'
else
    C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""
    C_BLUE=""; C_MAGENTA=""; C_CYAN=""; C_GRAY=""
fi

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
_log() {
    local level="$1"; shift
    local color=""
    case "$level" in
        INFO)  color="$C_CYAN" ;;
        WARN)  color="$C_YELLOW" ;;
        ERROR) color="$C_RED" ;;
        DEBUG) [[ -z "${AUDIT_DEBUG:-}" ]] && return 0; color="$C_GRAY" ;;
    esac
    printf '%s[%s]%s %s\n' "$color" "$level" "$C_RESET" "$*" >&2
}
log_info()  { _log INFO  "$@"; }
log_warn()  { _log WARN  "$@"; }
log_error() { _log ERROR "$@"; }
log_debug() { _log DEBUG "$@"; }

# ---------------------------------------------------------------------------
# Privilege / environment
# ---------------------------------------------------------------------------
require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        return 1
    fi
    return 0
}

is_root() { require_root; }

# Returns 0 if command exists, 1 otherwise. Uses `command -v` (POSIX).
cmd_exists() {
    command -v "$1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Distro helpers (lightweight; full detection in distro.sh)
# ---------------------------------------------------------------------------
detect_pkg_manager() {
    if cmd_exists dnf; then       echo "dnf"
    elif cmd_exists yum; then    echo "yum"
    elif cmd_exists apt-get; then echo "apt"
    elif cmd_exists apk; then    echo "apk"
    elif cmd_exists zypper; then echo "zypper"
    else echo "unknown"; fi
}

# ---------------------------------------------------------------------------
# Package queries (read-only)
# ---------------------------------------------------------------------------
pkg_installed() {
    local pkg="$1"
    local pm
    pm="$(detect_pkg_manager)"
    case "$pm" in
        dnf|yum) rpm -q "$pkg" >/dev/null 2>&1 ;;
        apt)     dpkg -s "$pkg" >/dev/null 2>&1 ;;
        apk)     apk info -e "$pkg" >/dev/null 2>&1 ;;
        zypper)  rpm -q "$pkg" >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

pkg_list_installed() {
    local pm
    pm="$(detect_pkg_manager)"
    case "$pm" in
        dnf|yum) rpm -qa --qf '%{NAME}\n' ;;
        apt)     dpkg -l | awk '/^ii/ {print $2}' ;;
        apk)     apk list --installed 2>/dev/null | sed 's/-[0-9].*//' ;;
        zypper)  rpm -qa --qf '%{NAME}\n' ;;
        *)       return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Service queries (systemd-aware; falls back gracefully)
# ---------------------------------------------------------------------------
service_active() {
    local svc="$1"
    if cmd_exists systemctl; then
        systemctl is-active "$svc" >/dev/null 2>&1
    elif cmd_exists service; then
        service "$svc" status >/dev/null 2>&1
    else
        return 2
    fi
}

service_enabled() {
    local svc="$1"
    if cmd_exists systemctl; then
        local s
        s="$(systemctl is-enabled "$svc" 2>/dev/null)"
        [[ "$s" == "enabled" || "$s" == "static" || "$s" == "preset" ]]
    else
        return 2
    fi
}

# ---------------------------------------------------------------------------
# Sysctl helpers
# ---------------------------------------------------------------------------
sysctl_get() {
    local key="$1"
    sysctl -n "$key" 2>/dev/null
}

sysctl_equals() {
    local key="$1" expected="$2"
    local actual
    actual="$(sysctl_get "$key")"
    [[ "$actual" == "$expected" ]]
}

sysctl_file_value() {
    # Read the effective persisted value from /etc/sysctl.conf + /etc/sysctl.d/*
    local key="$1"
    local val=""
    if [[ -f /etc/sysctl.conf ]]; then
        val="$(awk -v k="$key" '
            $1==k && $2=="=" { print $3; exit }
            $1==k            { print $2; exit }
        ' /etc/sysctl.conf 2>/dev/null)"
    fi
    if [[ -z "$val" ]]; then
        local f
        for f in /etc/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /run/sysctl.d/*.conf; do
            [[ -f "$f" ]] || continue
            val="$(awk -v k="$key" '
                $1==k && $2=="=" { print $3; exit }
                $1==k            { print $2; exit }
            ' "$f" 2>/dev/null)"
            [[ -n "$val" ]] && break
        done
    fi
    echo "$val"
}

# ---------------------------------------------------------------------------
# File / permission helpers
# ---------------------------------------------------------------------------
file_exists()  { [[ -e "$1" ]]; }
file_readable(){ [[ -r "$1" ]]; }

# Returns octal mode, e.g. "0644". 4 digits.
file_mode() {
    local path="$1"
    if [[ -e "$path" ]]; then
        stat -c '%04a' "$path" 2>/dev/null || stat -f '%04OLp' "$path" 2>/dev/null
    fi
}

file_owner() {
    local path="$1"
    if [[ -e "$path" ]]; then
        stat -c '%U' "$path" 2>/dev/null || stat -f '%Su' "$path" 2>/dev/null
    fi
}

file_group() {
    local path="$1"
    if [[ -e "$path" ]]; then
        stat -c '%G' "$path" 2>/dev/null || stat -f '%Sg' "$path" 2>/dev/null
    fi
}

# True if path mode is at least as restrictive as expected (only bits in
# $expected mask must NOT be set).
mode_no_extra_bits() {
    local path="$1" mask="$2"
    local mode
    mode="$(file_mode "$path")"
    [[ -z "$mode" ]] && return 2
    # mask is octal like "022" → test if any of those bits are set
    local dec_mode dec_mask
    dec_mode=$(( 8#$mode ))
    dec_mask=$(( 8#$mask ))
    [[ $(( dec_mode & dec_mask )) -eq 0 ]]
}

# ---------------------------------------------------------------------------
# Pattern / config parsing helpers
# ---------------------------------------------------------------------------
# Read a shell-style key=value or key value from a config file, ignoring
# comments and blank lines. Returns first match.
config_get() {
    local file="$1" key="$2"
    [[ -r "$file" ]] || return 1
    awk -v k="$key" '
        /^[[:space:]]*#/  { next }
        /^[[:space:]]*$/  { next }
        $1==k {
            if ($2=="=") { for (i=3;i<=NF;i++){ if(out!=""){out=out" "}; out=out $i } print out; exit }
            else         { for (i=2;i<=NF;i++){ if(out!=""){out=out" "}; out=out $i } print out; exit }
        }
    ' "$file" 2>/dev/null
}

# Read sshd effective config via `sshd -T` (requires root).
sshd_get() {
    local key="$1"
    if ! require_root; then return 2; fi
    if ! cmd_exists sshd; then return 2; fi
    sshd -T 2>/dev/null | awk -v k="${key}" '$1==k{ print $2; exit }'
}

# ---------------------------------------------------------------------------
# Find helpers (scoped, -xdev, error-suppressed)
# ---------------------------------------------------------------------------
find_suid() {
    find / -xdev -type f -perm -4000 -exec ls -l {} \; 2>/dev/null
}

find_sgid() {
    find / -xdev -type f -perm -2000 -exec ls -l {} \; 2>/dev/null
}

find_world_writable() {
    find / -xdev -type f -perm -0002 ! -type l -exec ls -l {} \; 2>/dev/null
}

find_orphan() {
    {
        find / -xdev -nouser 2>/dev/null
        find / -xdev -nogroup 2>/dev/null
    } | sort -u
}

# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------
hostname_get() {
    hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo "unknown"
}

kernel_get() {
    uname -r 2>/dev/null || echo "unknown"
}

os_release_field() {
    local field="$1"
    [[ -r /etc/os-release ]] || return 1
    awk -F= -v f="$field" '$1==f{ gsub(/"/,"",$2); print $2; exit }' /etc/os-release
}

# Safe numeric compare that tolerates empty/blank input.
num_ge() { [[ -n "${1:-}" && -n "${2:-}" ]] && (( $1 >= $2 )); }
num_le() { [[ -n "${1:-}" && -n "${2:-}" ]] && (( $1 <= $2 )); }
num_eq() { [[ -n "${1:-}" && -n "${2:-}" ]] && (( $1 == $2 )); }

# Trim leading/trailing whitespace
trim() {
    local s="$*"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

# Join array elements with a delimiter
join_by() {
    local delim="$1"; shift
    local out=""
    local x
    for x in "$@"; do
        [[ -z "$out" ]] && out="$x" || out="$out$delim$x"
    done
    printf '%s' "$out"
}

# Escape a string for safe HTML output
html_escape() {
    local s="$*"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    s="${s//\"/&quot;}"
    s="${s//\'/&apos;}"
    printf '%s' "$s"
}
