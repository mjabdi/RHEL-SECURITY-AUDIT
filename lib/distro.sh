#!/usr/bin/env bash
# lib/distro.sh - Distribution family detection and dispatch
#
# Exports globals:
#   DISTRO_FAMILY   = "rhel" | "debian" | "suse" | "arch" | "unknown"
#   DISTRO_ID       = id from /etc/os-release (e.g. "rhel", "ubuntu", "almalinux")
#   DISTRO_VERSION  = VERSION_ID (e.g. "9.2", "22.04")
#   DISTRO_NAME     = PRETTY_NAME
#   DISTRO_CODENAME  = UBUNTU_CODENAME or empty

distro_detect() {
    DISTRO_FAMILY="unknown"
    DISTRO_ID=""
    DISTRO_VERSION=""
    DISTRO_NAME=""
    DISTRO_CODENAME=""

    if [[ -r /etc/os-release ]]; then
        DISTRO_ID="$(os_release_field ID)"
        DISTRO_VERSION="$(os_release_field VERSION_ID)"
        DISTRO_NAME="$(os_release_field PRETTY_NAME)"
        DISTRO_CODENAME="$(os_release_field UBUNTU_CODENAME)"
        case "$DISTRO_ID" in
            rhel|centos|almalinux|rocky|ol|oracle|fedora|nobara|scientific)
                DISTRO_FAMILY="rhel" ;;
            debian|ubuntu|linuxmint|kali|parrot|raspbian)
                DISTRO_FAMILY="debian" ;;
            opensuse-leap|opensuse-tumbleweed|suse|sles)
                DISTRO_FAMILY="suse" ;;
            arch|manjaro|garuda|endeavouros)
                DISTRO_FAMILY="arch" ;;
            alpine)
                DISTRO_FAMILY="alpine" ;;
            *) DISTRO_FAMILY="unknown" ;;
        esac
    elif [[ -r /etc/redhat-release ]]; then
        DISTRO_FAMILY="rhel"
        DISTRO_ID="rhel"
        DISTRO_NAME="$(cat /etc/redhat-release)"
    elif [[ -r /etc/debian_version ]]; then
        DISTRO_FAMILY="debian"
        DISTRO_ID="debian"
        DISTRO_VERSION="$(cat /etc/debian_version)"
    else
        DISTRO_FAMILY="unknown"
        DISTRO_ID="unknown"
    fi

    # Export for subshells
    export DISTRO_FAMILY DISTRO_ID DISTRO_VERSION DISTRO_NAME DISTRO_CODENAME
}

# Predicate: are we on a RHEL-family system?
is_rhel()    { [[ "$DISTRO_FAMILY" == "rhel" ]]; }
is_debian()  { [[ "$DISTRO_FAMILY" == "debian" ]]; }
is_suse()    { [[ "$DISTRO_FAMILY" == "suse" ]]; }
is_arch()    { [[ "$DISTRO_FAMILY" == "arch" ]]; }

# Major version integer (e.g. "9" for "9.2", "22" for "22.04")
distro_major() {
    if [[ -n "${DISTRO_VERSION:-}" ]]; then
        echo "${DISTRO_VERSION%%.*}"
    else
        echo ""
    fi
}

# Echo a human-readable distro banner line.
distro_banner() {
    printf '%s (%s) v%s' \
        "${DISTRO_NAME:-unknown}" \
        "${DISTRO_FAMILY:-unknown}" \
        "${DISTRO_VERSION:-?}"
}

# Run code if RHEL family
on_rhel() {
    if is_rhel; then eval "$1"; fi
}

on_debian() {
    if is_debian; then eval "$1"; fi
}
