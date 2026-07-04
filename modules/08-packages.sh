#!/usr/bin/env bash
# modules/08-packages.sh - Unnecessary installed packages
# Searches for: telnet, rsh, ftp, xinetd, wireshark, gcc, make, netcat, nmap, tcpdump.

MODULE_TITLE="Installed Packages"
MODULE_ID="08-packages"

module_08_packages_run() {
    local mod="08-packages"

    local risky_pkgs=(
        telnet rsh-client rsh-server ftp vsftpd proftpd xinetd wireshark tshark
        gcc make build-essential netcat-openbsd ncat nmap tcpdump john hashcat
        hydra medusa nikto sqlmap aircrack-ng
    )

    local found=""
    local p
    for p in "${risky_pkgs[@]}"; do
        if pkg_installed "$p" 2>/dev/null; then
            found+="${p} "
        fi
    done

    # Development toolchains
    local dev_pkgs=""
    for p in gcc g++ make cmake automake autoconf; do
        if pkg_installed "$p" 2>/dev/null; then
            dev_pkgs+="${p} "
        fi
    done

    if [[ -n "$found" ]]; then
        emit_fail "$mod" "Unnecessary/risky packages installed: ${found}" \
            "Installed: ${found}" \
            "Remove unnecessary packages: dnf remove <pkg> (RHEL) / apt remove <pkg> (Debian)." \
            "$(ref_get packages.unnecessary)" "MEDIUM"
    else
        emit_pass "$mod" "No risky/unnecessary packages detected" \
            "None of the audited packages found" "" \
            "$(ref_get packages.unnecessary)" "LOW"
    fi

    if [[ -n "$dev_pkgs" ]]; then
        emit_warn "$mod" "Development tools present on server: ${dev_pkgs}" \
            "Installed dev tools: ${dev_pkgs}" \
            "Remove compilers/build tools from production servers: dnf remove gcc make." \
            "$(ref_get packages.unnecessary)" "LOW"
    else
        emit_pass "$mod" "No development toolchain installed" \
            "gcc/make absent" "" "$(ref_get packages.unnecessary)" "LOW"
    fi
}
