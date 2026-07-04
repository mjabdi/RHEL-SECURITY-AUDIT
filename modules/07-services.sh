#!/usr/bin/env bash
# modules/07-services.sh - Dangerous / unnecessary running services
# Checks for telnet, ftp, rsh, rlogin, rexec, cups, avahi, nfs, rpcbind, samba.

MODULE_TITLE="Running Services"
MODULE_ID="07-services"

module_07_services_run() {
    local mod="07-services"

    local dangerous_services=(
        telnet rsh-server rlogin rexec cups avahi-daemon nfs-server rpcbind smb dovecot
        vsftpd proftpd tftp xinetd ypserv ybind yppasswdd ypbind slapd squid snmpd
    )

    local found_active="" found_enabled=""
    local any=0

    local svc
    for svc in "${dangerous_services[@]}"; do
        local active=0 enabled=0
        if cmd_exists systemctl; then
            systemctl is-active "$svc" >/dev/null 2>&1 && active=1
            systemctl is-enabled "$svc" >/dev/null 2>&1 && enabled=1
        fi
        if [[ $active -eq 1 ]]; then
            found_active+="${svc} "
            any=1
        fi
        if [[ $enabled -eq 1 ]]; then
            found_enabled+="${svc} "
            any=1
        fi
    done

    if [[ $any -eq 1 ]]; then
        local cur=""
        [[ -n "$found_active" ]] && cur+="Active: ${found_active}. "
        [[ -n "$found_enabled" ]] && cur+="Enabled: ${found_enabled}"
        emit_fail "$mod" "Dangerous/unnecessary services detected" \
            "$cur" \
            "Disable and mask unnecessary services: systemctl disable --now <svc>." \
            "$(ref_get services.dangerous)" "HIGH"
    else
        emit_pass "$mod" "No dangerous/unnecessary services active or enabled" \
            "No matching services found" "" \
            "$(ref_get services.dangerous)" "MEDIUM"
    fi
}
