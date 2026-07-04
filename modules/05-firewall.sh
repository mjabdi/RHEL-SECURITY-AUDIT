#!/usr/bin/env bash
# modules/05-firewall.sh - Firewall status audit
# Checks: firewalld / iptables / nftables (RHEL); ufw/nftables (Debian)
# Verify: running, enabled, default deny, open ports, unexpected services.

MODULE_TITLE="Firewall"
MODULE_ID="05-firewall"

module_05_firewall_run() {
    local mod="05-firewall"

    # ---- Determine active firewall ----
    local fw=""
    if service_active firewalld || service_enabled firewalld; then
        fw="firewalld"
    elif service_active nftables || service_enabled nftables; then
        fw="nftables"
    elif is_debian && (service_active ufw || service_enabled ufw); then
        fw="ufw"
    elif cmd_exists iptables && (iptables -nL 2>/dev/null | head -1 | grep -q .); then
        fw="iptables"
    fi

    if [[ -z "$fw" ]]; then
        emit_fail "$mod" "No firewall detected or running" \
            "firewalld/nftables/ufw/iptables not active" \
            "Install and enable a firewall: dnf install firewalld; systemctl enable --now firewalld." \
            "$(ref_get firewall.active)" "HIGH"
        return
    fi

    emit_pass "$mod" "Active firewall: ${fw}" \
        "Firewall in use: ${fw}" "" "$(ref_get firewall.active)" "HIGH"

    # ---- Enabled on boot? ----
    case "$fw" in
        firewalld)
            if service_enabled firewalld; then
                emit_pass "$mod" "firewalld is enabled on boot" \
                    "firewalld enabled" "" "$(ref_get firewall.enabled)" "HIGH"
            else
                emit_fail "$mod" "firewalld is NOT enabled on boot" \
                    "firewalld not enabled" \
                    "Enable: systemctl enable firewalld." \
                    "$(ref_get firewall.enabled)" "HIGH"
            fi

            # Default zone + policy
            if cmd_exists firewall-cmd; then
                local def_zone
                def_zone="$(firewall-cmd --get-default-zone 2>/dev/null)"
                def_zone="$(trim "${def_zone:-}")"
                emit_info "$mod" "Default firewalld zone: ${def_zone:-unknown}" \
                    "Default zone: ${def_zone:-?}" \
                    "Use a restrictive default zone (e.g. 'drop' or 'block')." \
                    "$(ref_get firewall.default)" "LOW"

                # Open services/ports in default zone
                local open_services open_ports
                open_services="$(firewall-cmd --list-services --zone="${def_zone:-public}" 2>/dev/null)"
                open_ports="$(firewall-cmd --list-ports --zone="${def_zone:-public}" 2>/dev/null)"
                emit_info "$mod" "Open services: ${open_services:-none}; open ports: ${open_ports:-none}" \
                    "Services: ${open_services:-none} | Ports: ${open_ports:-none}" \
                    "Limit exposed services and ports to the minimum required." \
                    "$(ref_get firewall.services)" "MEDIUM"
            fi
            ;;
        nftables)
            if service_enabled nftables; then
                emit_pass "$mod" "nftables is enabled on boot" \
                    "nftables enabled" "" "$(ref_get firewall.enabled)" "HIGH"
            else
                emit_fail "$mod" "nftables is NOT enabled on boot" \
                    "nftables not enabled" \
                    "Enable: systemctl enable nftables." \
                    "$(ref_get firewall.enabled)" "HIGH"
            fi
            local rules_count=0
            if cmd_exists nft; then
                rules_count="$(nft list ruleset 2>/dev/null | grep -c '^\s*\(tcp\|udp\|icmp\|ip\|ip6\|chain\)')"
            fi
            if [[ "$rules_count" -gt 0 ]]; then
                emit_pass "$mod" "nftables ruleset is populated (${rules_count} rule lines)" \
                    "nft ruleset has ${rules_count} entries" "" \
                    "$(ref_get firewall.default)" "MEDIUM"
            else
                emit_warn "$mod" "nftables ruleset is empty" \
                    "nft list ruleset returned 0 rules" \
                    "Define a default-deny ruleset in /etc/nftables.conf." \
                    "$(ref_get firewall.default)" "MEDIUM"
            fi
            ;;
        ufw)
            if cmd_exists ufw; then
                local ufw_status
                ufw_status="$(ufw status verbose 2>/dev/null)"
                if echo "$ufw_status" | grep -q 'Status: active'; then
                    emit_pass "$mod" "ufw is active" \
                        "ufw active" "" "$(ref_get firewall.active)" "HIGH"
                else
                    emit_fail "$mod" "ufw is not active" \
                        "ufw inactive" \
                        "Enable: ufw enable (after configuring rules)." \
                        "$(ref_get firewall.active)" "HIGH"
                fi
                if echo "$ufw_status" | grep -q 'deny (incoming)'; then
                    emit_pass "$mod" "ufw default incoming policy: deny" \
                        "default deny incoming" "" "$(ref_get firewall.default)" "HIGH"
                else
                    emit_fail "$mod" "ufw default incoming policy is not deny" \
                        "ufw default incoming" \
                        "Set: ufw default deny incoming." \
                        "$(ref_get firewall.default)" "HIGH"
                fi
            fi
            ;;
        iptables)
            local pol
            pol="$(iptables -nL INPUT 2>/dev/null | awk 'NR==1{print $4}')"
            if [[ "$pol" == "DROP" ]]; then
                emit_pass "$mod" "iptables INPUT default policy: DROP" \
                    "INPUT policy: DROP" "" "$(ref_get firewall.default)" "HIGH"
            else
                emit_warn "$mod" "iptables INPUT default policy: ${pol:-unknown}" \
                    "INPUT policy: ${pol:-?}" \
                    "Set INPUT default policy to DROP and explicitly allow required services." \
                    "$(ref_get firewall.default)" "MEDIUM"
            fi
            ;;
    esac
}
