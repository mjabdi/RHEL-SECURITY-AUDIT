#!/usr/bin/env bash
# modules/10-sysctl.sh - Sysctl network hardening audit
# Audits ~40 net.ipv4/ipv6 + kernel parameters.

MODULE_TITLE="Sysctl Hardening"
MODULE_ID="10-sysctl"

# Helper: audit one sysctl key against expected value
# Args: key expected severity cis_ref_title
_sysctl_check() {
    local key="$1" expected="$2" sev="$3" reftitle="$4" mod="10-sysctl"
    local actual
    actual="$(sysctl_get "$key")"
    actual="$(trim "${actual:-}")"
    local ref
    ref="$(ref_get "$reftitle")"
    if [[ "$actual" == "$expected" ]]; then
        emit_pass "$mod" "${key} = ${expected}" \
            "${key}=${actual}" "" "$ref" "$sev"
    else
        emit_fail "$mod" "${key} = ${actual:-unset} (expected ${expected})" \
            "${key}=${actual:-unset}" \
            "Set ${key}=${expected} in /etc/sysctl.d/." \
            "$ref" "$sev"
    fi
}

module_10_sysctl_run() {
    local mod="10-sysctl"

    # ---- IPv4 forwarding ----
    _sysctl_check net.ipv4.ip_forward 0 HIGH sysctl.ip_forward

    # ---- Redirects ----
    _sysctl_check net.ipv4.conf.all.accept_redirects 0 MEDIUM sysctl.accept_redirects
    _sysctl_check net.ipv4.conf.default.accept_redirects 0 MEDIUM sysctl.accept_redirects
    _sysctl_check net.ipv4.conf.all.send_redirects 0 MEDIUM sysctl.send_redirects
    _sysctl_check net.ipv4.conf.default.send_redirects 0 MEDIUM sysctl.send_redirects
    _sysctl_check net.ipv4.conf.all.secure_redirects 0 MEDIUM sysctl.secure_redirects
    _sysctl_check net.ipv4.conf.default.secure_redirects 0 MEDIUM sysctl.secure_redirects

    # ---- Source routing ----
    _sysctl_check net.ipv4.conf.all.accept_source_route 0 MEDIUM sysctl.source_route
    _sysctl_check net.ipv4.conf.default.accept_source_route 0 MEDIUM sysctl.source_route

    # ---- ICMP / martians ----
    _sysctl_check net.ipv4.conf.all.log_martians 1 LOW sysctl.log_martians
    _sysctl_check net.ipv4.conf.default.log_martians 1 LOW sysctl.log_martians
    _sysctl_check net.ipv4.icmp_echo_ignore_broadcasts 1 LOW sysctl.icmp_ignore
    _sysctl_check net.ipv4.icmp_ignore_bogus_error_responses 1 LOW sysctl.icmp_ignore

    # ---- Reverse path filter ----
    _sysctl_check net.ipv4.conf.all.rp_filter 1 MEDIUM sysctl.rp_filter
    _sysctl_check net.ipv4.conf.default.rp_filter 1 MEDIUM sysctl.rp_filter

    # ---- TCP hardening ----
    _sysctl_check net.ipv4.tcp_syncookies 1 MEDIUM sysctl.tcp_syncookies
    _sysctl_check net.ipv4.tcp_rfc1337 1 LOW sysctl.tcp_rfc1337
    _sysctl_check net.ipv4.tcp_timestamps 0 LOW sysctl.tcp_timestamps

    # ---- IPv6 (skip entirely if disabled at kernel) ----
    local ipv6_disabled
    ipv6_disabled="$(sysctl_get net.ipv6.conf.all.disable_ipv6)"
    ipv6_disabled="$(trim "${ipv6_disabled:-}")"
    if [[ "$ipv6_disabled" == "1" ]]; then
        emit_pass "$mod" "IPv6 is disabled (net.ipv6.conf.all.disable_ipv6=1)" \
            "IPv6 disabled" "" "$(ref_get sysctl.ipv6_disabled)" "MEDIUM"
    else
        _sysctl_check net.ipv6.conf.all.accept_ra 0 LOW sysctl.ipv6_accept_ra
        _sysctl_check net.ipv6.conf.default.accept_ra 0 LOW sysctl.ipv6_accept_ra
        _sysctl_check net.ipv6.conf.all.accept_redirects 0 MEDIUM sysctl.ipv6_redirects
        _sysctl_check net.ipv6.conf.default.accept_redirects 0 MEDIUM sysctl.ipv6_redirects
        _sysctl_check net.ipv6.conf.all.accept_source_route 0 MEDIUM sysctl.ipv6_accept_source_route
        _sysctl_check net.ipv6.conf.default.accept_source_route 0 MEDIUM sysctl.ipv6_accept_source_route
    fi

    # ---- Additional kernel hardening ----
    _sysctl_check net.ipv4.conf.all.arp_ignore 1 LOW sysctl.rp_filter
    _sysctl_check net.ipv4.conf.default.arp_ignore 1 LOW sysctl.rp_filter
    _sysctl_check net.ipv4.conf.all.arp_announce 2 LOW sysctl.rp_filter
    _sysctl_check net.ipv4.conf.default.arp_announce 2 LOW sysctl.rp_filter
    _sysctl_check net.ipv4.tcp_max_syn_backlog 2048 LOW sysctl.tcp_syncookies

    # ---- TCP keepalive (optional hardening) ----
    local ka_time
    ka_time="$(sysctl_get net.ipv4.tcp_keepalive_time)"
    ka_time="$(trim "${ka_time:-}")"
    if [[ "$ka_time" =~ ^[0-9]+$ ]] && [[ "$ka_time" -le 600 ]]; then
        emit_pass "$mod" "tcp_keepalive_time = ${ka_time} (<= 600)" \
            "net.ipv4.tcp_keepalive_time=${ka_time}" "" \
            "$(ref_get sysctl.tcp_syncookies)" "LOW"
    else
        emit_warn "$mod" "tcp_keepalive_time = ${ka_time:-unset} (consider <= 600)" \
            "net.ipv4.tcp_keepalive_time=${ka_time:-unset}" \
            "Set net.ipv4.tcp_keepalive_time=600 to reclaim dead connections sooner." \
            "$(ref_get sysctl.tcp_syncookies)" "LOW"
    fi
}
