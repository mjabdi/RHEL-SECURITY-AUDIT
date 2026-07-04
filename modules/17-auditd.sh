#!/usr/bin/env bash
# modules/17-auditd.sh - auditd status audit
# Verify: installed, running, enabled, rules loaded.

MODULE_TITLE="Audit Daemon"
MODULE_ID="17-auditd"

module_17_auditd_run() {
    local mod="17-auditd"

    # ---- Installed ----
    if ! pkg_installed audit; then
        if ! pkg_installed auditd && ! pkg_installed audit; then
            if is_debian; then
                emit_fail "$mod" "auditd not installed" \
                    "auditd package absent" \
                    "Install: apt install auditd audispd-plugins." \
                    "$(ref_get auditd.installed)" "HIGH"
            else
                emit_fail "$mod" "audit package not installed" \
                    "audit absent" \
                    "Install: dnf install audit." \
                    "$(ref_get auditd.installed)" "HIGH"
            fi
            return
        fi
    fi
    emit_pass "$mod" "auditd is installed" \
        "audit/auditd present" "" "$(ref_get auditd.installed)" "MEDIUM"

    # ---- Active ----
    if service_active auditd; then
        emit_pass "$mod" "auditd is running" \
            "auditd active" "" "$(ref_get auditd.active)" "HIGH"
    else
        emit_fail "$mod" "auditd is NOT running" \
            "auditd not active" \
            "Start auditd: systemctl start auditd." \
            "$(ref_get auditd.active)" "HIGH"
    fi

    # ---- Enabled on boot ----
    if service_enabled auditd; then
        emit_pass "$mod" "auditd is enabled on boot" \
            "auditd enabled" "" "$(ref_get auditd.enabled)" "HIGH"
    else
        emit_fail "$mod" "auditd is NOT enabled on boot" \
            "auditd not enabled" \
            "Enable: systemctl enable auditd." \
            "$(ref_get auditd.enabled)" "HIGH"
    fi

    # ---- Rules loaded ----
    local rule_count=0
    if cmd_exists auditctl; then
        rule_count="$(auditctl -l 2>/dev/null | grep -c . || true)"
    fi
    if [[ "$rule_count" -gt 0 ]]; then
        emit_pass "$mod" "${rule_count} audit rules loaded" \
            "Rules: ${rule_count}" "" "$(ref_get auditd.rules)" "MEDIUM"
    else
        emit_warn "$mod" "No audit rules loaded (auditctl -l returned nothing)" \
            "0 rules" \
            "Load a baseline ruleset (e.g. /usr/share/doc/audit-*/rules or CIS-provided)." \
            "$(ref_get auditd.rules)" "MEDIUM"
    fi
}
