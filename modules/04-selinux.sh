#!/usr/bin/env bash
# modules/04-selinux.sh - SELinux status audit
# Checks: Disabled / Permissive / Enforcing, getenforce, sestatus, config.

MODULE_TITLE="SELinux"
MODULE_ID="04-selinux"

module_04_selinux_run() {
    local mod="04-selinux"

    if ! cmd_exists getenforce; then
        if is_debian; then
            emit_skip "$mod" "SELinux is not standard on Debian-family; skipping" \
                "SELinux not installed" \
                "On Debian/Ubuntu consider AppArmor or install selinux-basics." \
                "$(ref_get selinux.mode)" "LOW"
        else
            emit_fail "$mod" "SELinux tools (getenforce) not installed" \
                "getenforce missing" \
                "Install policycoreutils: dnf install policycoreutils selinux-policy-targeted." \
                "$(ref_get selinux.mode)" "HIGH"
        fi
        return
    fi

    local mode
    mode="$(getenforce 2>/dev/null)"
    mode="$(trim "${mode:-}")"

    case "$mode" in
        Enforcing)
            emit_pass "$mod" "SELinux is Enforcing" \
                "Current mode: Enforcing" "" "$(ref_get selinux.mode)" "HIGH"
            ;;
        Permissive)
            emit_fail "$mod" "SELinux is Permissive (logs but does not enforce)" \
                "Current mode: Permissive" \
                "Set SELinux to Enforcing: setenforce 1 and edit /etc/selinux/config." \
                "$(ref_get selinux.mode)" "HIGH"
            ;;
        Disabled)
            emit_fail "$mod" "SELinux is Disabled" \
                "Current mode: Disabled" \
                "Enable SELinux: set SELINUX=enforcing in /etc/selinux/config and reboot." \
                "$(ref_get selinux.mode)" "CRITICAL"
            ;;
        *)
            emit_warn "$mod" "SELinux status unknown: '${mode}'" \
                "getenforce returned: '${mode}'" \
                "Verify SELinux installation and policy." \
                "$(ref_get selinux.mode)" "MEDIUM"
            ;;
    esac

    # ---- sestatus details ----
    if cmd_exists sestatus; then
        local policy
        policy="$(sestatus 2>/dev/null | awk -F: '/Loaded policy name/{gsub(/^ /,"",$2);print $2}')"
        policy="$(trim "${policy:-}")"
        if [[ -n "$policy" ]]; then
            if [[ "$policy" == "targeted" || "$policy" == "mls" ]]; then
                emit_pass "$mod" "SELinux policy: ${policy}" \
                    "Policy: ${policy}" "" "$(ref_get selinux.policy)" "MEDIUM"
            else
                emit_warn "$mod" "SELinux policy is '${policy}' (expected targeted or mls)" \
                    "Policy: ${policy}" \
                    "Use the standard 'targeted' policy for RHEL." \
                    "$(ref_get selinux.policy)" "MEDIUM"
            fi
        fi
    fi

    # ---- Config file persistence ----
    local selinux_config="/etc/selinux/config"
    if file_readable "$selinux_config"; then
        local cfg_mode
        cfg_mode="$(config_get "$selinux_config" SELINUX)"
        cfg_mode="$(trim "${cfg_mode:-}")"
        if [[ "$cfg_mode" == "enforcing" ]]; then
            emit_pass "$mod" "/etc/selinux/config: SELINUX=enforcing (persistent)" \
                "SELINUX=${cfg_mode}" "" "$(ref_get selinux.config)" "HIGH"
        elif [[ "$cfg_mode" == "permissive" || "$cfg_mode" == "disabled" ]]; then
            emit_fail "$mod" "/etc/selinux/config: SELINUX=${cfg_mode} (not enforcing on boot)" \
                "SELINUX=${cfg_mode}" \
                "Set SELINUX=enforcing in ${selinux_config}." \
                "$(ref_get selinux.config)" "HIGH"
        else
            emit_warn "$mod" "/etc/selinux/config: SELINUX not set or unknown ('${cfg_mode}')" \
                "SELINUX=${cfg_mode}" \
                "Set SELINUX=enforcing in ${selinux_config}." \
                "$(ref_get selinux.config)" "MEDIUM"
        fi
    fi
}
