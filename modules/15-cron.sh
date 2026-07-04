#!/usr/bin/env bash
# modules/15-cron.sh - Cron / at access control audit
# Audit: cron.allow, cron.deny, at.allow, at.deny, permissions.

MODULE_TITLE="Cron Security"
MODULE_ID="15-cron"

module_15_cron_run() {
    local mod="15-cron"

    local cron_allow="/etc/cron.allow"
    local cron_deny="/etc/cron.deny"
    local at_allow="/etc/at.allow"
    local at_deny="/etc/at.deny"

    # ---- cron.allow existence (preferred control) ----
    if file_exists "$cron_allow"; then
        local m o
        m="$(file_mode "$cron_allow")"; o="$(file_owner "$cron_allow")"
        if [[ "$o" == "root" ]] && [[ "$m" == "0600" || "$m" == "0640" || "$m" == "0644" ]]; then
            emit_pass "$mod" "${cron_allow} exists, mode=${m}, owner=root" \
                "${cron_allow}: ${m} root" "" \
                "$(ref_get cron.allow)" "MEDIUM"
        else
            emit_warn "$mod" "${cron_allow} mode=${m} owner=${o} (consider 0600 root)" \
                "${cron_allow}: ${m} ${o}" \
                "chmod 0600 ${cron_allow}; chown root:root ${cron_allow}." \
                "$(ref_get cron.allow)" "MEDIUM"
        fi
    else
        # If neither allow nor deny exist, all users can use cron
        if file_exists "$cron_deny"; then
            emit_warn "$mod" "${cron_deny} present but ${cron_allow} missing" \
                "${cron_allow} absent, ${cron_deny} present" \
                "Prefer ${cron_allow} to explicitly list authorized cron users." \
                "$(ref_get cron.deny)" "LOW"
        else
            emit_fail "$mod" "Neither ${cron_allow} nor ${cron_deny} exists — all users may use cron" \
                "No cron access control" \
                "Create ${cron_allow} listing only authorized users: touch ${cron_allow}; chmod 0600 ${cron_allow}." \
                "$(ref_get cron.allow)" "MEDIUM"
        fi
    fi

    # ---- cron.deny should be empty if present ----
    if file_exists "$cron_deny"; then
        if [[ -s "$cron_deny" ]]; then
            local contents
            contents="$(tr '\n' ' ' <"$cron_deny")"
            emit_info "$mod" "${cron_deny} lists denied users: ${contents}" \
                "Denied users: ${contents}" \
                "Deny-list approach is weaker than allow-listing via ${cron_allow}." \
                "$(ref_get cron.deny)" "LOW"
        fi
    fi

    # ---- at.allow / at.deny ----
    if file_exists "$at_allow"; then
        local m o
        m="$(file_mode "$at_allow")"; o="$(file_owner "$at_allow")"
        if [[ "$o" == "root" ]] && [[ "$m" == "0600" || "$m" == "0640" || "$m" == "0644" ]]; then
            emit_pass "$mod" "${at_allow} exists, mode=${m}, owner=root" \
                "${at_allow}: ${m} root" "" \
                "$(ref_get cron.at_allow)" "LOW"
        else
            emit_warn "$mod" "${at_allow} mode=${m} owner=${o}" \
                "${at_allow}: ${m} ${o}" \
                "chmod 0600 ${at_allow}; chown root:root ${at_allow}." \
                "$(ref_get cron.at_allow)" "LOW"
        fi
    elif file_exists "$at_deny"; then
        emit_warn "$mod" "${at_deny} present but ${at_allow} missing" \
            "${at_allow} absent, ${at_deny} present" \
            "Prefer ${at_allow} to explicitly list authorized at users." \
                "$(ref_get cron.at_deny)" "LOW"
    else
        emit_warn "$mod" "Neither ${at_allow} nor ${at_deny} — all users may use at" \
            "No at access control" \
            "Create ${at_allow} listing only authorized users." \
            "$(ref_get cron.at_allow)" "LOW"
    fi

    # ---- Permissions on cron spool and directories ----
    local cron_dirs=(/etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.monthly /etc/cron.weekly /etc/crontab /var/spool/cron)
    local bad_perms=""
    local d
    for d in "${cron_dirs[@]}"; do
        file_exists "$d" || continue
        local m o
        m="$(file_mode "$d")"; o="$(file_owner "$d")"
        # Cron dirs should be root:root and not world/group writable
        local m_dec=$(( 8#$m ))
        if [[ "$o" != "root" ]] || [[ $(( m_dec & 022 )) -ne 0 ]]; then
            bad_perms+="${d}: ${m} ${o}; "
        fi
    done
    if [[ -n "$bad_perms" ]]; then
        emit_warn "$mod" "Cron dirs have weak permissions: ${bad_perms}" \
            "${bad_perms}" \
            "Set cron dirs to root:root with mode 0700 or 0750." \
            "$(ref_get cron.perms)" "MEDIUM"
    else
        emit_pass "$mod" "Cron directories have appropriate permissions" \
            "All cron dirs root-owned, not group/world-writable" "" \
            "$(ref_get cron.perms)" "LOW"
    fi
}
