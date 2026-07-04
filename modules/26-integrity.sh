#!/usr/bin/env bash
# modules/26-integrity.sh - File integrity monitoring (AIDE) audit
# Verify: AIDE installed, database exists, last update.

MODULE_TITLE="File Integrity"
MODULE_ID="26-integrity"

module_26_integrity_run() {
    local mod="26-integrity"

    if ! pkg_installed aide; then
        emit_fail "$mod" "AIDE is not installed" \
            "aide absent" \
            "Install: dnf install aide (RHEL) / apt install aide (Debian)." \
            "$(ref_get integrity.aide)" "HIGH"
        return
    fi

    emit_pass "$mod" "AIDE is installed" \
        "aide present" "" "$(ref_get integrity.aide)" "MEDIUM"

    # ---- Database exists ----
    local db_paths=(/var/lib/aide/aide.db.gz /var/lib/aide/aide.db /var/lib/aide/aide.db.new.gz)
    local db_found=""
    local p
    for p in "${db_paths[@]}"; do
        if file_exists "$p"; then
            db_found="$p"
            break
        fi
    done
    if [[ -n "$db_found" ]]; then
        emit_pass "$mod" "AIDE database present: ${db_found}" \
            "DB: ${db_found}" "" "$(ref_get integrity.db)" "MEDIUM"

        # Last update age
        local db_epoch now_epoch age_days
        db_epoch="$(stat -c '%Y' "$db_found" 2>/dev/null)"
        now_epoch="$(date +%s)"
        if [[ -n "$db_epoch" ]]; then
            age_days=$(( (now_epoch - db_epoch) / 86400 ))
            if [[ "$age_days" -gt 7 ]]; then
                emit_warn "$mod" "AIDE database is ${age_days} days old (run aide --update after authorized changes)" \
                    "DB age: ${age_days}d" \
                    "Re-initialize after authorized changes: aide --update && cp /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz." \
                    "$(ref_get integrity.db)" "MEDIUM"
            else
                emit_pass "$mod" "AIDE database is recent (age: ${age_days}d)" \
                    "DB age: ${age_days}d" "" "$(ref_get integrity.db)" "LOW"
            fi
        fi
    else
        emit_fail "$mod" "AIDE installed but no database found" \
            "No aide.db in /var/lib/aide/" \
            "Initialize: aide --init && cp /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz." \
            "$(ref_get integrity.db)" "HIGH"
    fi

    # ---- Periodic check configured? ----
    local cron_paths=(/etc/cron.daily/aide /etc/cron.weekly/aide /etc/cron.d/aide)
    local found_cron=0
    for p in "${cron_paths[@]}"; do
        file_exists "$p" && { found_cron=1; break; }
    done
    if ! found_cron && cmd_exists systemctl; then
        if service_active aidecheck 2>/dev/null || systemctl is-enabled aidecheck.timer 2>/dev/null | grep -q enabled; then
            found_cron=1
        fi
    fi
    if [[ $found_cron -eq 1 ]]; then
        emit_pass "$mod" "AIDE periodic check is configured" \
            "Scheduled via cron or timer" "" "$(ref_get integrity.aide)" "MEDIUM"
    else
        emit_warn "$mod" "No scheduled AIDE integrity check found" \
            "no cron/timer for aide" \
            "Add a daily/weekly aide --check job to /etc/cron.daily/ or a systemd timer." \
            "$(ref_get integrity.aide)" "MEDIUM"
    fi
}
