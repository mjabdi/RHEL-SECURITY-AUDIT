#!/usr/bin/env bash
# modules/24-rootkits.sh - Rootkit detection scanner audit
# Run if rkhunter or chkrootkit installed; else warn/recommend.

MODULE_TITLE="Rootkit Detection"
MODULE_ID="24-rootkits"

module_24_rootkits_run() {
    local mod="24-rootkits"

    local any=0

    # ---- rkhunter ----
    if cmd_exists rkhunter; then
        any=1
        local db_date
        db_date="$(stat -c '%y' /var/lib/rkhunter/db 2>/dev/null || stat -c '%y' /usr/local/var/lib/rkhunter 2>/dev/null)"
        emit_pass "$mod" "rkhunter is installed" \
            "rkhunter present (db: ${db_date:-?})" "" "$(ref_get rootkit.scanner)" "MEDIUM"

        # Database freshness (best-effort)
        local db_epoch now_epoch age_days=0
        if [[ -n "$db_date" ]]; then
            db_epoch="$(date -d "${db_date%% *}" +%s 2>/dev/null)"
            now_epoch="$(date +%s)"
            [[ -n "$db_epoch" ]] && age_days=$(( (now_epoch - db_epoch) / 86400 ))
        fi
        if [[ "$age_days" -gt 30 ]]; then
            emit_warn "$mod" "rkhunter database is ${age_days} days old" \
                "DB age: ${age_days}d" \
                "Update: rkhunter --update; rkhunter --propupd." \
                "$(ref_get rootkit.scanner)" "LOW"
        fi

        # Run a quick scan (skipping interactive prompts)
        log_info "Running rkhunter --check --sk (this may take a minute)..."
        local rh_out
        rh_out="$(rkhunter --check --sk --report-warnings-only 2>/dev/null)"
        if [[ -z "$rh_out" ]]; then
            emit_pass "$mod" "rkhunter scan: no warnings" \
                "rkhunter --check --sk: clean" "" "$(ref_get rootkit.scanner)" "MEDIUM"
        else
            emit_fail "$mod" "rkhunter reported warnings" \
                "$(printf '%s' "$rh_out" | head -5 | tr '\n' ' ')" \
                "Investigate rkhunter output immediately." \
                "$(ref_get rootkit.scanner)" "HIGH"
        fi
    fi

    # ---- chkrootkit ----
    if cmd_exists chkrootkit; then
        any=1
        emit_pass "$mod" "chkrootkit is installed" \
            "chkrootkit present" "" "$(ref_get rootkit.scanner)" "LOW"
        log_info "Running chkrootkit (this may take a minute)..."
        local ck_out
        ck_out="$(chkrootkit 2>/dev/null)"
        if echo "$ck_out" | grep -qi 'infected\|suspicious'; then
            emit_fail "$mod" "chkrootkit reported suspicious/infected findings" \
                "$(printf '%s' "$ck_out" | grep -i 'infected\|suspicious' | head -5 | tr '\n' ' ')" \
                "Investigate chkrootkit output immediately." \
                "$(ref_get rootkit.scanner)" "HIGH"
        else
            emit_pass "$mod" "chkrootkit scan: clean" \
                "chkrootkit: clean" "" "$(ref_get rootkit.scanner)" "LOW"
        fi
    fi

    if [[ $any -eq 0 ]]; then
        emit_warn "$mod" "No rootkit scanner installed (rkhunter / chkrootkit absent)" \
            "no scanner installed" \
            "Install one or both: dnf install rkhunter chkrootkit." \
            "$(ref_get rootkit.scanner)" "MEDIUM"
    fi
}
