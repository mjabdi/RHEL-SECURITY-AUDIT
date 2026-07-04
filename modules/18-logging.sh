#!/usr/bin/env bash
# modules/18-logging.sh - Logging configuration audit
# Check: journald persist, rsyslog active, remote logging, log rotation.

MODULE_TITLE="Logging"
MODULE_ID="18-logging"

module_18_logging_run() {
    local mod="18-logging"

    # ---- journald persistent storage ----
    local journald_conf="/etc/systemd/journald.conf"
    if file_readable "$journald_conf"; then
        local storage
        storage="$(config_get "$journald_conf" Storage)"
        storage="$(trim "${storage:-}")"
        if [[ "$storage" == "persistent" ]]; then
            emit_pass "$mod" "journald Storage=persistent" \
                "Storage=${storage}" "" "$(ref_get logging.journald)" "MEDIUM"
        else
            emit_warn "$mod" "journald Storage=${storage:-unset} (should be persistent)" \
                "Storage=${storage:-unset}" \
                "Set Storage=persistent in ${journald_conf}." \
                "$(ref_get logging.journald)" "MEDIUM"
        fi
    else
        emit_skip "$mod" "${journald_conf} not readable" "" "" \
            "$(ref_get logging.journald)" "LOW"
    fi

    if file_exists "/var/log/journal"; then
        emit_pass "$mod" "/var/log/journal exists (persistent journal directory)" \
            "/var/log/journal present" "" "$(ref_get logging.journald)" "LOW"
    else
        emit_warn "$mod" "/var/log/journal missing (journal may be volatile only)" \
            "/var/log/journal absent" \
            "mkdir -p /var/log/journal; systemd-tmpfiles --create --prefix /var/log/journal" \
            "$(ref_get logging.journald)" "LOW"
    fi

    # ---- rsyslog active ----
    if service_active rsyslog; then
        emit_pass "$mod" "rsyslog is running" \
            "rsyslog active" "" "$(ref_get logging.rsyslog)" "HIGH"
    else
        emit_warn "$mod" "rsyslog is NOT running" \
            "rsyslog not active" \
            "Enable rsyslog: systemctl enable --now rsyslog." \
            "$(ref_get logging.rsyslog)" "MEDIUM"
    fi

    # ---- Remote logging ----
    local remote_target=""
    local rsyslog_conf="/etc/rsyslog.conf"
    if file_readable "$rsyslog_conf"; then
        remote_target="$(grep -E '^[^#].*\@\@?[^[:space:]]+' "$rsyslog_conf" 2>/dev/null | head -1)"
    fi
    if file_exists /etc/rsyslog.d; then
        local f
        for f in /etc/rsyslog.d/*.conf; do
            [[ -r "$f" ]] || continue
            local r
            r="$(grep -E '^[^#].*\@\@?[^[:space:]]+' "$f" 2>/dev/null | head -1)"
            [[ -n "$r" ]] && remote_target="$r (from $f)"
        done
    fi
    if [[ -n "$remote_target" ]]; then
        emit_pass "$mod" "Remote logging configured: ${remote_target}" \
            "Remote target: ${remote_target}" "" \
            "$(ref_get logging.remote)" "MEDIUM"
    else
        emit_warn "$mod" "No remote logging target configured" \
            "No @@ or @ forwarding rules" \
            "Forward logs to a remote syslog/SEIM: *.* @@<remote>:514 in ${rsyslog_conf}." \
            "$(ref_get logging.remote)" "MEDIUM"
    fi

    # ---- Log rotation ----
    local logrotate_conf="/etc/logrotate.conf"
    if file_readable "$logrotate_conf"; then
        local weekly daily
        weekly="$(grep -E '^[[:space:]]*weekly' "$logrotate_conf" 2>/dev/null | head -1)"
        daily="$(grep -E '^[[:space:]]*daily' "$logrotate_conf" 2>/dev/null | head -1)"
        if [[ -n "$weekly" || -n "$daily" ]]; then
            emit_pass "$mod" "logrotate is configured (rotation period set)" \
                "Rotation: ${weekly:-}${daily}" "" \
                "$(ref_get logging.logrotate)" "LOW"
        else
            emit_warn "$mod" "logrotate period not explicitly set" \
                "logrotate.conf lacks weekly/daily" \
                "Set weekly or daily in ${logrotate_conf}." \
                "$(ref_get logging.logrotate)" "LOW"
        fi
    fi
    if cmd_exists logrotate; then
        emit_pass "$mod" "logrotate binary is installed" \
            "logrotate present" "" "$(ref_get logging.logrotate)" "LOW"
    else
        emit_warn "$mod" "logrotate not installed" \
            "logrotate absent" \
            "Install logrotate (dnf install logrotate / apt install logrotate)." \
            "$(ref_get logging.logrotate)" "LOW"
    fi
}
