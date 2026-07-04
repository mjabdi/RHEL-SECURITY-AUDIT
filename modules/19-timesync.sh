#!/usr/bin/env bash
# modules/19-timesync.sh - Time synchronization audit
# Verify: chronyd / ntpd / systemd-timesyncd active + enabled.

MODULE_TITLE="Time Sync"
MODULE_ID="19-timesync"

module_19_timesync_run() {
    local mod="19-timesync"

    local services=(chronyd ntpd systemd-timesyncd ntp)
    local active_svc=""
    local enabled_svc=""
    local s
    for s in "${services[@]}"; do
        if service_active "$s"; then
            active_svc="$s"
            break
        fi
    done
    for s in "${services[@]}"; do
        if service_enabled "$s"; then
            enabled_svc="$s"
            break
        fi
    done

    if [[ -n "$active_svc" ]]; then
        emit_pass "$mod" "Time sync service '${active_svc}' is running" \
            "active: ${active_svc}" "" "$(ref_get timesync.active)" "HIGH"
    else
        emit_fail "$mod" "No time synchronization service is running" \
            "No active sync daemon" \
            "Enable and start chronyd (recommended on RHEL): systemctl enable --now chronyd." \
            "$(ref_get timesync.active)" "HIGH"
    fi

    if [[ -n "$enabled_svc" ]]; then
        emit_pass "$mod" "Time sync service '${enabled_svc}' is enabled on boot" \
            "enabled: ${enabled_svc}" "" "$(ref_get timesync.enabled)" "MEDIUM"
    else
        emit_fail "$mod" "No time sync service enabled on boot" \
            "no enabled sync daemon" \
            "Enable chronyd: systemctl enable chronyd." \
            "$(ref_get timesync.enabled)" "MEDIUM"
    fi

    # ---- Verify actually synced ----
    if cmd_exists chronyc; then
        local sync_status
        sync_status="$(chronyc tracking 2>/dev/null | awk '/Leap status/{print $NF}')"
        if [[ "$sync_status" == "Normal" ]]; then
            emit_pass "$mod" "chronyc reports system is synchronized (Leap status: Normal)" \
                "Leap status: Normal" "" "$(ref_get timesync.active)" "LOW"
        else
            emit_warn "$mod" "chronyc reports unsynchronized (Leap status: ${sync_status:-unknown})" \
                "Leap status: ${sync_status:-?}" \
                "Verify NTP sources are reachable: chronyc sources." \
                "$(ref_get timesync.active)" "LOW"
        fi
    fi
}
