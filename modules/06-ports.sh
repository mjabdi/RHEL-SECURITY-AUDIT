#!/usr/bin/env bash
# modules/06-ports.sh - Listening ports inventory
# Runs: ss -tulpn  (falls back to netstat if ss unavailable)
# Reports: Port, PID, Program, User, Protocol; flags non-loopback listeners.

MODULE_TITLE="Listening Ports"
MODULE_ID="06-ports"

module_06_ports_run() {
    local mod="06-ports"

    if ! cmd_exists ss && ! cmd_exists netstat; then
        emit_skip "$mod" "Neither ss nor netstat available" "" \
            "Install iproute2 (ss) or net-tools." \
            "$(ref_get ports.listening)" "MEDIUM"
        return
    fi

    local raw=""
    if cmd_exists ss; then
        raw="$(ss -tulpn 2>/dev/null)"
    else
        raw="$(netstat -tulpn 2>/dev/null)"
    fi

    if [[ -z "$raw" ]]; then
        emit_warn "$mod" "No listening ports detected (or unable to enumerate)" \
            "ss/netstat returned empty" \
            "Verify the listening-socket enumeration command works." \
            "$(ref_get ports.listening)" "LOW"
        return
    fi

    # Parse ss output: header line + entries
    local listeners=""
    local external_count=0
    local total_count=0

    # ss columns: Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
    while IFS= read -r line; do
        # skip header
        [[ "$line" == Netid* ]] && continue
        [[ -z "$line" ]] && continue

        local netid local_addr proc user pid
        netid="$(awk '{print $1}' <<<"$line")"
        local_addr="$(awk '{print $5}' <<<"$line")"
        proc="$(awk '{for(i=6;i<=NF;i++){ if($i ~ /users:/){ gsub(/.*users:\(\("/,"",$i); split($i,a,"\""); print a[1] } else if($i ~ /users:/){ print $i } } }' <<<"$line")"
        pid="$(awk '{for(i=6;i<=NF;i++){ if($i ~ /users:/){ match($i,/pid=([0-9]+)/,m); print m[1] } } }' <<<"$line")"

        total_count=$((total_count + 1))

        # Is it bound to a non-loopback / non-link-local address?
        if [[ "$local_addr" == *":0.0.0.0:"* || "$local_addr" == *"[::]:"* || \
              "$local_addr" == *":*:"* && "$local_addr" != *"127.0.0.1"* && "$local_addr" != *"[::1]"* ]]; then
            external_count=$((external_count + 1))
        fi

        listeners+="$(printf '%-7s %-22s %-12s pid=%-7s %s' "$netid" "$local_addr" "${proc:-?}" "${pid:-?}" "${user:-}")"$'\n'
    done <<<"$raw"

    if [[ "$total_count" -eq 0 ]]; then
        emit_pass "$mod" "No listening TCP/UDP sockets" \
            "No open ports" "" "$(ref_get ports.listening)" "LOW"
        return
    fi

    if [[ "$external_count" -gt 0 ]]; then
        emit_warn "$mod" "${external_count} listener(s) bound to non-loopback addresses (${total_count} total)" \
            "External listeners: ${external_count}" \
            "Review every external listener. Close unused services or bind them to loopback." \
            "$(ref_get ports.listening)" "MEDIUM"
    else
        emit_pass "$mod" "All ${total_count} listener(s) are bound to loopback" \
            "Loopback listeners: ${total_count}" "" \
            "$(ref_get ports.listening)" "LOW"
    fi

    # Emit an INFO finding with the full port table for the report
    emit_info "$mod" "Listening port inventory (${total_count} sockets)" \
            "${listeners:0:1500}" \
            "Audit every port against expected services. Unexpected listeners may indicate compromise." \
            "$(ref_get ports.listening)" "MEDIUM"
}
