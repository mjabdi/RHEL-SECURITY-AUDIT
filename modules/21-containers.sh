#!/usr/bin/env bash
# modules/21-containers.sh - Container runtime security
# Checks Docker / Podman / Kubernetes; flags privileged / host-net / host-pid / host-ipc.

MODULE_TITLE="Containers"
MODULE_ID="21-containers"

module_21_containers_run() {
    local mod="21-containers"

    local runtimes=""
    cmd_exists docker  && runtimes+="docker "
    cmd_exists podman  && runtimes+="podman "
    cmd_exists kubectl && runtimes+="kubectl "

    if [[ -z "$runtimes" ]]; then
        emit_skip "$mod" "No container runtime detected (docker/podman/kubectl absent)" \
            "no container runtime" \
            "Install a runtime only if containers are in use." \
            "RH: container hardening guidance" "LOW"
        return
    fi

    emit_pass "$mod" "Container runtimes present: ${runtimes}" \
        "Runtimes: ${runtimes}" "" "RH: container hardening guidance" "LOW"

    # ---- Docker / Podman container inspection ----
    local rts=()
    cmd_exists docker && rts+=("docker")
    cmd_exists podman && rts+=("podman")

    local total_containers=0
    local privileged_count=0
    local host_net_count=0
    local host_pid_count=0
    local host_ipc_count=0
    local total_found=""

    local rt
    for rt in "${rts[@]}"; do
        local ps_out
        ps_out="$("$rt" ps -q 2>/dev/null)"
        [[ -z "$ps_out" ]] && continue
        local cid
        while IFS= read -r cid; do
            [[ -z "$cid" ]] && continue
            total_containers=$((total_containers + 1))
            local inspect
            inspect="$("$rt" inspect "$cid" 2>/dev/null)"
            [[ -z "$inspect" ]] && continue
            if echo "$inspect" | grep -q '"Privileged": true'; then
                privileged_count=$((privileged_count + 1))
            fi
            if echo "$inspect" | grep -q '"NetworkMode": "host"'; then
                host_net_count=$((host_net_count + 1))
            fi
            if echo "$inspect" | grep -q '"PidMode": "host"'; then
                host_pid_count=$((host_pid_count + 1))
            fi
            if echo "$inspect" | grep -q '"IpcMode": "host"'; then
                host_ipc_count=$((host_ipc_count + 1))
            fi
        done <<<"$ps_out"
    done

    if [[ "$total_containers" -eq 0 ]]; then
        emit_pass "$mod" "No running containers detected" \
            "no running containers" "" "RH: container hardening guidance" "LOW"
        return
    fi

    if [[ "$privileged_count" -gt 0 ]]; then
        emit_fail "$mod" "${privileged_count} privileged container(s) running" \
            "Privileged: ${privileged_count}/${total_containers}" \
            "Avoid --privileged. Grant only the specific capabilities required." \
            "RH: container hardening guidance" "HIGH"
    else
        emit_pass "$mod" "No privileged containers" \
            "Privileged: 0/${total_containers}" "" "RH: container hardening guidance" "MEDIUM"
    fi

    if [[ "$host_net_count" -gt 0 ]]; then
        emit_warn "$mod" "${host_net_count} container(s) use host networking" \
            "host net: ${host_net_count}/${total_containers}" \
            "Avoid --network host; use published ports instead." \
            "RH: container hardening guidance" "MEDIUM"
    fi
    if [[ "$host_pid_count" -gt 0 ]]; then
        emit_warn "$mod" "${host_pid_count} container(s) share the host PID namespace" \
            "host pid: ${host_pid_count}/${total_containers}" \
            "Avoid --pid host." \
            "RH: container hardening guidance" "MEDIUM"
    fi
    if [[ "$host_ipc_count" -gt 0 ]]; then
        emit_warn "$mod" "${host_ipc_count} container(s) share the host IPC namespace" \
            "host ipc: ${host_ipc_count}/${total_containers}" \
            "Avoid --ipc host." \
            "RH: container hardening guidance" "MEDIUM"
    fi
}
