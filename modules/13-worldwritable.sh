#!/usr/bin/env bash
# modules/13-worldwritable.sh - World-writable files audit
# find / -xdev -perm -0002 ! -type l

MODULE_TITLE="World-Writable Files"
MODULE_ID="13-worldwritable"

module_13_worldwritable_run() {
    local mod="13-worldwritable"

    local list
    list="$(find_world_writable)"
    local count
    count="$(printf '%s\n' "$list" | grep -c . 2>/dev/null || true)"

    if [[ "$count" -eq 0 ]]; then
        emit_pass "$mod" "No world-writable files found" \
            "world-writable count: 0" "" \
            "$(ref_get worldwritable.files)" "MEDIUM"
        return
    fi

    # Distinguish world-writable executables (more dangerous) from non-executables
    local ww_exec_list ww_exec_count=0
    local line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local perms path
        perms="$(awk '{print $1}' <<<"$line")"
        path="$(awk '{print $NF}' <<<"$line")"
        # Executable bit for "other"
        if [[ "$perms" == *x* ]]; then
            ww_exec_count=$((ww_exec_count + 1))
            ww_exec_list+="${path} "
        fi
    done <<<"$list"

    if [[ $ww_exec_count -gt 0 ]]; then
        emit_fail "$mod" "${ww_exec_count} world-writable EXECUTABLE files: ${ww_exec_list}" \
            "World-writable executables: ${ww_exec_list}" \
            "Remove the write bit: chmod o-w <path> (and investigate how this happened)." \
            "$(ref_get worldwritable.files)" "HIGH"
    else
        emit_warn "$mod" "${count} world-writable non-executable files found" \
            "World-writable files: ${count}" \
            "Review and tighten: chmod o-w <path>." \
            "$(ref_get worldwritable.files)" "MEDIUM"
    fi
}
