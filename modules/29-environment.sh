#!/usr/bin/env bash
# modules/29-environment.sh - Environment and sudoers audit
# Audit: PATH, LD_PRELOAD, LD_LIBRARY_PATH, sudoers.

MODULE_TITLE="Environment & Sudoers"
MODULE_ID="29-environment"

module_29_environment_run() {
    local mod="29-environment"

    # ---- PATH sanity ----
    local path_val
    path_val="${PATH:-}"
    # Check for empty / trailing colon entries (indicates malformed PATH)
    local path_dirty=0
    [[ -z "$path_val" ]] && path_dirty=1
    [[ "$path_val" == *::* ]] && path_dirty=1
    [[ "$path_val" == :* || "$path_val" == *: ]] && path_dirty=1
    # Check for world/group-writable entries in PATH
    local dirty_path_entries=""
    local p
    IFS=':' read -ra path_arr <<<"$path_val"
    for p in "${path_arr[@]}"; do
        [[ -z "$p" ]] && continue
        if file_exists "$p"; then
            local mode owner
            mode="$(file_mode "$p")"; owner="$(file_owner "$p")"
            local m_dec=$(( 8#$mode ))
            if [[ $(( m_dec & 022 )) -ne 0 || "$owner" != "root" ]]; then
                dirty_path_entries+="${p}(${mode} ${owner}); "
            fi
        fi
    done

    if [[ $path_dirty -eq 0 && -z "$dirty_path_entries" ]]; then
        emit_pass "$mod" "PATH is sane (no empty entries, all root-owned and not group/world-writable)" \
            "PATH=${path_val}" "" "$(ref_get env.path)" "MEDIUM"
    else
        local issues=""
        [[ $path_dirty -eq 1 ]] && issues+="Empty entries in PATH; "
        [[ -n "$dirty_path_entries" ]] && issues+="Insecure entries: ${dirty_path_entries}"
        emit_fail "$mod" "PATH contains insecure entries" \
            "PATH=${path_val}; ${issues}" \
            "Ensure PATH contains only root-owned, non-group/world-writable directories." \
            "$(ref_get env.path)" "HIGH"
    fi

    # ---- LD_PRELOAD / LD_LIBRARY_PATH in environment & /etc/profile.d ----
    local ld_preload_set=0 ld_library_path_set=0
    [[ -n "${LD_PRELOAD:-}" ]] && ld_preload_set=1
    [[ -n "${LD_LIBRARY_PATH:-}" ]] && ld_library_path_set=1
    if file_exists /etc/profile.d; then
        local f
        for f in /etc/profile.d/*.sh; do
            [[ -r "$f" ]] || continue
            grep -qE '^\s*export\s+LD_PRELOAD=' "$f" 2>/dev/null && ld_preload_set=1
            grep -qE '^\s*export\s+LD_LIBRARY_PATH=' "$f" 2>/dev/null && ld_library_path_set=1
        done
    fi
    if [[ $ld_preload_set -eq 1 ]]; then
        emit_warn "$mod" "LD_PRELOAD is set (possible persistence mechanism)" \
            "LD_PRELOAD=${LD_PRELOAD:-set via /etc/profile.d}" \
            "Remove LD_PRELOAD unless explicitly required; audit who set it." \
            "$(ref_get env.ld_preload)" "MEDIUM"
    else
        emit_pass "$mod" "LD_PRELOAD is not set" \
            "LD_PRELOAD empty" "" "$(ref_get env.ld_preload)" "LOW"
    fi
    if [[ $ld_library_path_set -eq 1 ]]; then
        emit_warn "$mod" "LD_LIBRARY_PATH is set" \
            "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-set via /etc/profile.d}" \
            "Remove LD_LIBRARY_PATH unless required; it can hijack library loading." \
            "$(ref_get env.ld_preload)" "LOW"
    else
        emit_pass "$mod" "LD_LIBRARY_PATH is not set" \
            "LD_LIBRARY_PATH empty" "" "$(ref_get env.ld_preload)" "LOW"
    fi

    # ---- sudoers validation ----
    if cmd_exists visudo; then
        if visudo -c >/dev/null 2>&1; then
            emit_pass "$mod" "sudoers files are syntactically valid" \
                "visudo -c: ok" "" "$(ref_get env.sudoers)" "MEDIUM"
        else
            emit_fail "$mod" "sudoers files contain syntax errors" \
                "visudo -c: failed" \
                "Run visudo and fix the syntax error." \
                "$(ref_get env.sudoers)" "HIGH"
        fi
    fi

    # ---- Dangerous sudoers rules (NOPASSWD, ALL=(ALL) ALL) ----
    local dangerous_sudo=""
    local sudo_files=(/etc/sudoers)
    if file_exists /etc/sudoers.d; then
        local f
        for f in /etc/sudoers.d/*; do
            [[ -f "$f" ]] && sudo_files+=("$f")
        done
    fi
    local sf
    for sf in "${sudo_files[@]}"; do
        [[ -r "$sf" ]] || continue
        local nopasswd
        nopasswd="$(grep -E '^[^#].*NOPASSWD' "$sf" 2>/dev/null)"
        [[ -n "$nopasswd" ]] && dangerous_sudo+="${sf}: ${nopasswd}\n"
    done
    if [[ -n "$dangerous_sudo" ]]; then
        emit_warn "$mod" "NOPASSWD rules found in sudoers (may weaken accountability)" \
            "NOPASSWD rules: ${dangerous_sudo:0:500}" \
            "Prefer requiring a password for sudo unless an automation account needs it." \
            "$(ref_get env.sudoers)" "MEDIUM"
    else
        emit_pass "$mod" "No NOPASSWD sudoers rules" \
            "No NOPASSWD entries" "" "$(ref_get env.sudoers)" "MEDIUM"
    fi

    # ---- Sudoers file permissions ----
    if file_exists /etc/sudoers; then
        local m o
        m="$(file_mode /etc/sudoers)"; o="$(file_owner /etc/sudoers)"
        if [[ "$o" == "root" && "$m" == "0440" ]]; then
            emit_pass "$mod" "/etc/sudoers mode=${m} owner=root" \
                "/etc/sudoers: ${m} root" "" "$(ref_get env.sudoers)" "MEDIUM"
        else
            emit_fail "$mod" "/etc/sudoers mode=${m} owner=${o} (expected 0440 root)" \
                "/etc/sudoers: ${m} ${o}" \
                "chmod 0440 /etc/sudoers; chown root:root /etc/sudoers." \
                "$(ref_get env.sudoers)" "HIGH"
        fi
    fi
}
