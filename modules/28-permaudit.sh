#!/usr/bin/env bash
# modules/28-permaudit.sh - Permission audit (777 dirs/files, group/world-writable binaries)
# Find 777 directories, 777 files, group-writable binaries, world-writable executables.

MODULE_TITLE="Permission Audit"
MODULE_ID="28-permaudit"

module_28_permaudit_run() {
    local mod="28-permaudit"

    # ---- 777 directories ----
    local dirs_777
    dirs_777="$(find / -xdev -type d -perm -0777 2>/dev/null | head -50)"
    local d777_count
    d777_count="$(printf '%s\n' "$dirs_777" | grep -c . 2>/dev/null || true)"
    if [[ "$d777_count" -gt 0 ]]; then
        emit_warn "$mod" "${d777_count} directories with mode 777 (showing up to 50)" \
            "777 dirs: ${dirs_777//$'\n'/, }" \
            "Tighten: chmod o-w <dir> (or review intended use)." \
            "$(ref_get permaudit.seven)" "MEDIUM"
    else
        emit_pass "$mod" "No 777 directories found" \
            "777 dirs: 0" "" "$(ref_get permaudit.seven)" "LOW"
    fi

    # ---- 777 files ----
    local files_777
    files_777="$(find / -xdev -type f -perm -0777 ! -type l 2>/dev/null | head -50)"
    local f777_count
    f777_count="$(printf '%s\n' "$files_777" | grep -c . 2>/dev/null || true)"
    if [[ "$f777_count" -gt 0 ]]; then
        emit_warn "$mod" "${f777_count} files with mode 777" \
            "777 files: ${files_777//$'\n'/, }" \
            "Tighten: chmod o-w <file>." \
            "$(ref_get permaudit.seven)" "MEDIUM"
    else
        emit_pass "$mod" "No 777 files found" \
            "777 files: 0" "" "$(ref_get permaudit.seven)" "LOW"
    fi

    # ---- Group-writable binaries under system paths ----
    local group_writable_bin
    group_writable_bin="$(find /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -g=w 2>/dev/null | head -50)"
    local gwb_count
    gwb_count="$(printf '%s\n' "$group_writable_bin" | grep -c . 2>/dev/null || true)"
    if [[ "$gwb_count" -gt 0 ]]; then
        emit_fail "$mod" "${gwb_count} group-writable binaries in system paths" \
            "Group-writable binaries: ${group_writable_bin//$'\n'/, }" \
            "System binaries must not be group-writable: chmod g-w <file>." \
            "$(ref_get permaudit.seven)" "HIGH"
    else
        emit_pass "$mod" "No group-writable binaries in system paths" \
            "Group-writable binaries: 0" "" "$(ref_get permaudit.seven)" "MEDIUM"
    fi

    # ---- World-writable executables (non-setuid) ----
    local ww_exec
    ww_exec="$(find / -xdev -type f -perm -0002 ! -perm -4000 ! -perm -2000 ! -type l 2>/dev/null | head -50)"
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        if [[ -x "$f" ]]; then
            emit_warn "$mod" "World-writable executable: ${f}" \
                "$f" "chmod o-w ${f}." "$(ref_get permaudit.seven)" "MEDIUM"
        fi
    done <<<"$ww_exec"
    [[ -z "$ww_exec" ]] && emit_pass "$mod" "No world-writable executables found" \
        "World-writable executables: 0" "" "$(ref_get permaudit.seven)" "LOW"
}
