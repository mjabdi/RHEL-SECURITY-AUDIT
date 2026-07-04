#!/usr/bin/env bash
# modules/14-orphan.sh - Orphan files (no valid user/group) audit
# find / -xdev -nouser -o -nogroup

MODULE_TITLE="Orphan Files"
MODULE_ID="14-orphan"

module_14_orphan_run() {
    local mod="14-orphan"

    local list
    list="$(find_orphan)"
    local count
    count="$(printf '%s\n' "$list" | grep -c . 2>/dev/null || true)"

    if [[ "$count" -eq 0 ]]; then
        emit_pass "$mod" "No orphan files (no-user / no-group) found" \
            "orphan count: 0" "" \
            "$(ref_get orphan.files)" "MEDIUM"
        return
    fi

    # Sample first 20 for the report (avoid huge current field)
    local sample
    sample="$(printf '%s\n' "$list" | head -20 | tr '\n' ' ')"
    emit_warn "$mod" "${count} orphan files found (showing first 20): ${sample}" \
            "Orphan files: ${count} (UID/GID not in /etc/passwd or /etc/group)" \
            "Reassign orphan files to a valid owner/group: chown root:root <path> or remove them." \
            "$(ref_get orphan.files)" "MEDIUM"
}
