#!/usr/bin/env bash
# modules/20-mount.sh - Mount option security audit
# Audit /tmp, /home, /dev/shm, /var, /var/tmp for nodev/nosuid/noexec.

MODULE_TITLE="Mount Options"
MODULE_ID="20-mount"

_mount_opts_check() {
    local mp="$1" reftitle="$2" require_noexec="$3" mod="20-mount"
    # Check if mount point is in the active mount table
    if ! mount | grep -q " ${mp} "; then
        emit_warn "$mod" "${mp} is not a separate mount (single-root layout)" \
            "${mp} shares the root filesystem" \
            "Create a dedicated partition for ${mp} with restrictive mount options." \
            "$(ref_get "$reftitle")" "MEDIUM"
        return
    fi
    local opts
    opts="$(mount | awk -v m="${mp} " '$0 ~ m { for(i=1;i<=NF;i++){ if($i ~ /^(\(|\,)/){ gsub(/[()]/,"",$i); print $i } } }' | tr ',' '\n' 2>/dev/null)"
    # Simpler: extract options in parentheses from mount output for the line
    opts="$(mount | awk -v mp="${mp}" '$3==mp{match($0,/\(([^)]*)\)/,a); print a[1]}')"
    opts="$(tr ',' ' ' <<<"$opts")"

    local need="nodev nosuid"
    [[ "$require_noexec" == "1" ]] && need+=" noexec"
    local missing=""
    local o
    for o in $need; do
        [[ " $opts " == *"$o"* ]] || missing+="${o} "
    done

    if [[ -z "$missing" ]]; then
        emit_pass "$mod" "${mp} mount options: ${opts}" \
            "Options: ${opts}" "" "$(ref_get "$reftitle")" "MEDIUM"
    else
        emit_fail "$mod" "${mp} missing options: ${missing}" \
            "Current: ${opts}" \
            "Add missing options in /etc/fstab for ${mp} (e.g. ${missing})." \
            "$(ref_get "$reftitle")" "MEDIUM"
    fi
}

module_20_mount_run() {
    local mod="20-mount"

    _mount_opts_check /tmp       mount.tmp       1
    _mount_opts_check /var/tmp   mount.vartmp     1
    _mount_opts_check /dev/shm   mount.devshm    1
    _mount_opts_check /home      mount.home      0
    _mount_opts_check /var       mount.var        0
}
