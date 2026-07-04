#!/usr/bin/env bash
# modules/12-suid.sh - SUID/SGID binary audit
# find / -xdev -perm -4000 / -perm -2000; report every binary.

MODULE_TITLE="SUID/SGID Binaries"
MODULE_ID="12-suid"

module_12_suid_run() {
    local mod="12-suid"

    local suid_list
    suid_list="$(find_suid)"
    local sgid_list
    sgid_list="$(find_sgid)"

    local suid_count sgid_count
    suid_count="$(printf '%s\n' "$suid_list" | grep -c . 2>/dev/null || true)"
    sgid_count="$(printf '%s\n' "$sgid_list" | grep -c . 2>/dev/null || true)"

    # Known-acceptable SUID binaries (RHEL/Debian baseline)
    local known_suid=(
        /usr/bin/sudo /usr/bin/passwd /usr/bin/su /usr/bin/chsh /usr/bin/chfn
        /usr/bin/newgrp /usr/bin/gpasswd /usr/bin/chage /usr/bin/expiry
        /usr/sbin/userhelper /usr/sbin/unix_chkpwd /usr/sbin/pam_timestamp_check
        /usr/libexec/dbus-1/dbus-daemon-launch-helper /usr/libexec/sssd/sssctl
        /usr/libexec/openssh/ssh-keysign /usr/lib/policykit-1/polkit-agent-helper-1
        /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/bin/mount /usr/bin/umount
        /bin/mount /bin/umount /bin/su /usr/bin/fusermount3 /usr/bin/fusermount
        /usr/bin/pkexec /usr/bin/at
    )

    # Flag unexpected SUID binaries
    local unexpected=""
    local line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local path
        path="$(awk '{print $NF}' <<<"$line")"
        local is_known=0
        local k
        for k in "${known_suid[@]}"; do
            [[ "$path" == "$k" ]] && { is_known=1; break; }
        done
        [[ $is_known -eq 0 ]] && unexpected+="${path} "
    done <<<"$suid_list"

    if [[ "$suid_count" -gt 0 ]]; then
        if [[ -n "$unexpected" ]]; then
            emit_warn "$mod" "${suid_count} SUID binaries; unexpected: ${unexpected}" \
                "Unexpected SUID: ${unexpected}" \
                "Review unexpected SUID binaries. Remove setuid bit if not required: chmod u-s <path>." \
                "$(ref_get suid.suid)" "MEDIUM"
        else
            emit_pass "$mod" "${suid_count} SUID binaries (all on known-safe list)" \
                "SUID count: ${suid_count}" "" \
                "$(ref_get suid.suid)" "LOW"
        fi
    else
        emit_pass "$mod" "No SUID binaries found" "" "" \
            "$(ref_get suid.suid)" "LOW"
    fi

    if [[ "$sgid_count" -gt 0 ]]; then
        emit_warn "$mod" "${sgid_count} SGID binaries found" \
            "SGID count: ${sgid_count}" \
            "Review SGID binaries. Remove the setgid bit if not required: chmod g-s <path>." \
            "$(ref_get suid.sgid)" "LOW"
    else
        emit_pass "$mod" "No SGID binaries found" \
            "SGID count: 0" "" "$(ref_get suid.sgid)" "LOW"
    fi

    # Full inventory (INFO)
    emit_info "$mod" "Full SUID/SGID inventory" \
            "SUID ($suid_count) + SGID ($sgid_count)" \
            "Cross-check against baseline; new SUID/SGID entries can indicate compromise." \
            "$(ref_get suid.suid)" "LOW"
}
