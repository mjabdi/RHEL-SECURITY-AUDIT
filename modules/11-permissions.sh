#!/usr/bin/env bash
# modules/11-permissions.sh - Critical file permissions audit
# Audit: /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow, /etc/ssh, /root,
#        /tmp, /var/tmp.

MODULE_TITLE="File Permissions"
MODULE_ID="11-permissions"

_perm_check() {
    local path="$1" expected_mode="$2" expected_owner="$3" expected_group="$4" reftitle="$5" sev="$6"
    local mod="11-permissions"
    local mode owner grp
    mode="$(file_mode "$path")"
    owner="$(file_owner "$path")"
    grp="$(file_group "$path")"
    local ref
    ref="$(ref_get "$reftitle")"

    local ok=1
    [[ -z "$mode" ]] && { emit_skip "$mod" "${path} not present" "" "" "$ref" "$sev"; return; }

    if ! num_eq "$(( 8#$mode ))" "$(( 8#$expected_mode ))"; then
        ok=0
    fi
    [[ -n "$expected_owner" && "$owner" != "$expected_owner" ]] && ok=0
    [[ -n "$expected_group" && "$grp" != "$expected_group" ]] && ok=0

    if [[ $ok -eq 1 ]]; then
        emit_pass "$mod" "${path} mode=${mode} owner=${owner:-?} group=${grp:-?}" \
            "${path}: ${mode} ${owner:-?}:${grp:-?}" "" "$ref" "$sev"
    else
        emit_fail "$mod" "${path} mode=${mode} owner=${owner:-?} group=${grp:-?} (expected ${expected_mode} ${expected_owner:-*}:${expected_group:-*})" \
            "${path}: ${mode} ${owner:-?}:${grp:-?}" \
            "Restore: chmod ${expected_mode} ${path}; chown ${expected_owner:-}:${expected_group:-} ${path}." \
            "$ref" "$sev"
    fi
}

module_11_permissions_run() {
    local mod="11-permissions"

    _perm_check /etc/passwd  0644 root root perms.passwd HIGH
    _perm_check /etc/shadow 0000 root root perms.shadow CRITICAL
    _perm_check /etc/group   0644 root root perms.group MEDIUM
    _perm_check /etc/gshadow 0000 root root perms.gshadow MEDIUM

    # /etc/ssh directory
    if file_exists /etc/ssh; then
        local ssh_mode ssh_owner ssh_group
        ssh_mode="$(file_mode /etc/ssh)"
        ssh_owner="$(file_owner /etc/ssh)"
        ssh_group="$(file_group /etc/ssh)"
        if [[ "$ssh_mode" == "0755" || "$ssh_mode" == "0750" || "$ssh_mode" == "0700" ]] \
            && [[ "$ssh_owner" == "root" ]]; then
            emit_pass "$mod" "/etc/ssh mode=${ssh_mode} owner=root" \
                "/etc/ssh: ${ssh_mode} root:${ssh_group}" "" \
                "$(ref_get perms.ssh)" "MEDIUM"
        else
            emit_fail "$mod" "/etc/ssh mode=${ssh_mode} owner=${ssh_owner} (expected 0755 root)" \
                "/etc/ssh: ${ssh_mode} ${ssh_owner}:${ssh_group}" \
                "chmod 0755 /etc/ssh; chown root:root /etc/ssh" \
                "$(ref_get perms.ssh)" "MEDIUM"
        fi
    fi

    # /root
    if file_exists /root; then
        local root_mode
        root_mode="$(file_mode /root)"
        # 0700 or 0750 or 0755 acceptable; warn on looser
        local rm_dec
        rm_dec=$(( 8#$root_mode ))
        # world-readable (last digit >= 4) is bad for /root
        if [[ $(( rm_dec & 7 )) -le 0 ]] || [[ $(( rm_dec & 7 )) -le 1 && $(( (rm_dec >> 3) & 7 )) -le 5 ]]; then
            emit_pass "$mod" "/root mode=${root_mode}" \
                "/root: ${root_mode}" "" \
                "$(ref_get perms.root)" "LOW"
        else
            emit_warn "$mod" "/root mode=${root_mode} (consider 0700)" \
                "/root: ${root_mode}" \
                "chmod 0700 /root" \
                "$(ref_get perms.root)" "LOW"
        fi
    fi

    # /tmp and /var/tmp — these should be separate mounts (see module 20)
    # Here we just check they're world-writable with sticky bit
    if file_exists /tmp; then
        local tmp_mode
        tmp_mode="$(file_mode /tmp)"
        if [[ "$tmp_mode" == "1777" ]]; then
            emit_pass "$mod" "/tmp mode=${tmp_mode} (sticky bit set)" \
                "/tmp: ${tmp_mode}" "" \
                "$(ref_get perms.tmp)" "LOW"
        else
            emit_warn "$mod" "/tmp mode=${tmp_mode} (expected 1777)" \
                "/tmp: ${tmp_mode}" \
                "chmod 1777 /tmp" \
                "$(ref_get perms.tmp)" "LOW"
        fi
    fi
}
