#!/usr/bin/env bash
# modules/01-users.sh - User account security audit
# Checks: UID 0 users, empty passwords, locked users, expired passwords,
#         password age, duplicate UIDs/usernames/GIDs, users with shells,
#         inactive accounts.

MODULE_TITLE="User Accounts"
MODULE_ID="01-users"

module_01_users_run() {
    local mod="01-users"

    # ---- UID 0 users (only root should have UID 0) ----
    local uid0_users
    uid0_users="$(awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null)"
    local uid0_count
    uid0_count="$(printf '%s\n' "$uid0_users" | grep -c . 2>/dev/null || true)"
    if [[ "$uid0_count" -eq 1 ]] && printf '%s' "$uid0_users" | grep -qx "root"; then
        emit_pass "$mod" "Only root has UID 0" "" "Maintain root as the sole UID 0 account." \
            "$(ref_get users.uid0)" "HIGH"
    else
        emit_fail "$mod" "Multiple UID 0 accounts found: ${uid0_users//$'\n'/, }" \
            "UID 0 users: ${uid0_users//$'\n'/, }" \
            "Only root should have UID 0. Remove or demote other UID 0 accounts." \
            "$(ref_get users.uid0)" "CRITICAL"
    fi

    # ---- Empty passwords ----
    local empty_pw
    empty_pw="$(awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null)"
    if [[ -n "$empty_pw" ]]; then
        emit_fail "$mod" "Accounts with empty passwords: ${empty_pw//$'\n'/, }" \
            "Empty password users: ${empty_pw//$'\n'/, }" \
            "Lock or set a password for all accounts. Run: passwd -l <user> or passwd <user>." \
            "$(ref_get users.empty_pw)" "CRITICAL"
    else
        emit_pass "$mod" "No accounts with empty passwords" "" "" \
            "$(ref_get users.empty_pw)" "HIGH"
    fi

    # ---- Locked / passwordless accounts (password field starts with ! or *) ----
    local locked
    locked="$(awk -F: '($2 ~ /^[!*]/){print $1}' /etc/shadow 2>/dev/null)"
    local locked_count
    locked_count="$(printf '%s\n' "$locked" | grep -c . 2>/dev/null || true)"
    if [[ "$locked_count" -gt 0 ]]; then
        emit_warn "$mod" "${locked_count} account(s) are locked or have no usable password" \
            "Locked accounts: ${locked//$'\n'/, }" \
            "Review locked accounts. If unused, remove them: userdel -r <user>." \
            "$(ref_get users.locked)" "LOW"
    else
        emit_pass "$mod" "No locked accounts found" "" "" \
            "$(ref_get users.locked)" "LOW"
    fi

    # ---- Expired passwords ----
    local expired=""
    if cmd_exists chage; then
        local u
        while IFS= read -r u; do
            [[ -z "$u" ]] && continue
            local ed
            ed="$(chage -l "$u" 2>/dev/null | awk -F: '/Password expires/{gsub(/never/,""); print $2}' | xargs)"
            [[ -n "$ed" ]] || continue
            # Convert to epoch and compare
            local exp_epoch now_epoch
            exp_epoch="$(date -d "$ed" +%s 2>/dev/null)"
            now_epoch="$(date +%s)"
            [[ -n "$exp_epoch" ]] && (( exp_epoch < now_epoch )) && expired+="$u "
        done < <(awk -F: '($7 ~ /[\/a-z]/){print $1}' /etc/passwd)
    fi
    if [[ -n "$expired" ]]; then
        emit_warn "$mod" "Accounts with expired passwords: ${expired}" \
            "Expired: ${expired}" \
            "Force password change: chage -d 0 <user>." \
            "$(ref_get users.expired)" "MEDIUM"
    else
        emit_pass "$mod" "No accounts with expired passwords" "" "" \
            "$(ref_get users.expired)" "MEDIUM"
    fi

    # ---- Password age (PASS_MAX_DAYS via chage) ----
    local stale=0
    if cmd_exists chage; then
        local u
        while IFS= read -r u; do
            [[ -z "$u" ]] && continue
            local maxd
            maxd="$(chage -l "$u" 2>/dev/null | awk -F: '/Maximum number of days/{print $2}' | xargs)"
            [[ "$maxd" =~ ^[0-9]+$ ]] || continue
            (( maxd > 90 )) && stale=$((stale + 1))
        done < <(awk -F: '{print $1}' /etc/passwd)
    fi
    if [[ "$stale" -gt 0 ]]; then
        emit_warn "$mod" "${stale} account(s) have password max age > 90 days" \
            "Accounts with max age > 90: ${stale}" \
            "Set PASS_MAX_DAYS <= 90 in /etc/login.defs and per-user via chage -M 90 <user>." \
            "$(ref_get users.password_age)" "MEDIUM"
    else
        emit_pass "$mod" "All account password max ages are within 90 days" "" "" \
            "$(ref_get users.password_age)" "MEDIUM"
    fi

    # ---- Duplicate UIDs ----
    local dup_uids
    dup_uids="$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d)"
    if [[ -n "$dup_uids" ]]; then
        emit_fail "$mod" "Duplicate UIDs detected: ${dup_uids//$'\n'/, }" \
            "Duplicated UIDs: ${dup_uids//$'\n'/, }" \
            "Ensure every UID is unique. Edit /etc/passwd to assign distinct UIDs." \
            "$(ref_get users.duplicate_uid)" "HIGH"
    else
        emit_pass "$mod" "No duplicate UIDs" "" "" \
            "$(ref_get users.duplicate_uid)" "MEDIUM"
    fi

    # ---- Duplicate usernames ----
    local dup_names
    dup_names="$(awk -F: '{print $1}' /etc/passwd | sort | uniq -d)"
    if [[ -n "$dup_names" ]]; then
        emit_fail "$mod" "Duplicate usernames detected: ${dup_names//$'\n'/, }" \
            "Duplicated usernames: ${dup_names//$'\n'/, }" \
            "Ensure every username is unique in /etc/passwd." \
            "$(ref_get users.duplicate_username)" "HIGH"
    else
        emit_pass "$mod" "No duplicate usernames" "" "" \
            "$(ref_get users.duplicate_username)" "MEDIUM"
    fi

    # ---- Duplicate GIDs ----
    local dup_gids
    dup_gids="$(awk -F: '{print $3}' /etc/group | sort | uniq -d)"
    if [[ -n "$dup_gids" ]]; then
        emit_warn "$mod" "Duplicate GIDs detected: ${dup_gids//$'\n'/, }" \
            "Duplicated GIDs: ${dup_gids//$'\n'/, }" \
            "Ensure every GID is unique in /etc/group." \
            "$(ref_get users.duplicate_gid)" "MEDIUM"
    else
        emit_pass "$mod" "No duplicate GIDs" "" "" \
            "$(ref_get users.duplicate_gid)" "LOW"
    fi

    # ---- Users with login shells ----
    local shell_users
    shell_users="$(awk -F: '$7 ~ /(bash|sh|zsh|fish|ksh|csh|tcsh)$/ {print $1":"$7}' /etc/passwd 2>/dev/null)"
    local shell_count
    shell_count="$(printf '%s\n' "$shell_users" | grep -c . 2>/dev/null || true)"
    if [[ "$shell_count" -gt 10 ]]; then
        emit_warn "$mod" "${shell_count} interactive shell accounts found" \
            "Shell users: ${shell_users//$'\n'/, }" \
            "Remove shells from service accounts. Use nologin or /bin/false for system users." \
            "$(ref_get users.shells)" "MEDIUM"
    else
        emit_pass "$mod" "${shell_count} interactive shell accounts (review for necessity)" "" "" \
            "$(ref_get users.shells)" "LOW"
    fi

    # ---- Inactive accounts (no login in > 90 days via lastlog) ----
    local inactive=0
    if cmd_exists lastlog; then
        local u
        while IFS= read -r u; do
            [[ -z "$u" ]] && continue
            local ll
            ll="$(lastlog -u "$u" 2>/dev/null | awk 'NR>1{print $2,$3,$4,$5,$6}')"
            [[ "$ll" =~ ^Never ]] && continue
            [[ -z "$ll" || "$ll" == "Username" ]] && continue
            local last_epoch
            last_epoch="$(date -d "$ll" +%s 2>/dev/null)"
            [[ -n "$last_epoch" ]] || continue
            local now_epoch
            now_epoch="$(date +%s)"
            local diff_days=$(( (now_epoch - last_epoch) / 86400 ))
            (( diff_days > 90 )) && inactive=$((inactive + 1))
        done < <(awk -F: '$7 ~ /(bash|sh|zsh|fish|ksh|csh|tcsh)$/ {print $1}' /etc/passwd)
    fi
    if [[ "$inactive" -gt 0 ]]; then
        emit_warn "$mod" "${inactive} account(s) inactive > 90 days" \
            "Inactive interactive accounts: ${inactive}" \
            "Lock or remove inactive accounts: userdel -r <user> or passwd -l <user>." \
            "$(ref_get users.inactive)" "MEDIUM"
    else
        emit_pass "$mod" "No inactive interactive accounts > 90 days" "" "" \
            "$(ref_get users.inactive)" "LOW"
    fi
}
