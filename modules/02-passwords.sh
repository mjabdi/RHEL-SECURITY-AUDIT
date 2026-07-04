#!/usr/bin/env bash
# modules/02-passwords.sh - Password policy audit
# Checks: /etc/login.defs (PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_WARN_AGE)
#         pam_pwquality (minlen, difok, retry, ucredit, lcredit, dcredit, ocredit)
#         password remember (history)

MODULE_TITLE="Password Policy"
MODULE_ID="02-passwords"

module_02_passwords_run() {
    local mod="02-passwords"
    local login_defs="/etc/login.defs"
    local pwquality_conf="/etc/security/pwquality.conf"

    if ! file_readable "$login_defs"; then
        emit_skip "$mod" "Cannot read $login_defs" "" "" "" "MEDIUM"
        return
    fi

    # ---- PASS_MAX_DAYS ----
    local pmax
    pmax="$(config_get "$login_defs" PASS_MAX_DAYS)"
    pmax="$(trim "${pmax:-}")"
    if [[ "$pmax" =~ ^[0-9]+$ ]]; then
        if [[ "$pmax" -le 90 ]]; then
            emit_pass "$mod" "PASS_MAX_DAYS = ${pmax} (<= 90)" \
                "PASS_MAX_DAYS=${pmax}" "" "$(ref_get passwd.pass_max_days)" "MEDIUM"
        else
            emit_fail "$mod" "PASS_MAX_DAYS = ${pmax} exceeds 90" \
                "PASS_MAX_DAYS=${pmax}" \
                "Set PASS_MAX_DAYS 90 or less in ${login_defs}." \
                "$(ref_get passwd.pass_max_days)" "MEDIUM"
        fi
    else
        emit_warn "$mod" "PASS_MAX_DAYS not set or non-numeric" \
            "value: '${pmax}'" \
            "Set PASS_MAX_DAYS 90 in ${login_defs}." \
            "$(ref_get passwd.pass_max_days)" "MEDIUM"
    fi

    # ---- PASS_MIN_DAYS ----
    local pmin
    pmin="$(config_get "$login_defs" PASS_MIN_DAYS)"
    pmin="$(trim "${pmin:-}")"
    if [[ "$pmin" =~ ^[0-9]+$ ]]; then
        if [[ "$pmin" -ge 1 ]]; then
            emit_pass "$mod" "PASS_MIN_DAYS = ${pmin} (>= 1)" \
                "PASS_MIN_DAYS=${pmin}" "" "$(ref_get passwd.pass_min_days)" "LOW"
        else
            emit_fail "$mod" "PASS_MIN_DAYS = ${pmin} (should be >= 1)" \
                "PASS_MIN_DAYS=${pmin}" \
                "Set PASS_MIN_DAYS 1 in ${login_defs} to prevent password reuse." \
                "$(ref_get passwd.pass_min_days)" "LOW"
        fi
    else
        emit_warn "$mod" "PASS_MIN_DAYS not set" \
            "value: '${pmin}'" \
            "Set PASS_MIN_DAYS 1 in ${login_defs}." \
            "$(ref_get passwd.pass_min_days)" "LOW"
    fi

    # ---- PASS_WARN_AGE ----
    local pwarn
    pwarn="$(config_get "$login_defs" PASS_WARN_AGE)"
    pwarn="$(trim "${pwarn:-}")"
    if [[ "$pwarn" =~ ^[0-9]+$ ]] && [[ "$pwarn" -ge 7 ]]; then
        emit_pass "$mod" "PASS_WARN_AGE = ${pwarn} (>= 7)" \
            "PASS_WARN_AGE=${pwarn}" "" "$(ref_get passwd.pass_warn_age)" "LOW"
    else
        emit_fail "$mod" "PASS_WARN_AGE = ${pwarn} (should be >= 7)" \
            "PASS_WARN_AGE=${pwarn}" \
            "Set PASS_WARN_AGE 7 in ${login_defs} to warn users before expiry." \
            "$(ref_get passwd.pass_warn_age)" "LOW"
    fi

    # ---- pam_pwquality presence ----
    local pwquality_installed=0
    if pkg_installed libpwquality || pkg_installed pam_pwquality || \
       pkg_installed libpam-pwquality 2>/dev/null; then
        pwquality_installed=1
    elif [[ -f "$pwquality_conf" ]]; then
        pwquality_installed=1
    fi

    if [[ $pwquality_installed -eq 0 ]]; then
        emit_fail "$mod" "pam_pwquality not installed" \
            "libpwquality/libpam-pwquality absent" \
            "Install the password quality PAM module: dnf install libpwquality (RHEL) / apt install libpam-pwquality (Debian)." \
            "$(ref_get passwd.pwquality)" "HIGH"
        return
    fi

    emit_pass "$mod" "pam_pwquality is installed" "" "" "$(ref_get passwd.pwquality)" "MEDIUM"

    # ---- minlen ----
    local minlen
    minlen="$(config_get "$pwquality_conf" minlen)"
    minlen="$(trim "${minlen:-}")"
    if [[ "$minlen" =~ ^[0-9]+$ ]]; then
        if [[ "$minlen" -ge 14 ]]; then
            emit_pass "$mod" "pwquality minlen = ${minlen} (>= 14)" \
                "minlen=${minlen}" "" "$(ref_get passwd.minlen)" "MEDIUM"
        else
            emit_fail "$mod" "pwquality minlen = ${minlen} (should be >= 14)" \
                "minlen=${minlen}" \
                "Set minlen 14 in ${pwquality_conf}." \
                "$(ref_get passwd.minlen)" "MEDIUM"
        fi
    else
        emit_warn "$mod" "pwquality minlen not set (default 9)" \
            "minlen unset" \
            "Set minlen 14 in ${pwquality_conf}." \
            "$(ref_get passwd.minlen)" "MEDIUM"
    fi

    # ---- difok ----
    local difok
    difok="$(config_get "$pwquality_conf" difok)"
    difok="$(trim "${difok:-}")"
    if [[ "$difok" =~ ^[0-9]+$ ]] && [[ "$difok" -ge 2 ]]; then
        emit_pass "$mod" "pwquality difok = ${difok} (>= 2)" \
            "difok=${difok}" "" "$(ref_get passwd.difok)" "LOW"
    else
        emit_fail "$mod" "pwquality difok = '${difok}' (should be >= 2)" \
            "difok=${difok}" \
            "Set difok 2 (or more) in ${pwquality_conf}." \
            "$(ref_get passwd.difok)" "LOW"
    fi

    # ---- retry ----
    local retry
    retry="$(config_get "$pwquality_conf" retry)"
    retry="$(trim "${retry:-}")"
    if [[ "$retry" =~ ^[0-9]+$ ]] && [[ "$retry" -le 3 ]]; then
        emit_pass "$mod" "pwquality retry = ${retry} (<= 3)" \
            "retry=${retry}" "" "$(ref_get passwd.retry)" "LOW"
    else
        emit_fail "$mod" "pwquality retry = '${retry}' (should be <= 3)" \
            "retry=${retry}" \
            "Set retry 3 in ${pwquality_conf}." \
            "$(ref_get passwd.retry)" "LOW"
    fi

    # ---- ucredit / lcredit / dcredit / ocredit ----
    local ucredit lcredit dcredit ocredit
    ucredit="$(trim "$(config_get "$pwquality_conf" ucredit)")"
    lcredit="$(trim "$(config_get "$pwquality_conf" lcredit)")"
    dcredit="$(trim "$(config_get "$pwquality_conf" dcredit)")"
    ocredit="$(trim "$(config_get "$pwquality_conf" ocredit)")"

    [[ "$ucredit" == "-1" ]] && emit_pass "$mod" "ucredit = -1 (enforces uppercase)" \
            "ucredit=-1" "" "$(ref_get passwd.ucredit)" "MEDIUM" \
        || emit_fail "$mod" "ucredit = '${ucredit}' (should be -1)" \
            "ucredit=${ucredit}" "Set ucredit -1 in ${pwquality_conf}." \
            "$(ref_get passwd.ucredit)" "MEDIUM"

    [[ "$lcredit" == "-1" ]] && emit_pass "$mod" "lcredit = -1 (enforces lowercase)" \
            "lcredit=-1" "" "$(ref_get passwd.lcredit)" "MEDIUM" \
        || emit_fail "$mod" "lcredit = '${lcredit}' (should be -1)" \
            "lcredit=${lcredit}" "Set lcredit -1 in ${pwquality_conf}." \
            "$(ref_get passwd.lcredit)" "MEDIUM"

    [[ "$dcredit" == "-1" ]] && emit_pass "$mod" "dcredit = -1 (enforces digit)" \
            "dcredit=-1" "" "$(ref_get passwd.dcredit)" "MEDIUM" \
        || emit_fail "$mod" "dcredit = '${dcredit}' (should be -1)" \
            "dcredit=${dcredit}" "Set dcredit -1 in ${pwquality_conf}." \
            "$(ref_get passwd.dcredit)" "MEDIUM"

    [[ "$ocredit" == "-1" ]] && emit_pass "$mod" "ocredit = -1 (enforces special char)" \
            "ocredit=-1" "" "$(ref_get passwd.ocredit)" "MEDIUM" \
        || emit_fail "$mod" "ocredit = '${ocredit}' (should be -1)" \
            "ocredit=${ocredit}" "Set ocredit -1 in ${pwquality_conf}." \
            "$(ref_get passwd.ocredit)" "MEDIUM"

    # ---- remember (password history) ----
    local remember=0
    if is_rhel; then
        if grep -rE 'remember[[:space:]]*=' /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null | grep -q '[1-9]'; then
            remember=1
        fi
    elif is_debian; then
        if grep -rE 'remember[[:space:]]*=' /etc/pam.d/common-password 2>/dev/null | grep -q '[1-9]'; then
            remember=1
        fi
    fi
    if [[ $remember -eq 1 ]]; then
        emit_pass "$mod" "Password history (remember) is enabled" \
            "PAM remember= set in pam.d config" "" "$(ref_get passwd.remember)" "MEDIUM"
    else
        emit_fail "$mod" "Password history (remember) not enabled" \
            "PAM remember= not set" \
            "Add remember=5 (or more) to pam_pwquality line in the PAM password config." \
            "$(ref_get passwd.remember)" "MEDIUM"
    fi
}
