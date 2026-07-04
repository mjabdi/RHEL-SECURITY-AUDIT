#!/usr/bin/env bash
# modules/03-ssh.sh - SSH daemon hardening audit
# Checks 11 directives + version + weak ciphers/MACs/Kex + host key size.

MODULE_TITLE="SSH Hardening"
MODULE_ID="03-ssh"

module_03_ssh_run() {
    local mod="03-ssh"
    local sshd_config="/etc/ssh/sshd_config"
    local sshd_config_dir="/etc/ssh/sshd_config.d"

    if ! cmd_exists sshd; then
        emit_skip "$mod" "sshd not present on system" "" "" "" "HIGH"
        return
    fi

    # Use `sshd -T` for effective config when root; else fall back to file parse
    local sshd_t_available=0
    if require_root && sshd -t >/dev/null 2>&1; then
        sshd_t_available=1
    fi

    sshd_value() {
        local key="$1"
        if [[ $sshd_t_available -eq 1 ]]; then
            sshd -T 2>/dev/null | awk -v k="${key}" '$1==k{ print $2; exit }'
        else
            # Fall back: parse main config + include dir, last value wins
            local val=""
            if [[ -r "$sshd_config" ]]; then
                val="$(awk -v k="$key" '
                    $1==k { if($2 ~ /=/){ split($2,a,"="); v=a[2] } else { v=$2 }; gsub(/"/,"",v); }
                    END{ print v }
                ' "$sshd_config")"
            fi
            if [[ -z "$val" && -d "$sshd_config_dir" ]]; then
                local f
                for f in "$sshd_config_dir"/*.conf; do
                    [[ -r "$f" ]] || continue
                    local fv
                    fv="$(awk -v k="$key" '$1==k{ if($2 ~ /=/){ split($2,a,"="); v=a[2] } else { v=$2 }; gsub(/"/,"",v) } END{ print v }' "$f")"
                    [[ -n "$fv" ]] && val="$fv"
                done
            fi
            echo "$val"
        fi
    }

    # ---- PermitRootLogin ----
    local prl
    prl="$(sshd_value permitrootlogin)"
    prl="$(trim "${prl:-}")"
    if [[ "$prl" == "no" || "$prl" == "prohibit-password" ]]; then
        emit_pass "$mod" "PermitRootLogin = ${prl}" \
            "PermitRootLogin ${prl}" "" "$(ref_get ssh.permitroot)" "HIGH"
    else
        emit_fail "$mod" "SSH PermitRootLogin allows root (current: ${prl:-unset → yes})" \
            "PermitRootLogin ${prl:-yes}" \
            "Set PermitRootLogin no in ${sshd_config} and restart sshd." \
            "$(ref_get ssh.permitroot)" "CRITICAL"
    fi

    # ---- PasswordAuthentication ----
    local pa
    pa="$(sshd_value passwordauthentication)"
    pa="$(trim "${pa:-}")"
    if [[ "$pa" == "no" ]]; then
        emit_pass "$mod" "PasswordAuthentication = no" \
            "PasswordAuthentication no" "" "$(ref_get ssh.passwordauth)" "HIGH"
    else
        emit_warn "$mod" "PasswordAuthentication allows passwords (current: ${pa:-unset → yes})" \
            "PasswordAuthentication ${pa:-yes}" \
            "Set PasswordAuthentication no and require key-based auth." \
            "$(ref_get ssh.passwordauth)" "MEDIUM"
    fi

    # ---- PermitEmptyPasswords ----
    local pep
    pep="$(sshd_value permitemptypasswords)"
    pep="$(trim "${pep:-}")"
    if [[ "$pep" == "no" ]]; then
        emit_pass "$mod" "PermitEmptyPasswords = no" \
            "PermitEmptyPasswords no" "" "$(ref_get ssh.permitemptypw)" "HIGH"
    else
        emit_fail "$mod" "PermitEmptyPasswords allows empty passwords (current: ${pep:-unset → no})" \
            "PermitEmptyPasswords ${pep:-no}" \
            "Set PermitEmptyPasswords no." \
            "$(ref_get ssh.permitemptypw)" "CRITICAL"
    fi

    # ---- X11Forwarding ----
    local x11
    x11="$(sshd_value x11forwarding)"
    x11="$(trim "${x11:-}")"
    if [[ "$x11" == "no" ]]; then
        emit_pass "$mod" "X11Forwarding = no" \
            "X11Forwarding no" "" "$(ref_get ssh.x11forward)" "LOW"
    else
        emit_warn "$mod" "X11Forwarding is enabled (current: ${x11:-unset → yes})" \
            "X11Forwarding ${x11:-yes}" \
            "Set X11Forwarding no unless explicitly needed." \
            "$(ref_get ssh.x11forward)" "LOW"
    fi

    # ---- AllowTcpForwarding ----
    local atf
    atf="$(sshd_value allowtcpforwarding)"
    atf="$(trim "${atf:-}")"
    if [[ "$atf" == "no" ]]; then
        emit_pass "$mod" "AllowTcpForwarding = no" \
            "AllowTcpForwarding no" "" "$(ref_get ssh.allowtcpforward)" "LOW"
    else
        emit_warn "$mod" "AllowTcpForwarding is enabled (current: ${atf:-unset → yes})" \
            "AllowTcpForwarding ${atf:-yes}" \
            "Set AllowTcpForwarding no if port forwarding not required." \
            "$(ref_get ssh.allowtcpforward)" "LOW"
    fi

    # ---- MaxAuthTries ----
    local mat
    mat="$(sshd_value maxauthtries)"
    mat="$(trim "${mat:-}")"
    if [[ "$mat" =~ ^[0-9]+$ ]] && [[ "$mat" -le 4 ]]; then
        emit_pass "$mod" "MaxAuthTries = ${mat} (<= 4)" \
            "MaxAuthTries ${mat}" "" "$(ref_get ssh.maxauthtries)" "LOW"
    else
        emit_warn "$mod" "MaxAuthTries = ${mat:-unset → 6} (should be <= 4)" \
            "MaxAuthTries ${mat:-6}" \
            "Set MaxAuthTries 4 to limit brute-force attempts." \
            "$(ref_get ssh.maxauthtries)" "LOW"
    fi

    # ---- LoginGraceTime ----
    local lgt
    lgt="$(sshd_value logingracetime)"
    lgt="$(trim "${lgt:-}")"
    if [[ "$lgt" =~ ^[0-9]+$ ]] && [[ "$lgt" -le 60 ]]; then
        emit_pass "$mod" "LoginGraceTime = ${lgt} (<= 60s)" \
            "LoginGraceTime ${lgt}" "" "$(ref_get ssh.logingracetime)" "LOW"
    else
        emit_warn "$mod" "LoginGraceTime = ${lgt:-unset → 120} (should be <= 60)" \
            "LoginGraceTime ${lgt:-120}" \
            "Set LoginGraceTime 60 to reduce unauthenticated connection duration." \
            "$(ref_get ssh.logingracetime)" "LOW"
    fi

    # ---- ClientAliveInterval / CountMax ----
    local cai cam
    cai="$(sshd_value clientaliveinterval)"
    cam="$(sshd_value clientalivecountmax)"
    cai="$(trim "${cai:-}")"
    cam="$(trim "${cam:-}")"
    if [[ "$cai" =~ ^[0-9]+$ ]] && [[ "$cai" -le 300 ]] && [[ "$cam" =~ ^[0-9]+$ ]] && [[ "$cam" -le 3 ]]; then
        emit_pass "$mod" "ClientAlive Interval=${cai} CountMax=${cam}" \
            "ClientAliveInterval ${cai}, ClientAliveCountMax ${cam}" "" \
            "$(ref_get ssh.clientalive)" "LOW"
    else
        emit_warn "$mod" "ClientAlive idle timeout too loose (Interval=${cai:-unset}, CountMax=${cam:-unset})" \
            "ClientAliveInterval ${cai:-300}, ClientAliveCountMax ${cam:-3}" \
            "Set ClientAliveInterval 300 and ClientAliveCountMax 3." \
            "$(ref_get ssh.clientalive)" "LOW"
    fi

    # ---- AllowUsers / AllowGroups ----
    local allow_u allow_g
    allow_u="$(sshd_value allowusers)"
    allow_g="$(sshd_value allowgroups)"
    if [[ -n "$allow_u" || -n "$allow_g" ]]; then
        emit_pass "$mod" "SSH access restricted via AllowUsers/AllowGroups" \
            "AllowUsers=${allow_u:-none}, AllowGroups=${allow_g:-none}" "" \
            "$(ref_get ssh.allowusers)" "MEDIUM"
    else
        emit_warn "$mod" "No AllowUsers/AllowGroups restriction in place" \
            "AllowUsers/AllowGroups unset" \
            "Restrict SSH access to authorized users via AllowUsers or AllowGroups." \
            "$(ref_get ssh.allowgroups)" "MEDIUM"
    fi

    # ---- Weak ciphers ----
    local ciphers
    ciphers="$(sshd_value ciphers)"
    ciphers="$(trim "${ciphers:-}")"
    local weak_ciphers=""
    for w in 3des-cbc aes128-cbc aes192-cbc aes256-cbc blowfish-cbc cast128-cbc arcfour arcfour128 arcfour256; do
        if [[ " $ciphers " == *"$w"* ]]; then
            weak_ciphers+="$w "
        fi
    done
    if [[ -n "$weak_ciphers" ]]; then
        emit_fail "$mod" "Weak SSH ciphers enabled: ${weak_ciphers}" \
            "Ciphers: ${ciphers}" \
            "Remove weak ciphers. Use only chacha20-poly1305 and aes*-gcm." \
            "$(ref_get ssh.ciphers)" "HIGH"
    else
        emit_pass "$mod" "No weak SSH ciphers detected" \
            "Ciphers: ${ciphers:-default}" "" "$(ref_get ssh.ciphers)" "MEDIUM"
    fi

    # ---- Weak MACs ----
    local macs
    macs="$(sshd_value macs)"
    macs="$(trim "${macs:-}")"
    local weak_macs=""
    for w in hmac-sha1 hmac-sha1-96 hmac-md5 hmac-md5-96 umac-64-etm@openssh.com umac-64@openssh.com; do
        if [[ " $macs " == *"$w"* ]]; then
            weak_macs+="$w "
        fi
    done
    if [[ -n "$weak_macs" ]]; then
        emit_fail "$mod" "Weak SSH MACs enabled: ${weak_macs}" \
            "MACs: ${macs}" \
            "Remove weak MACs. Use hmac-sha2-256/512 etm variants." \
            "$(ref_get ssh.macs)" "HIGH"
    else
        emit_pass "$mod" "No weak SSH MACs detected" \
            "MACs: ${macs:-default}" "" "$(ref_get ssh.macs)" "MEDIUM"
    fi

    # ---- Weak KexAlgorithms ----
    local kex
    kex="$(sshd_value kexalgorithms)"
    kex="$(trim "${kex:-}")"
    local weak_kex=""
    for w in diffie-hellman-group1-sha1 diffie-hellman-group-exchange-sha1 curve-sha256@libssh.org; do
        if [[ " $kex " == *"$w"* ]]; then
            weak_kex+="$w "
        fi
    done
    if [[ -n "$weak_kex" ]]; then
        emit_fail "$mod" "Weak SSH key exchange algorithms: ${weak_kex}" \
            "KexAlgorithms: ${kex}" \
            "Remove weak KexAlgorithms. Prefer curve25519-sha256 and ecdh-sha2-nistp*." \
            "$(ref_get ssh.kex)" "HIGH"
    else
        emit_pass "$mod" "No weak SSH KexAlgorithms detected" \
            "KexAlgorithms: ${kex:-default}" "" "$(ref_get ssh.kex)" "MEDIUM"
    fi

    # ---- Host key size ----
    local hostkey_size=0
    if cmd_exists ssh-keygen; then
        local hk
        for hk in /etc/ssh/ssh_host_rsa_key.pub /etc/ssh/ssh_host_ed25519_key.pub; do
            [[ -r "$hk" ]] || continue
            local bits
            bits="$(ssh-keygen -l -f "$hk" 2>/dev/null | awk '{print $1}')"
            if [[ "$bits" =~ ^[0-9]+$ ]]; then
                if (( bits < 2048 )); then
                    emit_fail "$mod" "Host key ${hk} is ${bits} bits (< 2048)" \
                        "Host key: ${hk} (${bits} bits)" \
                        "Regenerate host key with at least 2048 bits (RSA) or use ed25519." \
                        "$(ref_get ssh.hostkey)" "MEDIUM"
                    hostkey_size=1
                fi
            fi
        done
    fi
    [[ $hostkey_size -eq 0 ]] && emit_pass "$mod" "Host keys meet minimum size (>= 2048 bits RSA)" \
        "Host keys: /etc/ssh/ssh_host_*_key.pub" "" "$(ref_get ssh.hostkey)" "MEDIUM"

    # ---- OpenSSH version ----
    local ssh_ver
    ssh_ver="$(sshd -V 2>&1 | head -1 || ssh -V 2>&1 | head -1)"
    ssh_ver="$(trim "$ssh_ver")"
    [[ -n "$ssh_ver" ]] && emit_info "$mod" "OpenSSH version: ${ssh_ver}" \
        "$ssh_ver" "Keep OpenSSH updated to the latest patched version." \
        "$(ref_get ssh.version)" "LOW"
}
