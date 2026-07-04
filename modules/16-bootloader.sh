#!/usr/bin/env bash
# modules/16-bootloader.sh - GRUB bootloader security audit
# Checks: GRUB password, kernel arguments, single-user protection.

MODULE_TITLE="Bootloader"
MODULE_ID="16-bootloader"

module_16_bootloader_run() {
    local mod="16-bootloader"

    local grub_dir=""
    if file_exists /boot/grub2; then        grub_dir="/boot/grub2"
    elif file_exists /boot/grub; then       grub_dir="/boot/grub"
    fi

    if [[ -z "$grub_dir" ]]; then
        emit_skip "$mod" "GRUB directory not found (non-GRUB or unusual layout)" \
            "No /boot/grub2 or /boot/grub" \
            "Inspect the active bootloader manually." \
            "$(ref_get bootloader.password)" "MEDIUM"
        return
    fi

    # ---- GRUB2 password (user.cfg / grub.cfg SUPER_USERS) ----
    local pw_set=0
    local user_cfg="$grub_dir/user.cfg"
    if file_exists "$user_cfg" && grep -qiE '^(GRUB2_PASSWORD|password_pbkdf2)' "$user_cfg" 2>/dev/null; then
        pw_set=1
    fi
    if ! pw_set && file_exists "$grub_dir/grub.cfg"; then
        if grep -qiE 'set superusers=|password_pbkdf2' "$grub_dir/grub.cfg" 2>/dev/null; then
            pw_set=1
        fi
    fi
    if [[ $pw_set -eq 1 ]]; then
        emit_pass "$mod" "GRUB password is configured" \
            "GRUB2 superuser / password_pbkdf2 found" "" \
            "$(ref_get bootloader.password)" "HIGH"
    else
        emit_fail "$mod" "No GRUB password configured — anyone can edit boot entries" \
            "No password_pbkdf2 / superusers found in GRUB config" \
            "Set a GRUB password: grub2-setpassword (RHEL) or grub-mkpasswd-pbkdf2 (Debian)." \
            "$(ref_get bootloader.password)" "HIGH"
    fi

    # ---- Kernel arguments (audit / enforcing / page_poison) ----
    local grub_cfg="$grub_dir/grub.cfg"
    if file_readable "$grub_cfg"; then
        local kargs
        kargs="$(grep -oE 'linux[a-z0-9]*\s.*' "$grub_cfg" 2>/dev/null | head -5 | tr '\n' ' ')"
        emit_info "$mod" "Detected kernel command-line arguments" \
            "Args: ${kargs:0:500}" \
            "Add audit=1 enforcing=1 page_poison=1 to kernel cmdline if missing." \
            "$(ref_get bootloader.kernel_args)" "LOW"

        if echo "$kargs" | grep -q 'audit=1'; then
            emit_pass "$mod" "audit=1 present on kernel command line" \
                "audit=1" "" "$(ref_get bootloader.kernel_args)" "MEDIUM"
        else
            emit_warn "$mod" "audit=1 not set on kernel command line" \
                "audit=1 missing" \
                "Add audit=1 to GRUB_CMDLINE_LINUX in /etc/default/grub and regenerate." \
                "$(ref_get bootloader.kernel_args)" "MEDIUM"
        fi
    fi

    # ---- Single-user mode protection (RHEL: sulogin required, console locked) ----
    local rescue_service="rescue.service"
    local emergency_service="emergency.service"
    if is_rhel; then
        if cmd_exists systemctl; then
            local rescue_override="/usr/lib/systemd/system/rescue.service.d/override.conf"
            if file_exists "$rescue_override" || grep -rq 'sulogin' /etc/systemd/system/rescue.service 2>/dev/null; then
                emit_pass "$mod" "Single-user/rescue mode requires password (sulogin)" \
                    "rescue.service sulogin configured" "" \
                    "$(ref_get bootloader.single_user)" "HIGH"
            else
                emit_warn "$mod" "Rescue mode may not require a password (verify sulogin)" \
                    "No sulogin override found" \
                    "Ensure /usr/lib/systemd/system/rescue.service runs sulogin." \
                    "$(ref_get bootloader.single_user)" "MEDIUM"
            fi
        fi
    fi
}
