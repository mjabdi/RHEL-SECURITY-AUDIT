#!/usr/bin/env bash
# modules/23-usb.sh - USB device security audit
# USB enabled? USBGuard installed? Mass storage disabled?

MODULE_TITLE="USB Security"
MODULE_ID="23-usb"

module_23_usb_run() {
    local mod="23-usb"

    # ---- USB subsystem loaded ----
    local usb_loaded=0
    if cmd_exists lsmod; then
        if lsmod 2>/dev/null | awk '{print $1}' | grep -qxE 'usbcore|usb_storage|usb-storage'; then
            usb_loaded=1
        fi
    fi
    if file_exists /sys/bus/usb/devices; then
        local dev_count
        dev_count="$(ls /sys/bus/usb/devices 2>/dev/null | wc -l)"
        [[ "$dev_count" -gt 0 ]] && usb_loaded=1
    fi

    # ---- USBGuard ----
    if pkg_installed usbguard; then
        emit_pass "$mod" "USBGuard is installed" \
            "usbguard present" "" "$(ref_get usb.guard)" "MEDIUM"
        if service_active usbguard; then
            emit_pass "$mod" "USBGuard service is running" \
                "usbguard active" "" "$(ref_get usb.guard)" "MEDIUM"
        else
            emit_warn "$mod" "USBGuard installed but service not running" \
                "usbguard not active" \
                "Start: systemctl enable --now usbguard." \
                "$(ref_get usb.guard)" "MEDIUM"
        fi
        # policy
        local policy="/etc/usbguard/rules.conf"
        if file_readable "$policy"; then
            local rule_lines
            rule_lines="$(grep -cvE '^\s*#|^\s*$' "$policy" 2>/dev/null || true)"
            if [[ "$rule_lines" -gt 0 ]]; then
                emit_pass "$mod" "USBGuard policy has ${rule_lines} active rule(s)" \
                    "Rules: ${rule_lines}" "" "$(ref_get usb.guard)" "LOW"
            else
                emit_warn "$mod" "USBGuard policy is empty (default-deny not enforced)" \
                    "rules.conf has 0 rules" \
                    "Generate a baseline policy: usbguard generate-policy > /etc/usbguard/rules.conf." \
                    "$(ref_get usb.guard)" "MEDIUM"
            fi
        fi
    else
        emit_warn "$mod" "USBGuard not installed" \
            "usbguard absent" \
            "Install USBGuard to control USB devices: dnf install usbguard." \
            "$(ref_get usb.guard)" "MEDIUM"
    fi

    # ---- usb-storage module status (mass storage) ----
    if cmd_exists lsmod; then
        if lsmod 2>/dev/null | awk '{print $1}' | grep -qx 'usb_storage'; then
            emit_warn "$mod" "usb-storage module is loaded (mass storage allowed)" \
                "usb_storage loaded" \
                "If USB mass storage not required: install usb_storage /bin/true in /etc/modprobe.d." \
                "$(ref_get usb.guard)" "MEDIUM"
        else
            emit_pass "$mod" "usb-storage module not loaded" \
                "usb_storage not loaded" "" "$(ref_get usb.guard)" "LOW"
        fi
    fi
}
