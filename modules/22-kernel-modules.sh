#!/usr/bin/env bash
# modules/22-kernel-modules.sh - Dangerous kernel modules audit
# Look for usb-storage, dccp, sctp, rds, tipc, firewire loaded or unblacklisted.

MODULE_TITLE="Kernel Modules"
MODULE_ID="22-kernel-modules"

_module_check() {
    local modname="$1" reftitle="$2" sev="$3" mod="22-kernel-modules"
    local loaded=0
    if cmd_exists lsmod; then
        if lsmod 2>/dev/null | awk '{print $1}' | grep -qx "$modname"; then
            loaded=1
        fi
    fi

    # Blacklisted? Check /etc/modprobe.d
    local blacklisted=0
    local f
    for f in /etc/modprobe.d/*.conf /etc/modprobe.conf; do
        [[ -r "$f" ]] || continue
        if grep -qE "^(blacklist|install)[[:space:]]+${modname}[[:space:]]+(/bin/true|/bin/false|/sbin/modprobe[[:space:]]+--ignore-install)" "$f" 2>/dev/null; then
            blacklisted=1
            break
        fi
        if grep -qE "^blacklist[[:space:]]+${modname}" "$f" 2>/dev/null; then
            blacklisted=1
            break
        fi
    done

    local ref
    ref="$(ref_get "$reftitle")"
    if [[ $loaded -eq 1 ]]; then
        emit_fail "$mod" "Module '${modname}' is loaded" \
            "${modname} loaded (lsmod)" \
            "Blacklist the module: install ${modname} /bin/true in /etc/modprobe.d/${modname}.conf." \
            "$ref" "$sev"
    elif [[ $blacklisted -eq 1 ]]; then
        emit_pass "$mod" "Module '${modname}' is blacklisted and not loaded" \
            "${modname} blacklisted" "" "$ref" "$sev"
    else
        emit_warn "$mod" "Module '${modname}' not blacklisted" \
            "no blacklist entry for ${modname}" \
            "Add to /etc/modprobe.d/${modname}.conf: install ${modname} /bin/true." \
            "$ref" "$sev"
    fi
}

module_22_kernel_modules_run() {
    _module_check usb-storage modules.usb_storage MEDIUM
    _module_check dccp       modules.dccp       LOW
    _module_check sctp       modules.sctp       LOW
    _module_check rds        modules.rds        LOW
    _module_check tipc       modules.tipc       LOW
    _module_check firewire-core modules.firewire LOW
    _module_check cramfs     modules.firewire   LOW
    _module_check freevxfs  modules.firewire   LOW
    _module_check jffs2     modules.firewire   LOW
    _module_check hfs      modules.firewire   LOW
    _module_check hfsplus  modules.firewire   LOW
    _module_check squashfs modules.firewire   LOW
    _module_check udf      modules.firewire   LOW
}
