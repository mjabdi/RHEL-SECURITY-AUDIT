#!/usr/bin/env bash
# modules/09-kernel.sh - Kernel hardening audit
# Checks: ASLR, kptr_restrict, dmesg_restrict, ptrace_scope, core dumps.

MODULE_TITLE="Kernel Security"
MODULE_ID="09-kernel"

module_09_kernel_run() {
    local mod="09-kernel"

    # ---- ASLR (randomize_va_space) ----
    local aslr
    aslr="$(sysctl_get kernel.randomize_va_space)"
    aslr="$(trim "${aslr:-}")"
    if [[ "$aslr" == "2" ]]; then
        emit_pass "$mod" "ASLR enabled (randomize_va_space = 2)" \
            "kernel.randomize_va_space=${aslr}" "" \
            "$(ref_get kernel.aslr)" "HIGH"
    else
        emit_fail "$mod" "ASLR not fully enabled (randomize_va_space = ${aslr:-unset})" \
            "kernel.randomize_va_space=${aslr:-unset}" \
            "Set kernel.randomize_va_space=2 in /etc/sysctl.d/ and run sysctl -p." \
            "$(ref_get kernel.aslr)" "HIGH"
    fi

    # ---- kptr_restrict ----
    local kptr
    kptr="$(sysctl_get kernel.kptr_restrict)"
    kptr="$(trim "${kptr:-}")"
    if [[ "$kptr" == "1" || "$kptr" == "2" ]]; then
        emit_pass "$mod" "kernel.kptr_restrict = ${kptr}" \
            "kernel.kptr_restrict=${kptr}" "" \
            "$(ref_get kernel.kptr)" "MEDIUM"
    else
        emit_fail "$mod" "kernel.kptr_restrict = ${kptr:-unset} (should be 1 or 2)" \
            "kernel.kptr_restrict=${kptr:-unset}" \
            "Set kernel.kptr_restrict=2 in /etc/sysctl.d/." \
            "$(ref_get kernel.kptr)" "MEDIUM"
    fi

    # ---- dmesg_restrict ----
    local dmesg_r
    dmesg_r="$(sysctl_get kernel.dmesg_restrict)"
    dmesg_r="$(trim "${dmesg_r:-}")"
    if [[ "$dmesg_r" == "1" ]]; then
        emit_pass "$mod" "kernel.dmesg_restrict = 1 (kernel log restricted to root)" \
            "kernel.dmesg_restrict=1" "" \
            "$(ref_get kernel.dmesg)" "MEDIUM"
    else
        emit_fail "$mod" "kernel.dmesg_restrict = ${dmesg_r:-unset} (should be 1)" \
            "kernel.dmesg_restrict=${dmesg_r:-unset}" \
            "Set kernel.dmesg_restrict=1 in /etc/sysctl.d/." \
            "$(ref_get kernel.dmesg)" "MEDIUM"
    fi

    # ---- ptrace_scope ----
    local ptrace
    ptrace="$(sysctl_get kernel.yama.ptrace_scope)"
    ptrace="$(trim "${ptrace:-}")"
    if [[ "$ptrace" =~ ^[0-9]+$ ]] && [[ "$ptrace" -ge 1 ]]; then
        emit_pass "$mod" "kernel.yama.ptrace_scope = ${ptrace} (>= 1)" \
            "kernel.yama.ptrace_scope=${ptrace}" "" \
            "$(ref_get kernel.ptrace)" "MEDIUM"
    else
        emit_warn "$mod" "kernel.yama.ptrace_scope = ${ptrace:-unset} (should be >= 1)" \
            "kernel.yama.ptrace_scope=${ptrace:-unset}" \
            "Set kernel.yama.ptrace_scope=1 in /etc/sysctl.d/." \
            "$(ref_get kernel.ptrace)" "MEDIUM"
    fi

    # ---- Core dumps: sysctl + limits ----
    local core_suid
    core_suid="$(sysctl_get fs.suid_dumpable)"
    core_suid="$(trim "${core_suid:-}")"
    if [[ "$core_suid" == "0" ]]; then
        emit_pass "$mod" "fs.suid_dumpable = 0 (no SUID core dumps)" \
            "fs.suid_dumpable=0" "" \
            "$(ref_get kernel.coredump)" "MEDIUM"
    else
        emit_fail "$mod" "fs.suid_dumpable = ${core_suid:-unset} (should be 0)" \
            "fs.suid_dumpable=${core_suid:-unset}" \
            "Set fs.suid_dumpable=0 in /etc/sysctl.d/." \
            "$(ref_get kernel.coredump)" "MEDIUM"
    fi

    # ---- Core dump limits in /etc/security/limits.conf ----
    local limits_conf="/etc/security/limits.conf"
    local core_limit_set=0
    if file_readable "$limits_conf"; then
        if grep -qE '^[^#]*\s+hard\s+core\s+0' "$limits_conf" 2>/dev/null; then
            core_limit_set=1
        fi
    fi
    if [[ $core_limit_set -eq 1 ]]; then
        emit_pass "$mod" "Core dump hard limit set to 0 in ${limits_conf}" \
            "* hard core 0" "" \
            "$(ref_get kernel.coredump)" "LOW"
    else
        emit_warn "$mod" "No 'hard core 0' entry in ${limits_conf}" \
            "missing * hard core 0" \
            "Add '* hard core 0' to ${limits_conf}." \
            "$(ref_get kernel.coredump)" "LOW"
    fi
}
