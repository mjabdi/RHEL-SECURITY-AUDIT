#!/usr/bin/env bash
# lib/cis_refs.sh - Static mapping of control IDs to CIS / DISA STIG / Red Hat refs
#
# Usage from modules:
#   ref="$(ref_get ssh.permitroot)"
#
# Key format: "<module>.<control>". Returns empty string if unknown.

declare -gA CIS_REFS=(
    # 01-users
    [users.uid0]="CIS 6.1.2 | STIG RHEL-09-410020 | RH: limit UID 0 to root"
    [users.empty_pw]="CIS 6.1.4 | STIG RHEL-09-410030 | RH: no empty passwords"
    [users.locked]="CIS 6.1.3"
    [users.expired]="CIS 6.1.10"
    [users.duplicate_uid]="CIS 6.1.7"
    [users.duplicate_username]="CIS 6.1.6"
    [users.duplicate_gid]="CIS 6.1.8"
    [users.shells]="CIS 6.1.5"
    [users.inactive]="CIS 6.1.11"
    [users.password_age]="CIS 6.1.12"
    # 02-passwords
    [passwd.pass_max_days]="CIS 5.4.1.1"
    [passwd.pass_min_days]="CIS 5.4.1.2"
    [passwd.pass_warn_age]="CIS 5.4.1.3"
    [passwd.pwquality]="CIS 5.4.2 | STIG RHEL-09-600050"
    [passwd.minlen]="CIS 5.4.2"
    [passwd.difok]="CIS 5.4.2"
    [passwd.retry]="CIS 5.4.2"
    [passwd.ucredit]="CIS 5.4.2"
    [passwd.lcredit]="CIS 5.4.2"
    [passwd.dcredit]="CIS 5.4.2"
    [passwd.ocredit]="CIS 5.4.2"
    [passwd.remember]="CIS 5.4.3 | RH: prevent password reuse"
    # 03-ssh
    [ssh.permitroot]="CIS 6.2.7 | STIG RHEL-09-255020 | RH: disable root ssh"
    [ssh.passwordauth]="CIS 6.2.8"
    [ssh.permitemptypw]="CIS 6.2.9"
    [ssh.x11forward]="CIS 6.2.10"
    [ssh.allowtcpforward]="CIS 6.2.11"
    [ssh.maxauthtries]="CIS 6.2.12"
    [ssh.logingracetime]="CIS 6.2.13"
    [ssh.clientalive]="CIS 6.2.14 | CIS 6.2.15"
    [ssh.allowusers]="CIS 6.2.16"
    [ssh.allowgroups]="CIS 6.2.17"
    [ssh.ciphers]="CIS 6.2.18 | STIG RHEL-09-255040"
    [ssh.macs]="CIS 6.2.19"
    [ssh.kex]="CIS 6.2.20"
    [ssh.hostkey]="CIS 6.2.21"
    [ssh.version]="RH: keep OpenSSH patched"
    # 04-selinux
    [selinux.mode]="CIS 1.6.1.1 | STIG RHEL-09-010370 | RH: keep SELinux enforcing"
    [selinux.policy]="CIS 1.6.1.2"
    [selinux.config]="CIS 1.6.1.3"
    # 05-firewall
    [firewall.active]="CIS 3.5.1.1 | STIG RHEL-09-310010"
    [firewall.enabled]="CIS 3.5.1.2"
    [firewall.default]="CIS 3.5.1.4"
    [firewall.services]="CIS 3.5.2"
    # 06-ports
    [ports.listening]="CIS 4.1.1 | RH: minimize open ports"
    # 07-services
    [services.dangerous]="CIS 2.1 | STIG RHEL-09-210010 | RH: remove unnecessary services"
    # 08-packages
    [packages.unnecessary]="CIS 2.2 | RH: minimize installed packages"
    # 09-kernel
    [kernel.aslr]="CIS 1.5.3 | STIG RHEL-09-010350"
    [kernel.kptr]="CIS 1.5.4"
    [kernel.dmesg]="CIS 1.5.5"
    [kernel.ptrace]="CIS 1.5.7 | STIG RHEL-09-010370"
    [kernel.coredump]="CIS 1.5.1 | STIG RHEL-09-010140"
    # 10-sysctl
    [sysctl.ip_forward]="CIS 3.1.1 | STIG RHEL-09-312010"
    [sysctl.accept_redirects]="CIS 3.1.2"
    [sysctl.send_redirects]="CIS 3.1.3"
    [sysctl.icmp_redirects]="CIS 3.1.4"
    [sysctl.source_route]="CIS 3.1.5"
    [sysctl.syncookies]="CIS 3.1.6"
    [sysctl.rp_filter]="CIS 3.1.7"
    [sysctl.secure_redirects]="CIS 3.1.8"
    [sysctl.log_martians]="CIS 3.1.9"
    [sysctl.icmp_ignore]="CIS 3.1.10"
    [sysctl.accept_source_route]="CIS 3.1.11"
    [sysctl.tcp_timestamps]="CIS 3.1.12"
    [sysctl.tcp_rfc1337]="CIS 3.1.13"
    [sysctl.tcp_syncookies]="CIS 3.1.6"
    [sysctl.ipv6_disabled]="CIS 3.2.1"
    [sysctl.ipv6_accept_ra]="CIS 3.2.2"
    [sysctl.ipv6_redirects]="CIS 3.2.3"
    [sysctl.ipv6_accept_source_route]="CIS 3.2.4"
    # 11-permissions
    [perms.passwd]="CIS 6.1.1 | STIG RHEL-09-411010"
    [perms.shadow]="CIS 6.1.2 | STIG RHEL-09-411020"
    [perms.group]="CIS 6.1.3"
    [perms.gshadow]="CIS 6.1.4"
    [perms.ssh]="CIS 6.2.1"
    [perms.root]="CIS 6.1.5"
    [perms.tmp]="CIS 1.1.2 | STIG RHEL-09-010040"
    [perms.vartmp]="CIS 1.1.3"
    # 12-suid
    [suid.suid]="CIS 6.1.13 | RH: audit setuid binaries"
    [suid.sgid]="CIS 6.1.14"
    # 13-world-writable
    [worldwritable.files]="CIS 6.1.15"
    # 14-orphan
    [orphan.files]="CIS 6.1.16"
    # 15-cron
    [cron.allow]="CIS 5.1.1 | STIG RHEL-09-412010"
    [cron.deny]="CIS 5.1.2"
    [cron.at_allow]="CIS 5.1.3"
    [cron.at_deny]="CIS 5.1.4"
    [cron.perms]="CIS 5.1.5"
    # 16-bootloader
    [bootloader.password]="CIS 1.4.1 | STIG RHEL-09-010010"
    [bootloader.kernel_args]="CIS 1.4.2 | STIG RHEL-09-010020"
    [bootloader.single_user]="STIG RHEL-09-010030 | RH: protect single-user mode"
    # 17-auditd
    [auditd.installed]="CIS 4.1.1.1 | STIG RHEL-09-650010"
    [auditd.active]="CIS 4.1.1.2"
    [auditd.enabled]="CIS 4.1.1.3"
    [auditd.rules]="CIS 4.1.4"
    # 18-logging
    [logging.journald]="CIS 4.2.1 | RH: persistent journal"
    [logging.rsyslog]="CIS 4.2.2 | STIG RHEL-09-672010"
    [logging.remote]="CIS 4.2.4"
    [logging.logrotate]="CIS 4.2.3"
    # 19-timesync
    [timesync.active]="CIS 2.4.1 | STIG RHEL-09-251010"
    [timesync.enabled]="CIS 2.4.2"
    # 20-mount
    [mount.tmp]="CIS 1.1.2 | STIG RHEL-09-010040"
    [mount.home]="CIS 1.1.7"
    [mount.devshm]="CIS 1.1.14 | STIG RHEL-09-010050"
    [mount.var]="CIS 1.1.9"
    [mount.vartmp]="CIS 1.1.11"
    # 22-kernel-modules
    [modules.usb_storage]="CIS 1.1.23 | STIG RHEL-09-215020"
    [modules.dccp]="CIS 3.3.1"
    [modules.sctp]="CIS 3.3.2"
    [modules.rds]="CIS 3.3.3"
    [modules.tipc]="CIS 3.3.4"
    [modules.firewire]="CIS 3.3.5"
    # 23-usb
    [usb.guard]="CIS 1.1.24 | RH: USB device control"
    # 24-rootkits
    [rootkit.scanner]="RH: install a rootkit scanner"
    # 25-malware
    [malware.av]="RH: endpoint protection"
    # 26-integrity
    [integrity.aide]="CIS 1.3.1 | STIG RHEL-09-651010"
    [integrity.db]="CIS 1.3.2"
    # 27-crypto
    [crypto.openssl]="RH: keep OpenSSL patched"
    [crypto.weak_tls]="RH: disable weak TLS"
    # 28-perm-audit
    [permaudit.seven]="CIS 6.1.15 | RH: avoid 777 permissions"
    # 29-environment
    [env.path]="CIS 6.5.1"
    [env.ld_preload]="RH: avoid LD_PRELOAD persistence"
    [env.sudoers]="CIS 6.5.2 | STIG RHEL-09-430010"
    # 30-compliance
    [compliance.cis]="CIS Benchmark RHEL 9 v2.0.0"
    [compliance.stig]="DISA STIG RHEL 9 V2R1"
    [compliance.nist]="NIST SP 800-53 Rev 5"
    [compliance.pci]="PCI DSS 4.0"
    [compliance.hipaa]="HIPAA Security Rule 45 CFR 164"
)

ref_get() {
    local key="$1"
    echo "${CIS_REFS[$key]:-}"
}

# Echo "Reference: ..." label for inline display
ref_label() {
    local r
    r="$(ref_get "$1")"
    [[ -n "$r" ]] && printf 'Reference: %s' "$r"
}
