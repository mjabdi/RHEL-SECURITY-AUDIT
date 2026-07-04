# RHEL Security Audit Framework

A read-only security configuration assessment framework for **RHEL 8/9** (and
clones: Alma, Rocky, Oracle Linux) plus **Debian/Ubuntu**. The framework audits
the system and produces a detailed report with:

- ✅ `PASS` — control satisfied
- ⚠  `WARN` — control partially met or needs review
- ❌ `FAIL` — control not met, remediation required
- 💡 `Recommendation` — concrete fix command
- 📖 `Reference` — CIS Benchmark / DISA STIG / Red Hat guidance tag

**No system is modified.** The framework is read-only by design.

---

## Quick Start

```bash
# 1. (optional) run the test suite
./tests/run_tests.sh

# 2. Run the full audit (text + HTML reports)
sudo ./audit.sh

# 3. Generate only an HTML report, quietly
sudo ./audit.sh --format html --quiet

# 4. Run a subset of modules
sudo ./audit.sh --module 01,03,05,09

# 5. Save a baseline for future drift comparison
sudo ./audit.sh --baseline

# 6. Compare current state to a saved baseline
sudo ./audit.sh --diff baselines/audit-host-2024-01-01.json
```

Reports are written to `reports/` (text + HTML), with a machine-readable JSON
dump in `output/` for automation and baseline comparison.

---

## Project Layout

```
rhel-security-audit/
├── audit.sh                    Entry point: arg parsing, module dispatch, report writing
├── lib/
│   ├── common.sh               Shared primitives (sysctl, file perms, packages, etc.)
│   ├── scoring.sh              Findings registry + weighted score computation
│   ├── distro.sh               Distro family detection (rhel/debian/suse/…)
│   ├── cis_refs.sh             Static table: control_id → CIS/STIG/RH references
│   ├── report_text.sh         Plain-text terminal renderer
│   └── report_html.sh          Self-contained HTML renderer w/ SVG score gauge
├── modules/
│   ├── 01-users.sh             User accounts (UID 0, empty pw, dup UIDs, shells…)
│   ├── 02-passwords.sh         /etc/login.defs, pam_pwquality, password history
│   ├── 03-ssh.sh               sshd hardening + weak ciphers/MACs/Kex
│   ├── 04-selinux.sh           Enforcing / Permissive / Disabled
│   ├── 05-firewall.sh          firewalld / nftables / ufw / iptables
│   ├── 06-ports.sh             Listening ports inventory
│   ├── 07-services.sh          Dangerous services (telnet, ftp, nfs…)
│   ├── 08-packages.sh          Unnecessary packages (gcc, nmap, nc…)
│   ├── 09-kernel.sh            ASLR, kptr_restrict, dmesg_restrict, core dumps
│   ├── 10-sysctl.sh            ~40 net.ipv4/ipv6 + kernel params
│   ├── 11-permissions.sh       /etc/shadow, /etc/ssh, /root, /tmp perms
│   ├── 12-suid.sh              SUID/SGID binaries
│   ├── 13-worldwritable.sh     World-writable files
│   ├── 14-orphan.sh            No-user / no-group files
│   ├── 15-cron.sh              cron.allow/deny, at.allow/deny
│   ├── 16-bootloader.sh        GRUB2 password, kernel args
│   ├── 17-auditd.sh            auditd installed/active/enabled/rules
│   ├── 18-logging.sh           journald, rsyslog, remote logging, logrotate
│   ├── 19-timesync.sh          chronyd / ntpd / systemd-timesyncd
│   ├── 20-mount.sh             /tmp /home /dev/shm mount options
│   ├── 21-containers.sh        Docker / Podman privileged & host-* containers
│   ├── 22-kernel-modules.sh    usb-storage, dccp, sctp, rds, tipc, firewire
│   ├── 23-usb.sh               USBGuard + mass storage
│   ├── 24-rootkits.sh          rkhunter / chkrootkit
│   ├── 25-malware.sh           ClamAV, YARA, Falco, Wazuh
│   ├── 26-integrity.sh         AIDE installation + DB freshness
│   ├── 27-crypto.sh            OpenSSL version, crypto-policies, SHA1 CAs
│   ├── 28-permaudit.sh         777 dirs/files, group-writable binaries
│   ├── 29-environment.sh       PATH, LD_PRELOAD, sudoers
│   └── 30-compliance.sh        Aggregated CIS/STIG/NIST/PCI/HIPAA posture
├── reports/                    Generated reports (one file per run)
├── output/                     Per-run JSON findings (for baseline/diff)
├── baselines/                  Saved snapshots for drift comparison
├── config/profile.conf         Module enablement + tuning
└── tests/                      bats unit tests + read-only lint + shellcheck
```

---

## Scoring

Each finding carries a severity:

| Severity | Weight | Meaning |
|----------|--------|---------|
| CRITICAL | 10 | Exploitable, urgent |
| HIGH     | 7  | Significant risk |
| MEDIUM   | 4  | Should fix |
| LOW      | 1  | Hardening / hygiene |

Per-control contribution: `PASS = full weight`, `WARN = half`, `FAIL = 0`.
Overall score: `100 × Σ(earned) / Σ(total)` (SKIP findings are excluded).
Per-module subtotals are shown in the report's summary table.

---

## CLI Reference

```
audit.sh [OPTIONS]

  -h, --help            Show help and exit
  -f, --format FMT      text | html | both               (default: both)
  -m, --module LIST     Comma-separated module numbers    (default: all)
  -p, --profile FILE    Profile file                       (default: config/profile.conf)
  -o, --outdir DIR      Reports directory                   (default: reports/)
  --strict              Exit non-zero if any FAIL
  --quiet               Suppress per-finding console output
  --no-color            Disable ANSI color codes
  --baseline            Save JSON findings snapshot
  --diff BASELINE       Compare against a saved baseline
  --list-modules        List modules and exit
  --version             Print version and exit
```

**Exit codes**

- `0` — success (or `--strict` not set and no FAILs)
- `1` — `--strict` set and at least one FAIL
- `2` — usage / argument error
- `3` — not running as root (warnings, but most modules degrade gracefully)

---

## Read-Only Guarantee

Modules are strictly prohibited from mutating the system under audit:

- `tests/unit/lint_no_mutations.sh` greps all of `lib/` and `modules/` for
  forbidden mutation patterns (`systemctl start`, `chmod /etc`, `useradd`,
  `rpm -e`, `dnf install`, `>` into `/etc`, etc.).
- All `find` invocations use `-xdev` (don't cross filesystem boundaries) and
  suppress errors.
- The only writes the framework performs are to `reports/`, `output/`, and
  `baselines/` — inside the framework's own directory.

Run `./tests/unit/lint_no_mutations.sh` to verify before trusting the audit.

---

## Testing

```bash
./tests/run_tests.sh
```

Runs:

1. `shellcheck` on all `.sh` files (if installed)
2. `lint_no_mutations.sh` — verifies no mutation commands
3. `bats` unit tests for `lib/common.sh` and `lib/scoring.sh` (if installed)

---

## Requirements

- Bash ≥ 4.0 (associative arrays)
- Core utilities: `awk`, `sed`, `stat`, `find`, `sysctl`, `hostname`, `uname`
- Root is recommended for full coverage (`sshd -T`, `/etc/shadow`, `auditctl`,
  `ss -tulpn`); non-root runs degrade gracefully with SKIP findings.

Optional (modules auto-detect & SKIP if absent):
- `systemctl`, `firewall-cmd`, `nft`, `ufw`, `ss`
- `chage`, `lastlog`, `ssh-keygen`
- `rkhunter`, `chkrootkit`, `clamscan`, `falco`
- `openssl`, `visudo`, `bats`, `shellcheck`

---

## Sample Output (excerpt)

```
===================================================
          RHEL Security Audit Report
===================================================
Hostname: server01
Kernel:  5.14.0-162.el9.x86_64
Distro:  Red Hat Enterprise Linux 9.2 (rhel) v9.2
Date:    2024-01-15 14:23:00 UTC
---------------------------------------------------
Overall Score: 82 / 100

PASS : 123
WARN : 31
FAIL : 8
SKIP : 4
---------------------------------------------------
...
FAIL  [CRITICAL] SSH allows root login.
  Current:        PermitRootLogin yes
  Recommendation: Set PermitRootLogin no in /etc/ssh/sshd_config and restart sshd.
  Reference:      CIS 6.2.7 | STIG RHEL-09-255020 | RH: disable root ssh
---------------------------------------------------
PASS  [HIGH] SELinux is Enforcing.
  Current:        Current mode: Enforcing
  Reference:      CIS 1.6.1.1 | STIG RHEL-09-010370 | RH: keep SELinux enforcing
---------------------------------------------------
```

---

## Alignment with Industry Benchmarks

References map findings to:

- **CIS Benchmark** (e.g. `CIS 6.2.7`)
- **DISA STIG** (e.g. `STIG RHEL-09-255020`)
- **Red Hat security guidance** (e.g. `RH: disable root ssh`)

Module 30 aggregates these into per-framework posture scores for CIS, DISA
STIG, NIST SP 800-53, PCI DSS, and HIPAA.

For full vulnerability assessment beyond configuration auditing, integrate
**OpenSCAP**, **Lynis**, and **AIDE** alongside this framework — they provide
broader coverage than a Bash script alone.
