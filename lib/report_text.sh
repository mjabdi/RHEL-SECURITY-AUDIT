#!/usr/bin/env bash
# lib/report_text.sh - Plain-text report renderer
#
# Produces the terminal-style report matching the user's example format.
# Usage:  render_text > reports/audit-<host>-<ts>.txt

render_text() {
    local score pass warn fail skip
    score="$(compute_score)"
    pass="$(count_pass)"
    warn="$(count_warn)"
    fail="$(count_fail)"
    skip="$(count_skip)"

    cat <<EOF
===================================================
          RHEL Security Audit Report
===================================================
Hostname: $(hostname_get)
Kernel:  $(kernel_get)
Distro:  $(distro_banner)
Date:    $(date -u +'%Y-%m-%d %H:%M:%S UTC')
---------------------------------------------------
Overall Score: ${score} / 100

PASS : ${pass}
WARN : ${warn}
FAIL : ${fail}
SKIP : ${skip}
---------------------------------------------------
EOF

    # Per-module summary table
    printf '\n%-28s %-8s %-8s %-8s %-8s %-8s\n' "Module" "PASS" "WARN" "FAIL" "SKIP" "Score"
    printf '%-28s %-8s %-8s %-8s %-8s %-8s\n' "------" "----" "----" "----" "----" "-----"
    local m
    for m in "${MODULE_ORDER[@]}"; do
        local p w f s line
        p=${MODULE_COUNTS["${m}:PASS"]:-0}
        w=${MODULE_COUNTS["${m}:WARN"]:-0}
        f=${MODULE_COUNTS["${m}:FAIL"]:-0}
        s=${MODULE_COUNTS["${m}:SKIP"]:-0}
        local e t pct
        e=${MODULE_EARNED[$m]:-0}
        t=${MODULE_TOTAL[$m]:-0}
        [[ $t -gt 0 ]] && pct=$(( (e * 100) / t )) || pct=0
        printf '%-28s %-8s %-8s %-8s %-8s %s%%\n' "$m" "$p" "$w" "$f" "$s" "$pct"
    done

    printf '\n===================================================\n'
    printf '                  Findings Detail\n'
    printf '===================================================\n\n'

    # Severity ordering: CRITICAL, HIGH, MEDIUM, LOW
    local row
    local sev_order=("FAIL" "WARN" "PASS" "SKIP" "INFO")
    # We emit findings in the order they were recorded, grouped per module
    # but with FAIL entries emphasized first. Simpler: just iterate in order.
    local counter=0
    for row in "${FINDINGS[@]}"; do
        local m se st ti cu re rf
        IFS='|' read -r m se st ti cu re rf <<<"$row"
        counter=$((counter + 1))

        local icon color
        case "$st" in
            PASS) icon="PASS";    color="$C_GREEN" ;;
            WARN) icon="WARNING"; color="$C_YELLOW" ;;
            FAIL) icon="FAIL";    color="$C_RED" ;;
            SKIP) icon="SKIP";   color="$C_GRAY" ;;
            INFO) icon="INFO";   color="$C_CYAN" ;;
        esac

        printf '%s[%s]%s [%s] %s\n' "$color" "$icon" "$C_RESET" "$se" "$ti"
        [[ -n "$cu" ]] && printf '  Current:        %s\n' "$cu"
        [[ -n "$re" ]] && printf '  Recommendation: %s\n' "$re"
        [[ -n "$rf" ]] && printf '  Reference:      %s\n' "$rf"
        printf -- '---------------------------------------------------\n'
    done

    cat <<EOF

===================================================
            End of Audit Report
===================================================
Total controls evaluated: ${#FINDINGS[@]}
Overall security posture: ${score} / 100
EOF
    if [[ $fail -gt 0 ]]; then
        printf '%sAction required: %d FAIL findings.%s\n' "$C_RED" "$fail" "$C_RESET"
    else
        printf '%sNo critical failures detected.%s\n' "$C_GREEN" "$C_RESET"
    fi
}
