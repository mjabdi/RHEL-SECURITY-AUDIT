#!/usr/bin/env bash
# modules/30-compliance.sh - Compliance posture aggregation
# Generate per-benchmark (CIS, DISA STIG, NIST 800-53, PCI DSS, HIPAA) scores
# from the controls registered across all modules. Pure aggregator — no
# independent checks; depends on the FINDINGS array populated by prior modules.

MODULE_TITLE="Compliance Posture"
MODULE_ID="30-compliance"

# Maps each compliance framework to the subset of findings whose reference
# string matches its tag. We approximate coverage by scanning the `ref` field
# of every recorded finding for the framework marker.
_compliance_summary() {
    local framework="$1" marker="$2" mod="30-compliance"
    local total=0 pass=0 warn=0 fail=0
    local row
    for row in "${FINDINGS[@]}"; do
        local fm fse fst fti fcu fre frf
        IFS='|' read -r fm fse fst fti fcu fre frf <<<"$row"
        if [[ "$frf" == *"$marker"* ]]; then
            total=$((total + 1))
            case "$fst" in
                PASS) pass=$((pass + 1)) ;;
                WARN) warn=$((warn + 1)) ;;
                FAIL) fail=$((fail + 1)) ;;
            esac
        fi
    done
    echo "${framework}|${total}|${pass}|${warn}|${fail}"
}

module_30_compliance_run() {
    local mod="30-compliance"

    # If no findings have been recorded (e.g. user only ran module 30), SKIP.
    if [[ ${#FINDINGS[@]} -eq 0 ]]; then
        emit_skip "$mod" "Compliance aggregation requires prior modules to run first" \
            "No findings available" \
            "Run the full audit (not only module 30) to populate findings." \
            "$(ref_get compliance.cis)" "MEDIUM"
        return
    fi

    local frameworks=(
        "CIS Benchmark|CIS"
        "DISA STIG|STIG"
        "Red Hat Guidance|RH:"
        "NIST SP 800-53|NIST"
        "PCI DSS|PCI"
        "HIPAA|HIPAA"
    )

    local fw
    for fw in "${frameworks[@]}"; do
        local name marker
        IFS='|' read -r name marker <<<"$fw"
        local summary
        summary="$(_compliance_summary "$name" "$marker")"
        local total pass warn fail _fw_name
        IFS='|' read -r _fw_name total pass warn fail <<<"$summary"
        if [[ "$total" -eq 0 ]]; then
            emit_info "$mod" "${name}: no mapped controls in this run" \
                "Controls matched: 0" "" "$(ref_get "compliance.cis")" "LOW"
            continue
        fi
        local pct=0
        [[ $((pass + warn)) -gt 0 ]] && pct=$(( (pass * 100) / (pass + warn + fail) ))
        if [[ "$fail" -gt 0 ]]; then
            emit_warn "$mod" "${name}: ${fail} FAIL of ${total} mapped controls (score ${pct}%)" \
                "${name}: pass=${pass} warn=${warn} fail=${fail}/${total}" \
                "Address failing ${name} controls to improve compliance posture." \
                "$(ref_get "compliance.cis")" "MEDIUM"
        else
            emit_pass "$mod" "${name}: all ${total} mapped controls pass (score ${pct}%)" \
                "${name}: pass=${pass} warn=${warn} fail=0/${total}" "" \
                "$(ref_get "compliance.cis")" "MEDIUM"
        fi
    done

    # Overall posture summary
    local score total_fail
    score="$(compute_score)"
    total_fail="$(count_fail)"
    emit_info "$mod" "Overall security posture: ${score}/100 (${total_fail} failures)" \
        "Score: ${score}/100, Fail: ${total_fail}" \
        "Treat every FAIL as remediation work; re-run periodically to track improvement." \
        "$(ref_get "compliance.cis")" "MEDIUM"

    # Severity breakdown
    local critical=0 high=0 medium=0 low=0
    local row
    for row in "${FINDINGS[@]}"; do
        local fm fse fst fti fcu fre frf
        IFS='|' read -r fm fse fst fti fcu fre frf <<<"$row"
        [[ "$fst" != "FAIL" ]] && continue
        case "$fse" in
            CRITICAL) critical=$((critical + 1)) ;;
            HIGH)     high=$((high + 1)) ;;
            MEDIUM)   medium=$((medium + 1)) ;;
            LOW)      low=$((low + 1)) ;;
        esac
    done
    if [[ $((critical + high + medium + low)) -gt 0 ]]; then
        emit_info "$mod" "Failure severity breakdown: Critical=${critical} High=${high} Medium=${medium} Low=${low}" \
            "Critical=${critical} High=${high} Medium=${medium} Low=${low}" \
            "Prioritize Critical and High findings first." \
            "$(ref_get "compliance.cis")" "MEDIUM"
    fi
}
