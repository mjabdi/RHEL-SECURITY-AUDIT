#!/usr/bin/env bash
# lib/scoring.sh - Findings registry and weighted scoring engine
#
# Severity weights (per-control):
#   CRITICAL=10  HIGH=7  MEDIUM=4  LOW=1
# Per-control status contribution:
#   PASS = full weight | WARN = half weight | FAIL = 0 | SKIP = excluded
# Overall score = 100 * sum(passed_weight) / sum(total_weight)

# Severity → weight map
declare -gA SEVERITY_WEIGHT=(
    [CRITICAL]=10
    [HIGH]=7
    [MEDIUM]=4
    [LOW]=1
)

# Global findings registry. Each row is a pipe-delimited record:
#   module|severity|status|title|current|recommendation|ref
# status ∈ { PASS, WARN, FAIL, SKIP, INFO }
declare -ga FINDINGS=()

# Per-module running counts: <module>:<PASS|WARN|FAIL|SKIP|INFO> -> n
declare -gA MODULE_COUNTS=()

# Per-module running weight totals: <module>:earned and <module>:total
declare -gA MODULE_EARNED=()
declare -gA MODULE_TOTAL=()

# Ordered list of module ids that have registered at least one finding
declare -ga MODULE_ORDER=()
declare -gA MODULE_SEEN=()

# ---------------------------------------------------------------------------
# register_control - declare a control before evaluating it (optional).
# Used by the compliance module to enumerate expected controls.
# ---------------------------------------------------------------------------
declare -gA CONTROL_REGISTRY=()

register_control() {
    local module="$1" id="$2" title="$3" severity="${4:-MEDIUM}"
    CONTROL_REGISTRY["${module}.${id}"]="${severity}|${title}"
}

# ---------------------------------------------------------------------------
# record_result - the primary function every module calls.
#   record_result <status> <module> <title> [current] [recommendation] [ref] [severity]
# ---------------------------------------------------------------------------
record_result() {
    local status="$1" module="$2" title="$3"
    local current="${4:-}" recommendation="${5:-}" ref="${6:-}" severity="${7:-MEDIUM}"

    # Normalize status
    case "$status" in
        PASS|WARN|FAIL|SKIP|INFO) ;;
        *) status="INFO" ;;
    esac

    # Normalize severity
    case "$severity" in
        CRITICAL|HIGH|MEDIUM|LOW) ;;
        *) severity="MEDIUM" ;;
    esac

    # Track module order
    if [[ -z "${MODULE_SEEN[$module]:-}" ]]; then
        MODULE_SEEN[$module]=1
        MODULE_ORDER+=("$module")
    fi

    # Update per-module counts
    local key="${module}:${status}"
    MODULE_COUNTS[$key]=$(( ${MODULE_COUNTS[$key]:-0} + 1 ))

    # Update per-module weight (SKIP excluded from total)
    if [[ "$status" != "SKIP" ]]; then
        local w=${SEVERITY_WEIGHT[$severity]}
        MODULE_TOTAL[$module]=$(( ${MODULE_TOTAL[$module]:-0} + w ))
        local earned=0
        case "$status" in
            PASS) earned=$w ;;
            WARN) earned=$(( w / 2 )) ;;
            FAIL) earned=0 ;;
            INFO) earned=$w ;;
        esac
        MODULE_EARNED[$module]=$(( ${MODULE_EARNED[$module]:-0} + earned ))
    fi

    # Store the finding record
    FINDINGS+=("${module}|${severity}|${status}|${title}|${current}|${recommendation}|${ref}")
}

# ---------------------------------------------------------------------------
# Convenience wrappers
# ---------------------------------------------------------------------------
emit_pass()  { record_result PASS  "$@"; }
emit_warn()  { record_result WARN  "$@"; }
emit_fail()  { record_result FAIL  "$@"; }
emit_skip()  { record_result SKIP  "$@"; }
emit_info()  { record_result INFO  "$@"; }

# ---------------------------------------------------------------------------
# Score computation
# ---------------------------------------------------------------------------
compute_score() {
    local total=0 earned=0
    local m
    for m in "${MODULE_ORDER[@]}"; do
        total=$(( total + ${MODULE_TOTAL[$m]:-0} ))
        earned=$(( earned + ${MODULE_EARNED[$m]:-0} ))
    done
    if [[ $total -eq 0 ]]; then
        echo 0
        return
    fi
    echo $(( (earned * 100) / total ))
}

# Echo "<module> <earned>/<total> <score%>"
module_score_line() {
    local m="$1"
    local t=${MODULE_TOTAL[$m]:-0}
    local e=${MODULE_EARNED[$m]:-0}
    local pct=0
    [[ $t -gt 0 ]] && pct=$(( (e * 100) / t ))
    echo "${m} ${e}/${t} ${pct}%"
}

# ---------------------------------------------------------------------------
# Summary counts across all modules
# ---------------------------------------------------------------------------
summary_count() {
    local status="$1"
    local total=0
    local m
    for m in "${MODULE_ORDER[@]}"; do
        local k="${m}:${status}"
        total=$(( total + ${MODULE_COUNTS[$k]:-0} ))
    done
    echo "$total"
}

count_pass() { summary_count PASS; }
count_warn() { summary_count WARN; }
count_fail() { summary_count FAIL; }
count_skip() { summary_count SKIP; }

# ---------------------------------------------------------------------------
# JSON dump (for baselines/diffing). Writes to stdout.
# ---------------------------------------------------------------------------
dump_json() {
    local first=1
    printf '{\n'
    printf '  "generated": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "hostname": "%s",\n' "$(hostname_get)"
    printf '  "kernel": "%s",\n' "$(kernel_get)"
    printf '  "score": %s,\n' "$(compute_score)"
    printf '  "counts": {"pass": %s, "warn": %s, "fail": %s, "skip": %s},\n' \
        "$(count_pass)" "$(count_warn)" "$(count_fail)" "$(count_skip)"
    printf '  "findings": [\n'
    local row
    for row in "${FINDINGS[@]}"; do
        local m se st ti cu re rf
        IFS='|' read -r m se st ti cu re rf <<<"$row"
        [[ $first -eq 0 ]] && printf ',\n'
        printf '    {"module":"%s","severity":"%s","status":"%s","title":"%s","current":"%s","recommendation":"%s","ref":"%s"}' \
            "$m" "$se" "$st" "$ti" "$cu" "$re" "$rf"
        first=0
    done
    printf '\n  ]\n}\n'
}

# ---------------------------------------------------------------------------
# Baseline diff: given two JSON files, print new/changed findings.
# (Implemented in audit.sh; this is a placeholder hook.)
# ---------------------------------------------------------------------------
diff_baselines() {
    local old="$1" new="$2"
    [[ -f "$old" ]] || { log_error "baseline not found: $old"; return 1; }
    [[ -f "$new" ]] || { log_error "current not found: $new"; return 1; }
    # Extract title|status from each, diff them
    local old_titles new_titles
    old_titles="$(jq -r '.findings[] | "\(.title)\t\(.status)"' "$old" 2>/dev/null | sort)"
    new_titles="$(jq -r '.findings[] | "\(.title)\t\(.status)"' "$new" 2>/dev/null | sort)"
    diff <(printf '%s\n' "$old_titles") <(printf '%s\n' "$new_titles")
}
