#!/usr/bin/env bash
# audit.sh - RHEL Security Audit Framework entry point
#
# Read-only security configuration assessment for RHEL-family and Debian/Ubuntu.
# Produces plain-text and/or HTML reports aligned with CIS, DISA STIG, and
# Red Hat security guidance.
#
# Usage:
#   sudo ./audit.sh                    # run all modules, output text + html
#   sudo ./audit.sh --format text      # text only
#   sudo ./audit.sh --module 01,03     # run only modules 01 and 03
#   sudo ./audit.sh --strict           # exit 1 if any FAIL
#   sudo ./audit.sh --baseline         # save JSON findings to baselines/
#   sudo ./audit.sh --diff <file>      # compare against a saved baseline
#   sudo ./audit.sh --quiet            # suppress per-finding stdout
#
# Exit codes:
#   0 = no failures (or --strict not set)
#   1 = one or more FAIL findings (only under --strict)
#   2 = usage / dependency error
#   3 = not running as root (when required)

set -uo pipefail
IFS=$'\n\t'

# ---------------------------------------------------------------------------
# Locate framework root (script dir)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRAMEWORK_ROOT="$SCRIPT_DIR"
LIB_DIR="$FRAMEWORK_ROOT/lib"
MODULES_DIR="$FRAMEWORK_ROOT/modules"
REPORTS_DIR="$FRAMEWORK_ROOT/reports"
OUTPUT_DIR="$FRAMEWORK_ROOT/output"
BASELINES_DIR="$FRAMEWORK_ROOT/baselines"
CONFIG_DIR="$FRAMEWORK_ROOT/config"

# Ensure dirs exist
mkdir -p "$REPORTS_DIR" "$OUTPUT_DIR" "$BASELINES_DIR" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
FORMAT="both"            # text | html | both
MODULE_FILTER=""         # empty = all
STRICT=0
QUIET=0
SAVE_BASELINE=0
DIFF_BASELINE=""
PROFILE_FILE="$CONFIG_DIR/profile.conf"
ENABLED_MODULES=""

# ---------------------------------------------------------------------------
# Source core libraries
# ---------------------------------------------------------------------------
# shellcheck source=lib/common.sh
. "$LIB_DIR/common.sh"
# shellcheck source=lib/scoring.sh
. "$LIB_DIR/scoring.sh"
# shellcheck source=lib/distro.sh
. "$LIB_DIR/distro.sh"
# shellcheck source=lib/cis_refs.sh
. "$LIB_DIR/cis_refs.sh"
# shellcheck source=lib/report_text.sh
. "$LIB_DIR/report_text.sh"
# shellcheck source=lib/report_html.sh
. "$LIB_DIR/report_html.sh"

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
usage() {
    cat <<USAGE
RHEL Security Audit Framework v1.0

Usage: $(basename "$0") [OPTIONS]

Options:
  -h, --help            Show this help and exit
  -f, --format FMT      Output format: text | html | both  (default: both)
  -m, --module LIST     Comma-separated module numbers to run (e.g. 01,03,05)
  -p, --profile FILE    Use a custom profile (default: config/profile.conf)
  -o, --outdir DIR      Output directory for reports (default: reports/)
  --strict              Exit non-zero if any FAIL finding
  --quiet               Suppress per-finding console output
  --no-color            Disable ANSI color codes
  --baseline            Save JSON findings snapshot to baselines/
  --diff BASELINE       Compare against a previously saved baseline
  --list-modules        List available modules and exit
  --version             Print version and exit

Exit codes:
  0  Success
  1  FAIL findings present (only with --strict)
  2  Usage / dependency error
  3  Not running as root

Examples:
  sudo ./audit.sh --format html --quiet
  sudo ./audit.sh --module 01,03,05 --strict
  sudo ./audit.sh --baseline && sudo ./audit.sh --diff baselines/audit-host-2024-01-01.json
USAGE
}

# ---------------------------------------------------------------------------
# Parse arguments (wrapped in a function so all helper functions are defined
# before any dispatch happens — e.g. list_modules for --list-modules).
# ---------------------------------------------------------------------------
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)        usage; exit 0 ;;
            --version)        echo "rhel-security-audit v1.0.0"; exit 0 ;;
            -f|--format)      FORMAT="$2"; shift 2 ;;
            -m|--module)      MODULE_FILTER="$2"; shift 2 ;;
            -p|--profile)     PROFILE_FILE="$2"; shift 2 ;;
            -o|--outdir)      REPORTS_DIR="$2"; mkdir -p "$REPORTS_DIR"; shift 2 ;;
            --strict)         STRICT=1; shift ;;
            --quiet)          QUIET=1; shift ;;
            --no-color)       AUDIT_COLOR="never"; shift ;;
            --baseline)       SAVE_BASELINE=1; shift ;;
            --diff)           DIFF_BASELINE="$2"; shift 2 ;;
            --list-modules)   list_modules; exit 0 ;;
            *) log_error "Unknown option: $1"; usage; exit 2 ;;
        esac
    done
}

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------
check_dependencies() {
    local missing=0
    for c in bash awk sed stat find sysctl hostname uname; do
        if ! cmd_exists "$c"; then
            log_warn "Missing command: $c"
            missing=1
        fi
    done
    return $missing
}

# ---------------------------------------------------------------------------
# Module discovery
# ---------------------------------------------------------------------------
discover_modules() {
    local f n name fn
    for f in "$MODULES_DIR"/*.sh; do
        [[ -f "$f" ]] || continue
        n="$(basename "$f" .sh)"
        echo "$n"
    done | sort
}

list_modules() {
    log_info "Available modules:"
    local n
    for n in $(discover_modules); do
        local title=""
        # Attempt to read MODULE_TITLE from the file
        title="$(awk -F= '/^MODULE_TITLE=/{gsub(/"/,"",$2);print $2;exit}' "$MODULES_DIR/${n}.sh" 2>/dev/null)"
        printf '  %s\t%s\n' "$n" "${title:-<untitled>}"
    done
}

# ---------------------------------------------------------------------------
# Run a single module
# ---------------------------------------------------------------------------
run_module() {
    local num="$1"
    local file="$MODULES_DIR/${num}.sh"
    if [[ ! -f "$file" ]]; then
        log_warn "Module file not found: $file"
        return 1
    fi
    log_info "Running module: $num"
    # shellcheck disable=SC1090
    . "$file"
    # Call the module entry function if defined: module_<id_with_underscores>_run
    local fn_name
    fn_name="module_${num//[.-]/_}_run"
    if declare -F "$fn_name" >/dev/null 2>&1; then
        "$fn_name" || true
    else
        log_warn "No entry function $fn_name in $file"
    fi
}

# ---------------------------------------------------------------------------
# Determine which modules to run
# ---------------------------------------------------------------------------
select_modules() {
    # Read available modules into a bash array (newline-separated)
    local -a all_arr=()
    local _line
    while IFS= read -r _line; do
        [[ -n "$_line" ]] && all_arr+=("$_line")
    done < <(discover_modules)

    # Load profile if present
    if [[ -f "$PROFILE_FILE" ]]; then
        # shellcheck disable=SC1090
        . "$PROFILE_FILE" 2>/dev/null || true
    fi

    # Parse a comma-separated filter into an array (handles "1,03,5")
    _parse_csv() {
        local input="$1"
        local IFS=','
        local x
        for x in $input; do
            printf '%s\n' "$x"
        done
    }

    # Match a single requested token against available module names.
    # Accepts: "01" (matches "01-users"), "1" (→ "01-users"), "03-ssh" (exact).
    _match_module() {
        local want="$1"
        local pad prefix
        for pad in "${all_arr[@]}"; do
            # exact match
            [[ "$pad" == "$want" ]] && { echo "$pad"; return; }
            # numeric prefix: "01" matches "01-users"; "1" → "01-users" via "01-"
            if [[ "$want" =~ ^[0-9]+$ ]]; then
                prefix="$(printf '%02d-' "$(( 10#$want ))")"
                [[ "$pad" == "${prefix}"* ]] && { echo "$pad"; return; }
            fi
            # zero-padded form: "004" → "004-…" (rare)
            if [[ "$pad" == "0${want}-"* ]]; then
                echo "$pad"; return
            fi
        done
    }

    # Explicit filter wins
    if [[ -n "$MODULE_FILTER" ]]; then
        local m
        while IFS= read -r m; do
            _match_module "$m"
        done < <(_parse_csv "$MODULE_FILTER") | sort -u
    elif [[ -n "$ENABLED_MODULES" ]]; then
        local m
        while IFS= read -r m; do
            _match_module "$m"
        done < <(_parse_csv "$ENABLED_MODULES") | sort -u
    else
        printf '%s\n' "${all_arr[@]}"
    fi
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
print_banner() {
    cat <<BANNER
${C_CYAN}${C_BOLD}
===================================================
        RHEL Security Audit Framework
===================================================
${C_RESET}
${C_GRAY}Read-only configuration assessment
CIS Benchmark · DISA STIG · Red Hat guidance
${C_RESET}
BANNER
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    parse_args "$@"

    # Re-evaluate color after flag parsing
    [[ "${AUDIT_COLOR:-auto}" == "never" ]] && {
        C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""
        C_BLUE=""; C_MAGENTA=""; C_CYAN=""; C_GRAY=""
    }

    print_banner

    # Root check (warn, don't hard-fail — many checks still informative)
    if ! require_root; then
        log_warn "Not running as root. Some checks (sshd -T, /etc/shadow, auditctl) will SKIP."
        log_warn "Re-run with sudo for full coverage."
    fi

    # Detect distro
    distro_detect
    log_info "Detected: $(distro_banner)"

    # Dependencies
    if ! check_dependencies; then
        log_warn "Some optional commands are missing; relevant modules will SKIP."
    fi

    log_info "Output directory: $REPORTS_DIR"
    log_info "Format: $FORMAT"
    echo ""

    # Select and run modules
    local selected
    selected="$(select_modules)"
    local count=0
    local m
    for m in $selected; do
        run_module "$m"
        count=$((count + 1))
    done

    if [[ $count -eq 0 ]]; then
        log_error "No modules were run. Check --module filter or config/profile.conf"
        exit 2
    fi
    log_info "Completed $count modules, ${#FINDINGS[@]} findings recorded."

    # Generate reports
    local ts host_base
    ts="$(date -u +%Y%m%d-%H%M%S)"
    host_base="audit-$(hostname_get | tr ' /' '__')-${ts}"

    if [[ "$FORMAT" == "text" || "$FORMAT" == "both" ]]; then
        local txt_file="$REPORTS_DIR/${host_base}.txt"
        render_text > "$txt_file"
        log_info "Text report:  $txt_file"
        [[ "$QUIET" -eq 0 ]] && {
            echo ""
            render_text
        }
    fi

    if [[ "$FORMAT" == "html" || "$FORMAT" == "both" ]]; then
        local html_file="$REPORTS_DIR/${host_base}.html"
        render_html > "$html_file"
        log_info "HTML report:  $html_file"
    fi

    # JSON dump (always, for baseline support)
    local json_file="$OUTPUT_DIR/${host_base}.json"
    dump_json > "$json_file"
    log_info "JSON findings: $json_file"

    # Save baseline if requested
    if [[ $SAVE_BASELINE -eq 1 ]]; then
        local bl="$BASELINES_DIR/${host_base}.json"
        cp "$json_file" "$bl"
        log_info "Baseline saved: $bl"
    fi

    # Diff against baseline if requested
    if [[ -n "$DIFF_BASELINE" ]]; then
        log_info "Comparing against baseline: $DIFF_BASELINE"
        if diff_baselines "$DIFF_BASELINE" "$json_file"; then
            log_info "No drift detected."
        else
            log_warn "Configuration drift detected (see diff above)."
        fi
    fi

    # Summary
    local score f
    score="$(compute_score)"
    f="$(count_fail)"
    echo ""
    log_info "Overall security posture score: ${score}/100  (PASS=$(count_pass) WARN=$(count_warn) FAIL=$f)"

    # Exit code
    if [[ $STRICT -eq 1 && $f -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

main "$@"
