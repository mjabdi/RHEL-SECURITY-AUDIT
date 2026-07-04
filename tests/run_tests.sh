#!/usr/bin/env bash
# tests/run_tests.sh - Run all unit + lint tests for the framework
#
# Requirements: bats (for unit tests), shellcheck. Missing bats is non-fatal
# (we print a notice) but shellcheck is required.

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail=0

echo "=========================================="
echo " RHEL Security Audit - Test Suite"
echo "=========================================="

# --- shellcheck ---
if command -v shellcheck >/dev/null 2>&1; then
    echo ""
    echo "[1/3] shellcheck (all .sh)"
    "$ROOT/../../shellcheck" --version >/dev/null 2>&1 || true
    shellcheck "$ROOT/audit.sh" "$ROOT"/lib/*.sh "$ROOT"/modules/*.sh \
        && echo "  PASS shellcheck" || { echo "  FAIL shellcheck"; fail=1; }
else
    echo "[1/3] shellcheck: NOT installed (skipped)"
fi

# --- lint_no_mutations ---
echo ""
echo "[2/3] read-only lint"
bash "$ROOT/unit/lint_no_mutations.sh" \
    && echo "  PASS lint" || { echo "  FAIL lint"; fail=1; }

# --- bats unit tests ---
echo ""
echo "[3/3] bats unit tests"
if command -v bats >/dev/null 2>&1; then
    bats "$ROOT/unit"/*.bats && echo "  PASS bats" || { echo "  FAIL bats"; fail=1; }
else
    echo "  bats not installed (skipped). Install: npm i -g bats"
fi

echo ""
if [[ $fail -eq 0 ]]; then
    echo "All tests passed."
else
    echo "Some tests failed."
fi
exit $fail
