#!/usr/bin/env bats
# tests/unit/test_scoring.bats - Unit tests for lib/scoring.sh

load "$(dirname "$BATS_TEST_FILENAME")/../../lib/common.sh"
load "$(dirname "$BATS_TEST_FILENAME")/../../lib/scoring.sh"

@test "emit_pass records a PASS finding" {
    FINDINGS=()
    emit_pass "test-mod" "passes cleanly" "" "" "ref" "MEDIUM"
    [ "${#FINDINGS[@]}" -eq 1 ]
    [[ "${FINDINGS[0]}" == "test-mod|MEDIUM|PASS|passes cleanly|||ref" ]]
}

@test "emit_fail records a FAIL finding" {
    FINDINGS=()
    emit_fail "m" "broken" "current" "fix it" "ref" "HIGH"
    [ "${#FINDINGS[@]}" -eq 1 ]
    [[ "${FINDINGS[0]}" == *"|FAIL|"* ]]
}

@test "compute_score is 100 when all PASS" {
    FINDINGS=()
    MODULE_ORDER=(); MODULE_SEEN=()
    MODULE_COUNTS=(); MODULE_EARNED=(); MODULE_TOTAL=()
    emit_pass "m" "p1" "" "" "" "MEDIUM"
    emit_pass "m" "p2" "" "" "" "HIGH"
    [ "$(compute_score)" -eq 100 ]
}

@test "compute_score is 0 when all FAIL" {
    FINDINGS=()
    MODULE_ORDER=(); MODULE_SEEN=()
    MODULE_COUNTS=(); MODULE_EARNED=(); MODULE_TOTAL=()
    emit_fail "m" "f1" "" "" "" "MEDIUM"
    [ "$(compute_score)" -eq 0 ]
}

@test "WARN earns half weight" {
    FINDINGS=()
    MODULE_ORDER=(); MODULE_SEEN=()
    MODULE_COUNTS=(); MODULE_EARNED=(); MODULE_TOTAL=()
    # one MEDIUM (weight 4) PASS = 4 earned, one MEDIUM WARN = 2 earned => 6/8 = 75
    emit_pass "m" "p" "" "" "" "MEDIUM"
    emit_warn "m" "w" "" "" "" "MEDIUM"
    [ "$(compute_score)" -eq 75 ]
}

@test "count_pass/warn/fail aggregate correctly" {
    FINDINGS=()
    MODULE_ORDER=(); MODULE_SEEN=()
    MODULE_COUNTS=(); MODULE_EARNED=(); MODULE_TOTAL=()
    emit_pass "m" "p" "" "" "" "MEDIUM"
    emit_warn "m" "w" "" "" "" "MEDIUM"
    emit_fail "m" "f" "" "" "" "MEDIUM"
    [ "$(count_pass)" -eq 1 ]
    [ "$(count_warn)" -eq 1 ]
    [ "$(count_fail)" -eq 1 ]
}
