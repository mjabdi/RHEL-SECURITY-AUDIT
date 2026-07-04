#!/usr/bin/env bats
# tests/unit/test_common.bats - Unit tests for lib/common.sh helpers

load "$(dirname "$BATS_TEST_FILENAME")/../../lib/common.sh"

@test "cmd_exists returns 0 for a known command" {
    cmd_exists ls
}

@test "cmd_exists returns 1 for a fake command" {
    ! cmd_exists definitely_not_a_command_xyz
}

@test "trim strips surrounding whitespace" {
    [ "$(trim '   hello world   ')" == "hello world" ]
    [ "$(trim $'\t\ttabs\t')" == "tabs" ]
}

@test "html_escape escapes <>&\"'" {
    local out
    out="$(html_escape '<a href="x">')"'</b>'"'"'test'"
    [[ "$out" == *"&lt;"* ]]
    [[ "$out" == *"&gt;"* ]]
    [[ "$out" == *"&amp;"* ]]
}

@test "num_eq compares integers" {
    num_eq 5 5 && ! num_eq 5 6
}

@test "join_by joins with delimiter" {
    [ "$(join_by ',' a b c)" == "a,b,c" ]
    [ "$(join_by '|' single)" == "single" ]
}

@test "hostname_get returns non-empty" {
    [[ -n "$(hostname_get)" ]]
}

@test "kernel_get returns non-empty" {
    [[ -n "$(kernel_get)" ]]
}
