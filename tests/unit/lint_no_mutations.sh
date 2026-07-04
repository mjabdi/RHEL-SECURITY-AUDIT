#!/usr/bin/env bash
# tests/unit/lint_no_mutations.sh - Verify modules are read-only
#
# Scans all *.sh files for commands that would mutate the system under audit.
# To avoid false positives on recommendation strings (e.g. "run: userdel -r x"),
# double-quoted and single-quoted substrings are stripped before matching.
#
# Returns non-zero if any forbidden pattern is found in executable context.

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
fail=0
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

# Files to scan: all lib/ and modules/ scripts.
FILES=()
while IFS= read -r fpath; do
    FILES+=("$fpath")
done < <(find "$ROOT/lib" "$ROOT/modules" -name '*.sh' | sort)

forbidden_patterns=(
    'systemctl[[:space:]]+(start|enable|stop|restart|mask)'
    'service[[:space:]]+[A-Za-z0-9_-]+[[:space:]]+(start|stop|restart)'
    'chmod[[:space:]]+[0-7]+[[:space:]]+/(etc|usr|bin|sbin|boot|var|root)'
    'chown[[:space:]]+[^[:space:]]+[[:space:]]+/(etc|usr|bin|sbin|boot|var|root)'
    'useradd[[:space:]]'
    'usermod[[:space:]]'
    'userdel[[:space:]]'
    'groupadd[[:space:]]'
    'groupdel[[:space:]]'
    '(dnf|yum|apt|apt-get)[[:space:]]+(install|remove|purge|upgrade)'
    'rpm[[:space:]]+-(e|i)'
    'dpkg[[:space:]]+-r'
    'mount[[:space:]]+-o'
    '[[:space:]]umount[[:space:]]'
    'mkfs'
    'fdisk'
    'parted'
    'dd[[:space:]]+if='
    '>[[:space:]]*/(etc|usr|bin|sbin|boot|var)'
    'tee[[:space:]]+/(etc|usr|bin|sbin|boot|var)'
    'install[[:space:]]+-m'
)

for f in "${FILES[@]}"; do
    # Build a stripped copy: remove full-line comments, then drop quoted substrings.
    # Preserve line numbers (no line deletion).
    sed -e 's/#.*$//' \
        -e 's/"[^"]*"//g' \
        -e "s/'[^']*'//g" \
        "$f" > "$TMP"

    for pat in "${forbidden_patterns[@]}"; do
        matches="$(grep -nE "$pat" "$TMP" 2>/dev/null)"
        if [[ -n "$matches" ]]; then
            echo "FORBIDDEN ($pat) in $(basename "$f"):"
            # Re-print original lines for context
            while IFS=: read -r ln _; do
                [[ -z "$ln" ]] && continue
                echo "  line $ln: $(sed -n "${ln}p" "$f")"
            done <<<"$matches"
            fail=1
        fi
    done
done

if [[ $fail -eq 0 ]]; then
    echo "OK: No executable mutation commands found in lib/ or modules/."
else
    echo "FAIL: Mutation commands detected in executable context (modules must be read-only)."
fi
exit $fail
