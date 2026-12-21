#!/usr/bin/env bash
# Run a test tier and hold it to its floor as well as to its exit status.
#
# A tier that starts, selects nothing, and exits zero prints as a pass. An exit status says
# the tests that ran were fine. A floor says tests ran. `ci/test-floors.txt` records one for
# each tier, by key, and says how the numbers are kept.
#
# The count is of tests that ran. A gate that runs only when asked returns at its first line
# everywhere else, and a test that returns is reported as one that passed, so each such
# return adds a line to the file this names in `FERROSYS_NOT_RUN_LOG`: the target the test is
# in, its name, whether the run asked for it, and the reason. Those tests are taken off the
# count and listed, and a line that names no target fails the run, since its test cannot be
# taken off one.
#
# The floor is held from both sides. A tier that runs fewer tests than its floor fails, which
# is the tier that lost its tests. A floor more than a twentieth under what its tier runs
# fails too, which is the floor that stopped being one: a number that far below the count
# passes a run that lost a whole target's tests.
#
# A tier that runs the integration tests is held target by target as well. Most of those
# targets hold fewer tests than the twentieth a floor allows, so one could vanish inside it.
# What a target holds is read from its own file, so there is no number to keep: each
# `crates/*/tests/*.rs` must have run nineteen twentieths of the tests written in it that the
# run asked for. A test that returned is not one that ran, and a gate the run did not ask for
# is not one the target holds. The tiers that run those targets are named in `TARGET_TIERS`,
# and each must print a line for every target: a log whose lines this does not read holds no
# target, and fails. Any other tier that prints one fails too, until it is named there.
#
# A target whose file holds no `#[test]` is a program of its own (`harness = false` in its
# crate's manifest): it prints no summary, and the tier's exit status is its verdict. It is
# held to having run, which cargo's line naming it says. A target whose file holds tests and
# that printed no summary ran none of them, and fails.
#
# Before it holds a run, the script holds that reading to cases of its own, so a hole in it
# fails here rather than passing the run that falls through it.
#
#   ci/test-floor.sh <key> <command...>    run the command, count its tests, hold the floor
#   ci/test-floor.sh --count               count the tests in a log on standard input
#   ci/test-floor.sh --targets [<records>] hold each integration target in a log on standard
#                                          input to the tests its file holds, less the ones
#                                          the file <records> lists as returned
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The tiers that run every integration target, by key.
TARGET_TIERS=(workspace relatime)

# Every summary line a run printed, counting what passed and what failed and leaving out
# what a filter left out: the question is how many tests the tier executed.
count() { awk '/^test result:/ { n += $4 + $6 } END { print n + 0 }'; }

# Each integration target a run printed, as `<file>|<tests it ran>`, or as `<file>|-` where its
# output ended without a summary. Cargo names the target on the line before its output, and
# the next target, a unit-test or a doctest binary, or the end of the log ends it. A run told
# to color its output (`CARGO_TERM_COLOR=always`, as the workflow sets) wraps the word in
# terminal escapes, which are taken off before a line is read.
targets() {
    awk -v esc="$(printf '\033')" '
        function end_target() { if (target != "") print target "|-"; target = "" }
        { gsub(esc "\\[[0-9;]*m", "") }
        $1 == "Running" { end_target(); target = ($2 ~ /^tests\//) ? $2 : ""; next }
        $1 == "Doc-tests" { end_target(); next }
        target != "" && /^test result:/ { print target "|" $4 + $6; target = "" }
        END { end_target() }
    '
}

# The tests the records in the file named returned, one a line as `<target>\t<test>\t<asked>`,
# each once however many reasons it gave: a test probing for three tools that are all absent
# says so three times. A record that names no target, no test, or no answer to whether the
# run asked for it fails.
returned() {
    awk -F'\t' '
        NF < 4 || $1 == "" || $2 == "" || ($3 != "asked" && $3 != "not asked") {
            print "test floor: a returned test this cannot hold to a target: " $0 > "/dev/stderr"
            bad = 1
            next
        }
        { print $1 "\t" $2 "\t" $3 }
        END { exit bad }
    ' "$1" | sort -u
}

# Hold the targets a run printed, read from standard input, to the files under <tree> they
# come from, less the tests <returned> lists for each.
hold_targets() {
    local tree="$1" returned="$2" ran file name crate written found gone unasked held least
    local status=0
    ran="$(targets)"
    for file in "$tree"/crates/*/tests/*.rs; do
        name="tests/${file##*/}"
        crate="${file##*/}"
        crate="${crate%.rs}"
        crate="${crate//-/_}"
        written="$(grep -cE '^[[:space:]]*#\[test\]' "$file")"
        found="$(awk -F'|' -v n="$name" '$1 == n { print $2 }' <<< "$ran")"
        gone="$(awk -F'\t' -v c="$crate" '$1 == c' <<< "$returned" | grep -c .)"
        unasked="$(awk -F'\t' -v c="$crate" '$1 == c && $3 == "not asked"' <<< "$returned" |
            grep -c .)"
        # What the target holds in this run: the tests written in it that the run asked for.
        # Nineteen twentieths of it, rounded up: at least one, so a target of one test is
        # still a target.
        held=$(( written - unasked ))
        least=$(( (held * 19 + 19) / 20 ))
        case "$found" in
            "") echo "test floor: ${file#"$tree"/} did not run" >&2; status=1 ;;
            -)  if [ "$written" -gt 0 ]; then
                    echo "test floor: ${file#"$tree"/} holds $written tests and printed no" \
                         "summary of them" >&2
                    status=1
                fi ;;
            *[!0-9]*) echo "test floor: more than one target is named $name" >&2; status=1 ;;
            *)  if [ $(( found - gone )) -lt "$least" ]; then
                    echo "test floor: ${file#"$tree"/} ran $(( found - gone )) of the" \
                         "$held tests it holds" >&2
                    status=1
                fi ;;
        esac
    done
    return "$status"
}

# The cases the reading above is held to: a tree of two targets, and for each case a log, the
# records, and whether the targets hold.
selfcheck() {
    local tree failures=0
    tree="$(mktemp -d)" || return 1
    mkdir -p "$tree/crates/c/tests"
    printf '#[test]\nfn one() {}\n\n#[test]\nfn two() {}\n' > "$tree/crates/c/tests/pair.rs"
    printf '#[test]\nfn one() {}\n' > "$tree/crates/c/tests/single.rs"
    printf 'fn main() {\n    println!("ok");\n}\n' > "$tree/crates/c/tests/program.rs"

    # A log of the targets named, each `<file>=<tests it ran>`, or `<file>` alone for one that
    # prints no summary.
    log_of() {
        local target
        for target in "$@"; do
            printf '     Running %s (target/x)\n' "${target%%=*}"
            if [[ "$target" == *=* ]]; then
                printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured\n' \
                    "${target#*=}"
            else
                printf 'ok\n'
            fi
        done
    }
    # The same log as cargo colors it.
    colored_log_of() {
        local target
        for target in "$@"; do
            printf '\033[1m\033[92m     Running\033[0m %s (target/x)\n' "${target%%=*}"
            if [[ "$target" == *=* ]]; then
                printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured\n' \
                    "${target#*=}"
            else
                printf 'ok\n'
            fi
        done
    }
    # <what> <holds: yes or no> <records> <log>
    expect() {
        local records held=no
        printf '%b' "$3" > "$tree/records"
        if records="$(returned "$tree/records" 2>/dev/null)" &&
            hold_targets "$tree" "$records" <<< "$4" 2>/dev/null; then
            held=yes
        fi
        if [ "$held" != "$2" ]; then
            echo "test floor: the reading does not hold to its case: $1" >&2
            failures=$(( failures + 1 ))
        fi
    }
    local whole unit
    whole="$(log_of tests/pair.rs=2 tests/program.rs tests/single.rs=1)"
    unit="$(printf '     Running unittests src/lib.rs (target/x)\ntest result: ok. 3 passed;')"
    expect "every target ran every test" yes "" "$whole"
    expect "a log cargo colored" yes "" \
        "$(colored_log_of tests/pair.rs=2 tests/program.rs tests/single.rs=1)"
    expect "a colored log missing a target" no "" "$(colored_log_of tests/pair.rs=2)"
    expect "a program target that ends the log" yes "" \
        "$(log_of tests/pair.rs=2 tests/single.rs=1 tests/program.rs)"
    expect "a program target a doctest binary ends" yes "" \
        "$(log_of tests/pair.rs=2 tests/single.rs=1 tests/program.rs;
           printf '   Doc-tests c\ntest result: ok. 1 passed;\n')"
    expect "a program target that did not run" no "" \
        "$(log_of tests/pair.rs=2 tests/single.rs=1)"
    expect "a target of tests that printed no summary" no "" \
        "$(log_of tests/pair.rs tests/program.rs tests/single.rs=1)"
    expect "a unit test returned" yes 'c\tm::t\tasked\twhy\n' "$whole"
    expect "a target whose tests all returned" no \
        'pair\tone\tasked\twhy\npair\ttwo\tasked\twhy\n' "$whole"
    expect "a target whose gates the run did not ask for" yes \
        'pair\tone\tnot asked\twhy\npair\ttwo\tnot asked\twhy\n' "$whole"
    expect "a returned test that names no target" no 'one\twhy\n' "$whole"
    expect "a target that did not run" no "" "$(log_of tests/pair.rs=2)"
    expect "target lines this does not read" no "" \
        "$(log_of crates/c/tests/pair.rs=2 crates/c/tests/program.rs \
            crates/c/tests/single.rs=1)"
    expect "no target lines at all" no "" "$unit"
    rm -rf "$tree"
    [ "$failures" = 0 ]
}

case "${1:-}" in
    --count) count; exit 0 ;;
    --targets)
        selfcheck || exit 1
        records="$(returned "${2:-/dev/null}")" || exit 1
        hold_targets "$root" "$records"
        exit $? ;;
esac

key="${1:?usage: ci/test-floor.sh <key> <command...>}"
shift
[ "$#" -gt 0 ] || { echo "usage: ci/test-floor.sh <key> <command...>" >&2; exit 2; }

# One key, one number. A key written twice would give two numbers, and a comparison
# against two numbers is an error a shell reads as "not below the floor".
floor="$(awk -F'|' -v k="$key" '
    /^[^#]/ && $1 == k { value = $2 + 0; found++ }
    END {
        if (found > 1) { exit 2 }
        if (!found) { exit 1 }
        print value
    }
' "$root/ci/test-floors.txt")"
case $? in
    0) ;;
    2) echo "more than one floor recorded for \"$key\" in ci/test-floors.txt" >&2; exit 1 ;;
    *) echo "no floor recorded for \"$key\" in ci/test-floors.txt" >&2; exit 1 ;;
esac

selfcheck || exit 1

log="$(mktemp)"
not_run="$(mktemp)"
trap 'rm -f "$log" "$not_run"' EXIT

FERROSYS_NOT_RUN_LOG="$not_run" "$@" 2>&1 | tee "$log"
status="${PIPESTATUS[0]}"
if [ "$status" != 0 ]; then
    exit "$status"
fi

records="$(returned "$not_run")" || exit 1
gone="$(grep -c . <<< "$records")"
if [ "$gone" != 0 ]; then
    echo "test floor: $gone tests returned without asserting, and are not counted:"
    sort -u "$not_run" | sed 's/^/    /'
fi
ran="$(( $(count < "$log") - gone ))"
if [ "$ran" -lt "$floor" ]; then
    echo "test floor: \"$key\" ran $ran tests, and its floor is $floor" >&2
    exit 1
fi
# The lowest floor this count allows: nineteen twentieths of it, rounded down.
least=$(( ran * 19 / 20 ))
if [ "$floor" -lt "$least" ]; then
    echo "test floor: \"$key\" ran $ran tests over a floor of $floor;" \
         "raise the floor in ci/test-floors.txt to at least $least" >&2
    exit 1
fi
if [[ " ${TARGET_TIERS[*]} " == *" $key "* ]]; then
    hold_targets "$root" "$records" < "$log" || exit 1
elif [ -n "$(targets < "$log")" ]; then
    echo "test floor: \"$key\" runs integration targets; name it in TARGET_TIERS," \
         "in ci/test-floor.sh, so each one is held" >&2
    exit 1
fi
echo "test floor: \"$key\" ran $ran tests, floor $floor"
