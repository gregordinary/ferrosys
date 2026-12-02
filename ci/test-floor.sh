#!/usr/bin/env bash
# Run a test tier and hold it to its floor as well as to its exit status.
#
# A tier that starts, selects nothing, and exits zero prints as a pass. An exit status says
# the tests that ran were fine. A floor says tests ran. `ci/test-floors.txt` records one for
# each tier, by key, and says how the numbers are kept.
#
# The count is of tests that ran. A gate that runs only when asked returns at its first line
# everywhere else, and a test that returns is reported as one that passed, so each such
# return adds a line to the file this names in `FERROSYS_NOT_RUN_LOG`, the test's name and
# the reason, and those tests are taken off the count and listed.
#
# The floor is held from both sides. A tier that runs fewer tests than its floor fails, which
# is the tier that lost its tests. A floor more than a twentieth under what its tier runs
# fails too, which is the floor that stopped being one: a number that far below the count
# passes a run that lost a whole target's tests.
#
#   ci/test-floor.sh <key> <command...>    run the command, count its tests, hold the floor
#   ci/test-floor.sh --count               count the tests in a log on standard input
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Every summary line a run printed, counting what passed and what failed and leaving out
# what a filter left out: the question is how many tests the tier executed.
count() { awk '/^test result:/ { n += $4 + $6 } END { print n + 0 }'; }

if [ "${1:-}" = "--count" ]; then
    count
    exit 0
fi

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

log="$(mktemp)"
not_run="$(mktemp)"
trap 'rm -f "$log" "$not_run"' EXIT

FERROSYS_NOT_RUN_LOG="$not_run" "$@" 2>&1 | tee "$log"
status="${PIPESTATUS[0]}"
if [ "$status" != 0 ]; then
    exit "$status"
fi

# One test, one line off the count, however many reasons it gave: a test probing for three
# tools that are all absent says so three times.
returned="$(cut -f1 "$not_run" | sort -u | wc -l)"
if [ "$returned" != 0 ]; then
    echo "test floor: $returned tests returned without asserting, and are not counted:"
    sort -u "$not_run" | sed 's/^/    /'
fi
ran="$(( $(count < "$log") - returned ))"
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
echo "test floor: \"$key\" ran $ran tests, floor $floor"
