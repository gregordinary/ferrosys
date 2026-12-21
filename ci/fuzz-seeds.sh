#!/usr/bin/env bash
# Every image in the fuzz corpus is still an image the tool reads.
#
# A seed that no longer opens is a seed that fuzzes nothing, and the corpus is the one part
# of the fuzzing setup with no compiler to catch its drift. `inspect` reads every family and
# exits 0, or 4 for an image that reads and is unsound, and both are a described image.
# Any other status, an operational failure, a usage error or a panic, is a seed that does
# not read.
#
# The partition target's seeds are whole disks, which hold no filesystem of their own. Each is
# read by `detect`, which exits 8 for a disk and names what it holds: every claim it lists is a
# partition table.
#
# Every filesystem seed is also opened and walked in process by `tests/seam.rs`, which needs no
# command and knows no family, and every disk seed is held by `tests/partition.rs` to the bytes
# the pinned table tools write for its row.
#
#   ci/fuzz-seeds.sh    build the tool and read every image seed with it
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build -q -p ferrosys-cli
tool="${CARGO_TARGET_DIR:-target}/debug/ferrosys"

# A workflow log shows a line that opens this way as an annotation on the run.
mark="${GITHUB_ACTIONS:+::error::}"

count=0
for seed in crates/ferrosys/fuzz/seeds/*/*.img; do
    if [[ $seed == */partition_locate/* ]]; then
        status=0
        json="$("$tool" detect --json "$seed" 2>/dev/null)" || status=$?
        # Each claim's family, once each: a disk's claims are tables alone. The document's own
        # `claims` is the first array in it, and each partition under `table` has claims of its
        # own after it.
        claims="$(printf '%s' "$json" | sed -n 's/^[^[]*"claims":\[\([^]]*\)\].*/\1/p' \
            | grep -o '"family":"[a-z0-9]*"' | sort -u)"
        if [ "$status" != 8 ] || [ "$claims" != '"family":"partitioned"' ]; then
            echo "${mark}seed $seed is not a disk detect names a table of (exit $status)" >&2
            exit 1
        fi
        count=$((count + 1))
        continue
    fi
    # `inspect` exits 4 on an image that reads and is unsound, which this accepts. The
    # status is taken through `|| status=$?` because a bare call that returned 4 would end
    # the script under `set -e` before the `case` could accept it.
    status=0
    "$tool" inspect "$seed" >/dev/null 2>&1 || status=$?
    case $status in
        0|4) count=$((count + 1)) ;;
        *) echo "${mark}seed $seed is not a readable image (exit $status)" >&2; exit 1 ;;
    esac
done

# A glob that matched nothing leaves its own pattern as the one word of the loop, which
# `inspect` fails on. A corpus that moved is caught there, and this says how many it read.
echo "$count image seeds read"
