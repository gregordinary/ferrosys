#!/usr/bin/env bash
# Every fuzz target builds, and reads every seed it starts from.
#
# A target is compiled by nothing else here, so an API change would leave one that does not
# build until the day somebody fuzzes. And one that builds may still fail its own assertions
# on an input it is meant to accept, which is a run that stops at its first seed. Linked as an
# ordinary program, a libFuzzer target reads each file it is named once and ends, so this
# runs the targets and needs no nightly toolchain. It looks for nothing new: that is what a
# fuzzing run is for, and fuzz/README.md says how to make one.
#
#   ci/fuzz-targets.sh    build every target and run it over its seeds
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/crates/ferrosys/fuzz"

# The package is its own workspace, so its output goes in a directory of its own.
out="${CARGO_TARGET_DIR:-$root/target}/fuzz"
cargo build -q --all-targets --target-dir "$out"

# A workflow log shows a line that opens this way as an annotation on the run.
mark="${GITHUB_ACTIONS:+::error::}"

# What a failing input would be written to, and each target's report.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The limits the runs in fuzz/README.md take, and a minute an input.
limits=(-malloc_limit_mb=2048 -rss_limit_mb=8192 -timeout=60 "-artifact_prefix=$work/")

shopt -s nullglob
targets=0
for source in fuzz_targets/*.rs; do
    target="$(basename "$source" .rs)"
    # The dispatch target reads every family's images and has none of its own.
    case "$target" in
        image_dispatch) seeds=(seeds/*/*.img) ;;
        *) seeds=("seeds/$target"/*) ;;
    esac
    if [ "${#seeds[@]}" = 0 ]; then
        echo "${mark}the fuzz target $target has no seed" >&2
        exit 1
    fi
    if ! "$out/debug/$target" "${limits[@]}" "${seeds[@]}" >"$work/log" 2>&1; then
        tail -40 "$work/log" >&2
        echo "${mark}the fuzz target $target fails on a seed" >&2
        exit 1
    fi
    read="$(grep -c '^Executed ' "$work/log" || true)"
    if [ "$read" != "${#seeds[@]}" ]; then
        echo "${mark}the fuzz target $target read $read of its ${#seeds[@]} seeds" >&2
        exit 1
    fi
    echo "$target: $read seeds"
    targets=$((targets + 1))
done
# A package that lists a target no file here holds, or the reverse, is caught by the build
# and by the run. This says how many there were.
echo "$targets fuzz targets built and run over their seeds"
