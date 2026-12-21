#!/usr/bin/env bash
# The archive seed still parses, and its generator still reproduces it.
#
# An archive the parser refuses seeds a fuzzer that never frames a member, and a tar header
# carries a checksum over its own bytes, so a mutation almost never recovers one. Formatting
# from the seed exercises the parse and the entry conversion both, and the generator is held
# to producing the seed byte for byte.
#
#   ci/fuzz-archive-seed.sh    format from every archive seed, and regenerate the first
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build -q -p ferrosys-cli
tool="${CARGO_TARGET_DIR:-target}/debug/ferrosys"
mark="${GITHUB_ACTIONS:+::error::}"

# A scratch directory of its own, removed however this ends.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for seed in crates/ferrosys/fuzz/seeds/archive_parse/*.tar; do
    "$tool" format --force --size 32M --from-tar "$seed" \
        --uuid f0e17055-0000-4000-8000-000000000000 --time 1700000000 \
        "$work/archive-seed.img" >/dev/null \
        || { echo "${mark}seed $seed does not parse" >&2; exit 1; }
done

python3 crates/ferrosys/fuzz/make-archive-seed.py "$work/regenerated.tar" >/dev/null
cmp "$work/regenerated.tar" crates/ferrosys/fuzz/seeds/archive_parse/rootfs-pax.tar \
    || { echo "${mark}make-archive-seed.py does not reproduce the seed" >&2; exit 1; }
