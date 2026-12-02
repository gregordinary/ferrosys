#!/usr/bin/env bash
# The dependency graph, judged against deny.toml: known advisories, the licenses the crate's
# own grant depends on, and where each crate came from.
#
# Two invocations, because the fuzz package declares its own `[workspace]` and a check
# rooted here never reaches its graph. Both read the one `deny.toml`.
#
# `--allow license-exception-not-encountered`: that one config serves two graphs that do
# not carry the same crates, so the fuzz package's license exception is unmatched in this
# workspace and this workspace's allowances are unmatched there. An entry the other graph
# needs is an entry in use.
#
# The advisory database is fetched at check time, so this needs the network: the whole
# value of the check is that it knows something today that it did not know at the last
# push.
#
#   ci/deny.sh    check this workspace's graph, then the fuzz package's
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo deny check --allow license-exception-not-encountered
cargo deny --manifest-path crates/ferrosys/fuzz/Cargo.toml --config deny.toml \
    check --allow license-exception-not-encountered
