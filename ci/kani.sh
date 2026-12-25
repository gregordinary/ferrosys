#!/usr/bin/env bash
# The proofs: run each one, or hold the list of them to the tree.
#
# The list is ci/kani.txt, which says what a proof is and what its numbers mean, and the runner
# is ci/kani.py.
#
#   ci/kani.sh                run every proof; needs Kani, a few minutes and 6 GiB a proof
#   ci/kani.sh NAME           run the proofs whose path contains NAME
#   ci/kani.sh --inventory    check the list against the tree, with no solver
#
# FERROSYS_KANI_JOBS is how many proofs run at once, two unless it says otherwise.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/ci/kani.py" "$@"
