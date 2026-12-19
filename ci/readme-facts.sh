#!/usr/bin/env bash
# The READMEs state what the tree measures.
#
# What it holds, and how, is in ci/readme-facts.py.
#
#   ci/readme-facts.sh            check
#   ci/readme-facts.sh --write    rewrite the README's generated table from the tree
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/ci/readme-facts.py" "$@"
