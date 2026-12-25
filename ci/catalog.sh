#!/usr/bin/env bash
# The catalog of format rules: fail when a row names a source, a symbol or a test that is not
# there, or claims more than it shows.
#
# The rows are ci/catalog/<family>.json, the documents and tools they rest on are
# ci/catalog/sources.json, and the checker is ci/catalog.py.
#
#   ci/catalog.sh                    check every row
#   ci/catalog.sh --list             print the rows, and how many hold each status
#   ci/catalog.sh --documents DIR    also hold each document in DIR to its digest and each
#                                    clause to a heading of it
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/ci/catalog.py" "$@"
