#!/usr/bin/env bash
# An archive the tar of macOS makes of a tree builds an image of each family.
#
# ci/macos-archive.py says what is held. It runs on a Mac, where `tar` is the program the
# guide's section on building from a Mac is about.
#
#   ci/macos-archive.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/ci/macos-archive.py" "$@"
