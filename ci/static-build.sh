#!/usr/bin/env bash
# The static x86-64 Linux program: build it, hold it to what a release says of it, and pack it.
#
# ci/static-build.py says what is held. The push gate and the release workflow run this one
# script, so a release packs what every push has built.
#
#   ci/static-build.sh                        build, check, and pack into the target directory
#   ci/static-build.sh --release TAG --out DIR
#                                             the same for the version TAG names, with the
#                                             archive, its digest and the release's notes in DIR
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$root/ci/static-build.py" "$@"
