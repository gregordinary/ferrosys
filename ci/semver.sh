#!/usr/bin/env bash
# Hold the version each crate states to the API change it carries since the last release.
#
# The public-API snapshot makes a change to the surface deliberate, and a blessed diff says
# that the surface moved, not how far. This compares each library crate with the same crate
# at the newest release tag and fails where the change is a breaking one and the version
# beside it is a compatible one. Below 1.0 the minor version is the breaking axis, so a
# breaking change passes once the minor version has moved past the tag's.
#
# It reads what a snapshot line leaves out as well: a public type that stops being `Send`
# or `Sync` breaks a caller with every signature as it was.
#
#   ci/semver.sh    compare the workspace with the newest release tag
#
# The baseline is the newest tag of the form `vX.Y.Z` this checkout holds. A runner's
# checkout is one commit deep and holds no tag, so there the newest one is asked of
# `origin` and fetched alone. `cargo semver-checks` builds the tagged tree in a clone of its
# own under the target directory, with the toolchain this tree pins.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

release='^v[0-9]+\.[0-9]+\.[0-9]+$'

newest() { grep -E "$release" | sort -V | tail -1; }

baseline="$(git tag --list 'v*' | newest || true)"
if [ -z "$baseline" ]; then
    baseline="$(git ls-remote --tags --refs origin 'v*' | sed 's|.*refs/tags/||' | newest || true)"
    if [ -z "$baseline" ]; then
        echo "::error::no release tag here or on origin to compare the API with" >&2
        exit 1
    fi
    git fetch --quiet --depth 1 origin "refs/tags/$baseline:refs/tags/$baseline"
fi

echo "comparing the workspace with $baseline"
cargo semver-checks --workspace --all-features --baseline-rev "$baseline"
