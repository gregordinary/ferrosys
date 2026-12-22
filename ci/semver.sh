#!/usr/bin/env bash
# Hold the version each crate states to the API change it carries since its last release.
#
# The public-API snapshot makes a change to the surface deliberate, and a blessed diff says
# that the surface moved, not how far. This compares each library crate with the same crate
# at its last release and fails where the change is a breaking one and the version beside it
# is a compatible one. Below 1.0 the minor version is the breaking axis, so a breaking change
# passes once the minor version has moved past the release's.
#
# It reads what a snapshot line leaves out as well: a public type that stops being `Send`
# or `Sync` breaks a caller with every signature as it was.
#
# A crate that states a version of its own, where the others take the workspace's, is
# published when that version moves and not otherwise, with a workspace release or on its own.
# Each time it is published, the tree it was published from is tagged `<crate>-vX.Y.Z`, so its
# last release is whichever of its newest such tag and the newest workspace release tag holds
# it at the higher version. Such a crate is held to two more rules:
#
# - where any of its files differs from its last release, its version is past the one it
#   stated there. A change under the version already published would reach no registry, and a
#   `ferrosys` requiring that version would build against the published code;
# - a tag of its own names a tree where it states the version the tag names.
#
#   ci/semver.sh    compare each crate with its last release
#
# A workspace release tag is of the form `vX.Y.Z`. A runner's checkout is one commit deep and
# holds no tag, so there the tags are asked of `origin` and each one used is fetched alone.
# `cargo semver-checks` builds each tagged tree in a clone of its own under the target
# directory, with the toolchain this tree pins, once for every release a crate is compared
# with.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

semver='[0-9]+\.[0-9]+\.[0-9]+'
release="^v$semver\$"

# Every tag this checkout holds, or origin's, where this checkout holds no release tag.
tags="$(git tag --list)"
remote=0
if ! grep -qE "$release" <<<"$tags"; then
    remote=1
    tags="$(git ls-remote --tags --refs origin | sed 's|.*refs/tags/||')"
fi

# The newest of the tags matching `pattern`, fetched where origin alone holds it; empty where
# none matches, and a failure where the fetch fails. Each fetch runs with git's automatic
# maintenance off: that runs on in the background and rewrites `.git/shallow`, and a second
# fetch reading the file at that moment stops with "shallow file has changed since we read it".
newest() {
    local tag
    tag="$(grep -E "$1" <<<"$tags" | sort -V | tail -1 || true)"
    if [ -n "$tag" ] && [ "$remote" = 1 ] && ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        git -c maintenance.auto=false fetch --quiet --depth 1 origin \
            "refs/tags/$tag:refs/tags/$tag" || return 1
    fi
    echo "$tag"
}

workspace="$(newest "$release")"
if [ -z "$workspace" ]; then
    echo "::error::no release tag here or on origin to compare the API with" >&2
    exit 1
fi

# A field of a manifest's `[package]` table, empty where the table does not state it.
field() { sed -n '/^\[package\]/,/^\[/p' | sed -nE "s/^$1 *= *\"([^\"]+)\".*/\\1/p"; }

# The version a crate's manifest gave it at `rev`: its own, or the workspace's; empty where
# `rev` does not hold the crate.
version_at() {
    local rev="$1" manifest="$2" own
    git cat-file -e "$rev:$manifest" 2>/dev/null || return 0
    own="$(git show "$rev:$manifest" | field version)"
    if [ -n "$own" ]; then
        echo "$own"
    else
        git show "$rev:Cargo.toml" | sed -n '/^\[workspace\.package\]/,/^\[/p' \
            | sed -nE 's/^version *= *"([^"]+)".*/\1/p'
    fi
}

# The higher of two versions.
higher() { printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1; }

# A manifest without its `[package]` table's version line, stated or taken from the workspace.
unversioned() { awk '/^\[/ { package = ($0 == "[package]") } !(package && /^version(\.workspace)? *=/)'; }

# Whether `crate` differs from `rev` in anything a release publishes. The version line is not
# such a difference: a manifest stating the version the workspace gave it at `rev` publishes
# the same package, since `cargo package` writes a taken version out in full.
changed() {
    local rev="$1" crate="$2" manifest="$2/Cargo.toml"
    if ! git diff --quiet "$rev" -- "$crate" ":(exclude)$manifest"; then
        return 0
    fi
    [ "$(git show "$rev:$manifest" | unversioned)" != "$(unversioned < "$manifest")" ]
}

status=0
# Each crate compared with a release other than the workspace's, as `package rev` lines.
elsewhere=""
for manifest in crates/*/Cargo.toml; do
    own="$(field version < "$manifest")"
    [ -n "$own" ] || continue
    crate="$(dirname "$manifest")"
    package="$(field name < "$manifest")"

    # Its last release: its own newest tag where that holds it at a version no lower than the
    # workspace release does, and the workspace release otherwise.
    last="$workspace"
    then="$(version_at "$workspace" "$manifest")"
    tag="$(newest "^$package-v$semver\$")"
    if [ -n "$tag" ]; then
        tagged="$(version_at "$tag" "$manifest")"
        if [ "$tagged" != "${tag#"$package"-v}" ]; then
            echo "::error::$tag names a tree where $crate states ${tagged:-no version}:" \
                "a crate's tag names the version it states there" >&2
            status=1
            continue
        fi
        if [ -z "$then" ] || [ "$(higher "$then" "$tagged")" = "$tagged" ]; then
            last="$tag"
            then="$tagged"
            elsewhere+="$package $tag"$'\n'
        fi
    fi
    # A crate no release holds has not been published, and any version starts it.
    [ -n "$then" ] || continue

    echo "comparing $package $own with $last, where it is $then"
    changed "$last" "$crate" || continue
    if [ "$own" = "$then" ] || [ "$(higher "$then" "$own")" != "$own" ]; then
        echo "::error::$crate differs from $last and states $own, where it stated $then there:" \
            "a crate with a version of its own moves it past the released one with its first change" >&2
        status=1
    fi
done
[ "$status" = 0 ] || exit "$status"

# The API, once for every release a crate is compared with: the workspace's for every crate
# not compared with one of its own tags.
excluded=()
while read -r package tag; do
    [ -n "$package" ] || continue
    excluded+=(--exclude "$package")
    echo "comparing the API of $package with $tag"
    cargo semver-checks --package "$package" --all-features --baseline-rev "$tag"
done <<<"$elsewhere"
echo "comparing the API of the workspace with $workspace"
cargo semver-checks --workspace "${excluded[@]}" --all-features --baseline-rev "$workspace"
