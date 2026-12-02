#!/usr/bin/env bash
# The guide asks a reader to depend on the version the crate is, and a comment that states
# the version states this one.
#
# A `0.x` requirement resolves only within its minor, so `ferrosys = "0.4"` in the guide is
# a reader pinned to a release the crate has moved off the moment the minor changes. The
# two move together and nothing else makes them: the guide is prose, and prose does not
# fail to compile. A doc comment that spells out what a constant built from the version
# holds is prose of the same kind.
#
#   ci/book-version.sh    check every dependency line in the guide, and every place a
#                         source spells the crate's name and version, against Cargo.toml
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

full="$(sed -n 's/^version *= *"\([0-9]*\.[0-9]*\.[0-9]*\)".*/\1/p' "$root/Cargo.toml" | head -1)"
want="${full%.*}"
if [ -z "$want" ]; then
    echo "no version in Cargo.toml to hold the guide to" >&2
    exit 1
fi

wrong=0
lines=0
while IFS=: read -r file line text; do
    lines=$((lines + 1))
    case "$text" in
        *"\"$want\""*) ;;
        *)
            printf '  %s:%s asks for a version the crate is not (%s)\n' \
                "${file#"$root/"}" "$line" "$want" >&2
            printf '      %s\n' "$text" >&2
            wrong=1
            ;;
    esac
done < <(grep -rn 'ferrosys *= *\("[0-9]\|{ *version\)' "$root/book/src" || true)

# A guide with no dependency line is a guide this checked nothing in. It has several, so
# none found means the pattern above and the guide have parted.
if [ "$lines" = 0 ]; then
    echo "the guide holds no dependency line for this to check" >&2
    exit 1
fi

# The name and version as a formatter writes them into a volume, `ferrosys (1.2.3)`,
# wherever a source or a page spells them out.
spelled=0
while IFS=: read -r file line text; do
    spelled=$((spelled + 1))
    case "$text" in
        *"ferrosys ($full)"*) ;;
        *)
            printf '  %s:%s states a version the crate is not (%s)\n' \
                "${file#"$root/"}" "$line" "$full" >&2
            printf '      %s\n' "$text" >&2
            wrong=1
            ;;
    esac
done < <(grep -rnE 'ferrosys \([0-9]+\.[0-9]+\.[0-9]+\)' \
            "$root/crates" "$root/book/src" "$root/README.md" \
            --include='*.rs' --include='*.md' --exclude-dir=target || true)

if [ "$wrong" != 0 ]; then
    echo >&2
    echo "The tree names a version the crate is not. They move at once." >&2
    exit 1
fi
echo "the guide asks for $want in $lines places, and $spelled spell out $full"
