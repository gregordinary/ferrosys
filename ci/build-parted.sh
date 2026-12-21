#!/usr/bin/env bash
# Build the pinned GNU parted the Apple partition map gates run against.
#
# `parted` writes an Apple partition map into a plain file, the driver descriptor record in
# block 0 and a map entry for each partition, the map's own included, and reads one back in its
# machine-readable form: every partition's number, start, end, size and name, in bytes. That
# makes it the second implementation of the third table this crate locates, the one that lays
# out a map the locator then has to read, and the one whose own reading the locator's answer is
# compared with.
#
# Pinned for the same reason every oracle here is: what it writes and what it reports have to
# mean the same thing next month. The build is idempotent, so CI caches the prefix and rebuilds
# only when the pin changes.
#
# Usage: build-parted.sh [PREFIX]
#   PREFIX defaults to $FERROSYS_PARTED_PREFIX, else ~/.cache/ferrosys/parted/<ver>.
# On success the tool is in $PREFIX/sbin; prepend that to PATH before the tests.
set -euo pipefail

VERSION="3.8"
TARBALL_SHA256="a2b7811f47b0ddb1f7b1d0aa456f7c1270da70708ce231c2fe054c7199eafa63"
URL="https://ftp.gnu.org/gnu/parted/parted-${VERSION}.tar.xz"

# Every tool a gate runs, so a cache is trusted only when all of them are present at the
# pinned version.
TOOLS=(parted)

# The query flags resolve the install prefix and the three values that *are* the pin, then
# exit. They exist so another build derives the pin from this script rather than restating it:
# a second copy of the version or the checksum is a second pin, and two pins drift.
case "${1:-}" in
    --print-prefix)
        echo "${FERROSYS_PARTED_PREFIX:-$HOME/.cache/ferrosys/parted/$VERSION}"
        exit 0
        ;;
    --print-version) echo "$VERSION"; exit 0 ;;
    --print-sha256)  echo "$TARBALL_SHA256"; exit 0 ;;
    --print-url)     echo "$URL"; exit 0 ;;
esac

PREFIX="${1:-${FERROSYS_PARTED_PREFIX:-$HOME/.cache/ferrosys/parted/$VERSION}}"

# Caching fast path: the install is complete only when *every* tool reports the pinned
# version. A cancelled build that installed only some tools is not trusted.
complete=1
for t in "${TOOLS[@]}"; do
    if ! { [ -x "$PREFIX/sbin/$t" ] \
           && "$PREFIX/sbin/$t" --version 2>&1 | grep -qxF "$t (GNU parted) $VERSION"; }; then
        complete=0
        break
    fi
done
if [ "$complete" = 1 ]; then
    echo "parted $VERSION already present at $PREFIX"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

echo "Fetching parted $VERSION"
curl -fsSL -o src.tar.xz "$URL"
echo "$TARBALL_SHA256  src.tar.xz" | sha256sum -c -

tar -xJf src.tar.xz
cd "parted-$VERSION"

# The library is static, so the installed `parted` carries its own copy of the partition-table
# code and a cached prefix runs wherever it is restored. It links the host's libuuid and
# libblkid, whose headers the workflow installs for the other oracle builds as well. The other
# three switches leave out device-mapper, readline and translations, each of which would make
# the build depend on what else the host has installed; a gate runs `parted` over plain files
# in script mode, which needs none of them.
./configure \
    --prefix="$PREFIX" \
    --disable-shared \
    --disable-device-mapper \
    --without-readline \
    --disable-nls >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null

echo "Installed to $PREFIX/sbin:"
for t in "${TOOLS[@]}"; do
    printf '  %s\n' "$("$PREFIX/sbin/$t" --version 2>&1 | head -1)"
done
