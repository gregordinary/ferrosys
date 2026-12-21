#!/usr/bin/env bash
# Build the pinned util-linux `sfdisk` the partition-table gates run against.
#
# `sfdisk` writes a GPT or an MBR, extended partitions and their logical ones included, from a
# script into a plain file, and reads one back as JSON: every partition's start, size, type,
# unique GUID, name and attributes. That makes it the second implementation of the two tables
# a disk image most often carries, the one that lays out a table this crate then has to locate,
# and the one whose own reading the locator's answer is compared with.
#
# Pinned for the same reason every oracle here is: what it writes and what it reports have to
# mean the same thing next month. The build is idempotent, so CI caches the prefix and rebuilds
# only when the pin changes.
#
# Usage: build-util-linux.sh [PREFIX]
#   PREFIX defaults to $FERROSYS_UTIL_LINUX_PREFIX, else ~/.cache/ferrosys/util-linux/<ver>.
# On success the tool is in $PREFIX/sbin; prepend that to PATH before the tests.
set -euo pipefail

VERSION="2.42.4"
# The checksum kernel.org's signed `sha256sums.asc` lists for this tarball.
TARBALL_SHA256="fbd62a100ab7bb8746ba0661255c3c48185b1e9021507c624da01fbc696330ec"
URL="https://www.kernel.org/pub/linux/utils/util-linux/v${VERSION%.*}/util-linux-${VERSION}.tar.xz"

# Every tool a gate runs, so a cache is trusted only when all of them are present at the
# pinned version.
TOOLS=(sfdisk)

# The query flags resolve the install prefix and the three values that *are* the pin, then
# exit. They exist so another build derives the pin from this script rather than restating it:
# a second copy of the version or the checksum is a second pin, and two pins drift.
case "${1:-}" in
    --print-prefix)
        echo "${FERROSYS_UTIL_LINUX_PREFIX:-$HOME/.cache/ferrosys/util-linux/$VERSION}"
        exit 0
        ;;
    --print-version) echo "$VERSION"; exit 0 ;;
    --print-sha256)  echo "$TARBALL_SHA256"; exit 0 ;;
    --print-url)     echo "$URL"; exit 0 ;;
esac

PREFIX="${1:-${FERROSYS_UTIL_LINUX_PREFIX:-$HOME/.cache/ferrosys/util-linux/$VERSION}}"

# Caching fast path: the install is complete only when *every* tool reports the pinned
# version. A cancelled build that installed only some tools is not trusted.
complete=1
for t in "${TOOLS[@]}"; do
    if ! { [ -x "$PREFIX/sbin/$t" ] \
           && "$PREFIX/sbin/$t" --version 2>&1 | grep -qF "$t from util-linux $VERSION"; }; then
        complete=0
        break
    fi
done
if [ "$complete" = 1 ]; then
    echo "util-linux $VERSION already present at $PREFIX"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

echo "Fetching util-linux $VERSION"
curl -fsSL -o src.tar.xz "$URL"
echo "$TARBALL_SHA256  src.tar.xz" | sha256sum -c -

tar -xJf src.tar.xz
cd "util-linux-$VERSION"

# Every program off, then the one switch that turns on the partitioning programs, and the four
# libraries `sfdisk` is built from. The libraries are static, so the installed `sfdisk` carries
# its own copy of the partition-table code and a cached prefix runs wherever it is restored.
#
# `fdisks` is one switch for `fdisk`, `sfdisk` and `cfdisk` together, and `cfdisk` is a curses
# program, so the build links the host's ncursesw for it. No gate runs `cfdisk`. The remaining
# switches leave out what would make the build depend on what else the host has installed:
# translations, generated manual pages, completions, Python, systemd, udev, readline, libmagic
# and libeconf.
./configure \
    --prefix="$PREFIX" \
    --disable-all-programs \
    --enable-fdisks \
    --enable-libfdisk \
    --enable-libsmartcols \
    --enable-libuuid \
    --enable-libblkid \
    --disable-shared \
    --disable-nls \
    --disable-asciidoc \
    --disable-poman \
    --disable-bash-completion \
    --disable-liblastlog2 \
    --without-python \
    --without-systemd \
    --without-udev \
    --without-readline \
    --without-libmagic \
    --without-econf >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null

echo "Installed to $PREFIX/sbin:"
for t in "${TOOLS[@]}"; do
    printf '  %s\n' "$("$PREFIX/sbin/$t" --version 2>&1 | head -1)"
done
