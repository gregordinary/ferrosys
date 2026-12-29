#!/usr/bin/env bash
# Run every gate CI runs, before pushing.
#
# CI is the authority and it lives on a machine this one is not: a different filesystem,
# a different set of installed targets, and warnings promoted to errors across the whole
# build. A gate that is easy to run by hand is a gate that gets run by hand differently —
# with one flag missing, or one job forgotten — and the forgotten ones are exactly the
# ones that fail after a tag is cut.
#
#   ci/preflight.sh                run every gate; one that could not run is a failure
#   ci/preflight.sh --allow-skips  report what could not run and keep going
#   ci/preflight.sh --list         print the gates and what each one mirrors
#   ci/preflight.sh --parity       register every gate without running it, and hold the
#                                  workflow to what was registered
#
# A gate that cannot run is a failure rather than a quiet pass, for the reason the test
# suite's own `available()` asserts rather than returning: a skipped gate has verified
# nothing, and a run that says so is worth more than one that looks green.
#
# Two things here are not in the workflow. The host-policy run covers the part of the gap
# that mirroring commands cannot close — a filesystem that records access times, which
# this machine may not have and the runner does. The workflow-parity check pins the mirror
# itself: a `run:` step added to CI that nothing here covers is a failure, and so is a step
# whose command is not the one its gate runs, the same way a `pub` item added to the crate
# is a failure against the API snapshot.

set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root" || exit 1

# What the workflow pins. The toolchains and the two downloaded tools are spelled out here,
# because they are inputs to this run, and the parity check below holds them to the
# workflow. Each oracle's release is read from the script that builds it, which is where the
# workflow reads it from too.
NIGHTLY="nightly-2026-07-09"
MSRV="1.88.0"
CARGO_DENY="0.22.2"
CARGO_SEMVER_CHECKS="0.52.0"
MDBOOK="0.5.4"
E2FSPROGS="$(bash "$root/ci/build-e2fsprogs.sh" --print-version)"
DOSFSTOOLS="$(bash "$root/ci/build-dosfstools.sh" --print-version)"
MTOOLS="$(bash "$root/ci/build-mtools.sh" --print-version)"
EXFATPROGS="$(bash "$root/ci/build-exfatprogs.sh" --print-version)"
RELAN_EXFAT="$(bash "$root/ci/build-exfat-populate.sh" --print-version)"
BTRFS_PROGS="$(bash "$root/ci/build-btrfs-progs.sh" --print-version)"
UTIL_LINUX="$(bash "$root/ci/build-util-linux.sh" --print-version)"
PARTED="$(bash "$root/ci/build-parted.sh" --print-version)"
CODEC_REFERENCE="$(bash "$root/ci/build-codec-reference.sh" --print-version)"

# The five targets the cross job builds, each with the flags that job passes it.
CROSS_TARGETS=(
    "x86_64-apple-darwin|--all-targets"
    "x86_64-pc-windows-msvc|"
    "i686-unknown-linux-gnu|--all-targets"
    "riscv64gc-unknown-linux-gnu|--all-targets"
    "wasm32-unknown-unknown|"
)

# The gate the host-policy run cannot judge. Mounting a filesystem needs a user namespace,
# and inside one this process is root — so GNU tar attempts a `chown` it cannot make. It is
# covered by the ordinary test gate, which runs unprivileged.
#
# Keep this list as short as the reason for each entry is real. A test skipped here is a
# test the only privileged run never sees, and the privileged path is exactly where the
# attribute and ownership gates have something to say.
NAMESPACE_ARTIFACTS=(
    "gnu_tar_reads_the_archive_we_write"
)

# A target directory of its own: these gates build with warnings promoted to errors, a
# different fingerprint from an ordinary `cargo build`, and sharing a directory with one
# would leave each rebuilding what the other just built.
export CARGO_TARGET_DIR="$root/target/preflight"
# Every other variable is given to the gate whose workflow step has it and to no other: one
# exported here would reach every gate, and the parity check could not say which steps the
# workflow gives it to.
unset FERROSYS_API_NIGHTLY FERROSYS_REQUIRE_HOST_TOOLS

allow_skips=0
list_only=0
plan_only=0
for arg in "$@"; do
    case "$arg" in
        --allow-skips) allow_skips=1 ;;
        --list) list_only=1 ;;
        --parity) plan_only=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

passed=() ; failed=() ; skipped=()

# What this run registered: every gate with the command it runs and the environment it
# runs it under, and every pin it asserts. The parity check reads it against the workflow,
# so what is compared is what ran here and what a list beside it says ran.
registry="$(mktemp)"
trap 'rm -f "$registry"' EXIT

# Register a gate's command, with the variables that decide what a compiler accepts as they
# stand when the gate runs. Any other variable a gate runs under is in its command, behind
# `env`. Words are separated by the unit separator, so an argument holding a space is still
# one argument to whoever reads it.
register() {
    local label="$1"; shift
    local name env=()
    for name in RUSTFLAGS RUSTDOCFLAGS; do
        [ -n "${!name+set}" ] && env+=("$name=${!name}")
    done
    local IFS=$'\x1f'
    printf 'gate\t%s\t%s\t%s\n' "$label" "${env[*]-}" "$*" >> "$registry"
}

# Register text a workflow step's script must contain: a release the workflow asserts in
# words of its own, held to the one this run asserts.
needle() { printf 'needle\t%s\t%s\n' "$1" "$2" >> "$registry"; }

# Run one gate and report it. Output is discarded on success and shown on failure, where
# the tail of it is what a reader needs. A test tier's count is the one line kept: it is
# run through ci/test-floor.sh, which ends on how many tests ran.
gate() {
    local label="$1"; shift
    register "$label" "$@"
    printf '  %-44s ' "$label"
    if [ "$plan_only" = 1 ]; then
        printf 'registered\n'
        return
    fi
    local log; log="$(mktemp)"
    if "$@" >"$log" 2>&1; then
        local ran
        ran="$(sed -n 's/^test floor: .* ran \([0-9]*\) tests, floor .*/\1/p' "$log" | tail -1)"
        printf 'ok%s\n' "${ran:+  ($ran tests)}"
        passed+=("$label")
    else
        printf 'FAILED\n'
        failed+=("$label")
        sed 's/^/      | /' "$log" | tail -40
    fi
    rm -f "$log"
}

# Record a gate that could not run, and why. Never silent: the reason is the point. The
# command it would have run follows the reason, and is registered as a gate's is: a gate
# this machine cannot run is still a command the workflow is held to.
skip() {
    local label="$1" why="$2"; shift 2
    if [ "$#" -gt 0 ]; then
        register "$label" "$@"
    else
        printf 'skip\t%s\n' "$label" >> "$registry"
    fi
    printf '  %-44s SKIPPED  (%s)\n' "$label" "$why"
    skipped+=("$label — $why")
}

have() { command -v "$1" >/dev/null 2>&1; }

# The foreign implementations the suite treats as ground truth, and how each says which
# version it is. There is no flag the five upstreams agree on — `e2fsprogs` answers `-V`,
# only `fatlabel` has `--version` among the dosfstools three, `mkfs.fat` ends its help
# with its banner, `fsck.fat` prints one only once it starts a check and so is pointed
# at a device it fails on, and every mtools name is one binary answering alike. Each
# entry is `name|marker|args`, where the marker is what the banner must contain.
#
# exfatprogs is the suite whose marker names no tool: every binary in it prints the same
# `exfatprogs version : ...` line, so the entries differ only in which name is run. That
# is still the check worth making — a partial install is a partial install, and each name
# a gate calls has to be there.
#
# `exfat-populate` and `codec-reference` are the two binaries this project compiles rather
# than installs, and what each reports is the releases it was linked against: relan/exfat's,
# which decides what the volumes the first fills look like, and lzfse's and libzbitmap's,
# which decide what the second decodes.
#
# btrfs-progs names the tool ahead of the suite everywhere but in the multiplexer, which
# is the suite. Its banner *ends* at the version, so the marker carries the line break
# after it — upstream ships point releases beside their parents, and a bare `v7.3` is a
# prefix of `v7.3.1`. And its corruptor is the one entry here whose
# marker is not a version at all: `btrfs-corrupt-block` prints none anywhere, so what this
# establishes is that the name runs and is the right program, and what holds it to the pin
# is the directory it resolves to — which the tier asserts against the baseline's.
#
# `sfdisk` and `parted` are the partition-table oracles, one for GPT and MBR and one for the
# Apple partition map, and each names its suite beside its own name. `parted`'s first line ends
# at the version and more lines follow it, so its marker carries the line break, as btrfs-progs'
# does. `sfdisk` prints its one line, which the capture ends at.
BTRFS_MARK="btrfs-progs v$BTRFS_PROGS"$'\n'
PARTED_MARK="parted (GNU parted) $PARTED"$'\n'
HOST_TOOLS=(
    "e2fsck|e2fsck $E2FSPROGS |-V"
    "mke2fs|mke2fs $E2FSPROGS |-V"
    "dumpe2fs|dumpe2fs $E2FSPROGS |-V"
    "resize2fs|resize2fs $E2FSPROGS |-V"
    "debugfs|debugfs $E2FSPROGS |-V"
    "mkfs.fat|mkfs.fat $DOSFSTOOLS (|--help"
    "fsck.fat|fsck.fat $DOSFSTOOLS (|-n /dev/null"
    "fatlabel|fatlabel $DOSFSTOOLS (|--version"
    "mcopy|mcopy (GNU mtools) $MTOOLS|--version"
    "mdir|mdir (GNU mtools) $MTOOLS|--version"
    "minfo|minfo (GNU mtools) $MTOOLS|--version"
    "mtype|mtype (GNU mtools) $MTOOLS|--version"
    "mkfs.exfat|exfatprogs version : $EXFATPROGS (|-V"
    "fsck.exfat|exfatprogs version : $EXFATPROGS (|-V"
    "tune.exfat|exfatprogs version : $EXFATPROGS (|-V"
    "dump.exfat|exfatprogs version : $EXFATPROGS (|-V"
    "exfatlabel|exfatprogs version : $EXFATPROGS (|-V"
    "exfat-populate|exfat-populate (relan/exfat) $RELAN_EXFAT|--version"
    "codec-reference|codec-reference ($CODEC_REFERENCE)|--version"
    "mkfs.btrfs|mkfs.btrfs, part of $BTRFS_MARK|--version"
    "btrfs|$BTRFS_MARK|--version"
    "btrfstune|btrfstune, part of $BTRFS_MARK|--version"
    "btrfs-image|btrfs-image, part of $BTRFS_MARK|--version"
    "btrfs-corrupt-block|usage: btrfs-corrupt-block|--help"
    "sfdisk|sfdisk from util-linux $UTIL_LINUX|--version"
    "parted|$PARTED_MARK|--version"
)

# Why the host-tool suite cannot run, or nothing and success when it can. The suite
# itself asserts rather than skips under FERROSYS_REQUIRE_HOST_TOOLS, which the gates here
# and the workflow's step both set, so running it
# without one of these does not report a gap — it reports a failure that reads like a
# broken gate. This is what turns that into the honest answer.
missing_host_tool() {
    local entry name marker args banner
    for entry in "${HOST_TOOLS[@]}"; do
        name="${entry%%|*}"
        marker="${entry#*|}" ; marker="${marker%%|*}"
        args="${entry##*|}"
        if ! have "$name"; then
            echo "$name not on PATH"
            return 1
        fi
        # Captured rather than piped into `grep`, because `pipefail` is on and two of
        # these probes exit non-zero by design: the pipeline's status would be the
        # tool's, not the match's, and every such tool would read as a mismatch.
        # Unquoted on purpose: `fsck.fat`'s probe is two arguments.
        # shellcheck disable=SC2086
        banner="$("$name" $args 2>&1 || true)"
        case "$banner" in
            *"$marker"*) ;;
            *) echo "the $name on PATH does not report the version the gates pin"
               return 1 ;;
        esac
    done
    # Both halves of the `attr` package. The archive round-trip gate reads an extended
    # attribute back with `getfattr`, and the btrfs tier puts one on a source tree with
    # `setfattr` before asking the baseline to carry it into an image.
    local attr
    for attr in getfattr setfattr; do
        if ! have "$attr"; then
            echo "$attr not on PATH — install attr"
            return 1
        fi
    done
    # The APFS gate's oracle is a corpus rather than a tool, and so is the Apple partition
    # map gate's: macOS's containers and partitioned disks and its readings of them, unpacked
    # by the script that pins them. A cache from another release is not this corpus.
    local corpus pinned
    corpus="$(bash "$root/ci/fetch-macos-corpus.sh" --print-prefix)"
    pinned="$(bash "$root/ci/fetch-macos-corpus.sh" --print-sha256)"
    if [ "$(cat "$corpus/.complete" 2>/dev/null)" != "$pinned" ]; then
        echo "the macOS corpus is not at $corpus — run ci/fetch-macos-corpus.sh"
        return 1
    fi
    return 0
}

# Every step in the workflow, and how this script covers it. A step named there and
# absent here, or named here and gone from there, fails: the mirror rots silently
# otherwise, which is the failure this script exists to prevent. `release.yml` is held whole,
# since it runs on a tag alone and what it makes is downloaded. The docs workflow publishes a
# site and gates no push.
#
# The mirror is checked in both directions, and by command. A workflow step must be
# accounted for by a gate this run *registered*, because a list entry outlives the gate it
# names, and the command that step runs must be the command the gate registered, because
# a name outlives the command under it. ci/workflow-parity.py holds the table and says
# what else it compares.
parity() {
    # The pins the workflow states in words of its own, each beside the step that states it.
    {
        printf 'env\tFERROSYS_API_NIGHTLY\t%s\n' "$NIGHTLY"
        printf 'env\tCARGO_DENY_VERSION\t%s\n' "$CARGO_DENY"
        printf 'env\tCARGO_SEMVER_CHECKS_VERSION\t%s\n' "$CARGO_SEMVER_CHECKS"
        printf 'env\tMDBOOK_VERSION\t%s\n' "$MDBOOK"
    } >> "$registry"
    needle "Install MSRV toolchain" "rustup toolchain install $MSRV "
    needle "Build e2fsprogs, put it on PATH, pin its config, assert the version" \
        "\$t $E2FSPROGS "
    local step="Build dosfstools and mtools, put them on PATH, assert the versions"
    needle "$step" "mkfs.fat $DOSFSTOOLS ("
    needle "$step" "fsck.fat $DOSFSTOOLS ("
    needle "$step" "fatlabel $DOSFSTOOLS ("
    needle "$step" "(GNU mtools) $MTOOLS\""
    needle "Build exfatprogs, put it on PATH, assert the version" \
        "exfatprogs version : $EXFATPROGS ("
    needle "Build the exFAT populator, put it on PATH, assert the version" \
        "exfat-populate (relan/exfat) $RELAN_EXFAT\""
    step="Build btrfs-progs, put it on PATH, assert the version"
    needle "$step" ", part of btrfs-progs v$BTRFS_PROGS\")"
    needle "$step" "*\"btrfs-progs v$BTRFS_PROGS\")"
    needle "Build util-linux, put it on PATH, assert the version" \
        "\"sfdisk from util-linux $UTIL_LINUX\")"
    needle "Build parted, put it on PATH, assert the version" \
        "\"parted (GNU parted) $PARTED\")"
    python3 "$root/ci/workflow-parity.py" "$root/.github/workflows/ci.yml" \
        "$root/.github/workflows/release.yml" "$registry"
}

# The gap mirroring commands cannot close. A host that records access times moves a
# directory's the moment it is read, and a freshly written tree has its access time equal
# to its modification time — exactly the case `relatime` updates on. A machine mounted
# `noatime` therefore passes gates a runner fails, with nothing about the commands
# differing. So the suite runs again over a filesystem that keeps them.
host_policy_run() {
    local skips=()
    local name
    for name in "${NAMESPACE_ARTIFACTS[@]}"; do
        skips+=(--skip "$name")
    done
    PREFLIGHT_ROOT="$root" PREFLIGHT_TARGET="$CARGO_TARGET_DIR" \
    unshare -Urm --propagation private sh -c '
        set -e
        mkdir -p /tmp/preflight-atime
        mount -t tmpfs -o relatime,size=8G tmpfs /tmp/preflight-atime
        cd "$PREFLIGHT_ROOT"
        export TMPDIR=/tmp/preflight-atime
        export CARGO_TARGET_DIR="$PREFLIGHT_TARGET"
        exec "$@"
    ' _ env FERROSYS_REQUIRE_HOST_TOOLS=1 ci/test-floor.sh relatime \
        cargo test --workspace --all-features --profile ci --no-fail-fast -- "${skips[@]}"
}

can_unshare() { have unshare && unshare -Urm --propagation private true 2>/dev/null; }

if [ "$list_only" = 1 ]; then
    cat <<EOF
gates preflight runs, mirroring .github/workflows/ci.yml:

  check       fmt, clippy, the library and its tests linted in every configuration the
              library offers, the four consistency gates (one home per concept, no body
              written twice, every page that names a family naming all of them, and the
              guide asking for the version the crate is), the provenance gate, which holds
              every file to naming no other implementation's internals, the catalog of
              format rules, the list of proofs, the workspace suite, the base library
              without the archive source, the library under the default features, the
              library with each family as its only one and btrfs and APFS again with their
              decoders, three fuzz gates, and rustdoc over private items. Every test tier
              is held to its floor in
              ci/test-floors.txt
  deps        cargo-deny $CARGO_DENY over this workspace and the fuzz package: advisories,
              licenses, and sources, against deny.toml
  cross       $(printf '%s, ' "${CROSS_TARGETS[@]%%|*}" | sed 's/, $//')
  static      ci/static-build.sh: the static x86-64 Linux program and the archive a release
              holds, built twice, checked, and run over an image of each family
  public-api  ci/public-api.sh, and ci/minimal-versions.sh, under $NIGHTLY, and
              cargo-semver-checks $CARGO_SEMVER_CHECKS against the newest release tag
  msrv        cargo +$MSRV check --all-targets --all-features
  book        mdbook $MDBOOK build, and the guide's examples against the crate

and two gates the workflow cannot express:

  host policy the suite again over a relatime filesystem, where a host that records
              access times is what the runner is and this machine may not be
  parity      every run: step in ci.yml is accounted for here, by the command it runs or
              by the digest of a script no gate mirrors, and every edit known to switch a
              gate off is one the check reports. release.yml is the one that was read
EOF
    exit 0
fi

echo "preflight — every gate CI runs, plus the two it cannot express"
echo
echo "check"

# Warnings are errors across this job in the workflow, so they are here too — and scoped
# the same way. The MSRV check below is deliberately outside it: a lint that a newer
# compiler added is not a reason to fail a build-compatibility gate.
export RUSTFLAGS="-D warnings"

gate "fmt" cargo fmt --all --check
gate "clippy" cargo clippy --all-targets --all-features -- -D warnings
gate "lib lints clean in every configuration" ci/lint-features.sh
gate "one home per concept" ci/one-home.sh
gate "no body written twice" ci/duplicate-bodies.sh
gate "no file names another implementation's internals" ci/provenance.sh
gate "every format rule in the catalog has its source and test" ci/catalog.sh
gate "every proof is listed" ci/kani.sh --inventory
gate "every page that names a family names all of them" ci/family-coverage.sh
gate "the guide asks for the version the crate is" ci/book-version.sh
gate "the READMEs state what the tree measures" ci/readme-facts.sh

# Every test tier runs through ci/test-floor.sh, here and in the workflow, so a tier that
# selects nothing fails in both places and a floor left far under its count does too.
workspace_suite=(
    env FERROSYS_REQUIRE_HOST_TOOLS=1
    FERROSYS_APFS_CORPUS_DIFFERENTIAL=1 FERROSYS_CODEC_DIFFERENTIAL=1
    ci/test-floor.sh workspace
    cargo test --workspace --all-features --profile ci --no-fail-fast
)
if ! host_tools_reason="$(missing_host_tool)"; then
    skip "test (workspace, host tools)" "$host_tools_reason" "${workspace_suite[@]}"
else
    gate "test (workspace, host tools)" "${workspace_suite[@]}"
fi

gate "base lib without the archive source" ci/test-floor.sh base-lib \
    cargo test -p ferrosys --no-default-features --lib
gate "lib under the default features" ci/test-floor.sh default-lib \
    cargo test -p ferrosys --lib
gate "lib with ext as the only family" ci/test-floor.sh ext-only \
    cargo test -p ferrosys --no-default-features --features ext --lib
gate "lib with FAT as the only family" ci/test-floor.sh fat-only \
    cargo test -p ferrosys --no-default-features --features fat --lib
gate "lib with a family, a source, and a sink, and no ext" ci/test-floor.sh fat-dir \
    cargo test -p ferrosys --no-default-features --features fat,dir --lib
gate "lib with exFAT as the only family" ci/test-floor.sh exfat-only \
    cargo test -p ferrosys --no-default-features --features exfat --lib
gate "lib with btrfs as the only family" ci/test-floor.sh btrfs-only \
    cargo test -p ferrosys --no-default-features --features btrfs --lib
# The same family with the three decoders, which is the only configuration where a
# compressed extent is undone and not declined. Both rows are run: the one above is what
# a build without them refuses, and this is what a build with them reads.
gate "lib with btrfs and every decoder" ci/test-floor.sh btrfs-decoders \
    cargo test -p ferrosys --no-default-features --features btrfs,zlib,lzo,zstd --lib
# APFS alone, and then with the decoders its compressed files are stored with, for the same
# two reasons as the pair above.
gate "lib with APFS as the only family" ci/test-floor.sh apfs-only \
    cargo test -p ferrosys --no-default-features --features apfs --lib
gate "lib with APFS and its decoders" ci/test-floor.sh apfs-decoders \
    cargo test -p ferrosys --no-default-features --features apfs,zlib,lzvn,lzfse,lzbitmap --lib
gate "fuzz targets build and read every seed" ci/fuzz-targets.sh

# The corpus has no compiler to catch its drift, so each of these reads it: every image
# seed through the tool, and the archive seed through a format and through its generator.
gate "fuzz seeds are readable images" ci/fuzz-seeds.sh
gate "fuzz archive seed parses and reproduces" ci/fuzz-archive-seed.sh

gate "rustdoc (--document-private-items)" \
    env RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --document-private-items

unset RUSTFLAGS

echo
echo "dependencies"
# One of three gates here that can fail on a tree that has not changed: the advisory
# database moves on its own, and a graph that was clean at the last push is not thereby clean
# now. The dependency floors resolve what each dependency itself needs against the live
# index, and the version check compares with the newest release tag, which a later release
# moves. All three need the network for that reason.
#
# The version is asserted as the oracles' are. A release of cargo-deny decides which
# advisories it can read, so another release on PATH is another gate under this one's name.
if ! have cargo-deny; then
    skip "advisories, licenses, sources" "cargo-deny not on PATH" ci/deny.sh
elif [ "$(cargo deny --version 2>/dev/null)" != "cargo-deny $CARGO_DENY" ]; then
    skip "advisories, licenses, sources" \
        "the cargo-deny on PATH is not the $CARGO_DENY the workflow pins" ci/deny.sh
else
    gate "advisories, licenses, sources" ci/deny.sh
fi

echo
echo "cross"
for entry in "${CROSS_TARGETS[@]}"; do
    target="${entry%%|*}" ; flags="${entry#*|}"
    # Unquoted on purpose: an empty flags entry must expand to no argument at all.
    # shellcheck disable=SC2206
    cross=(cargo check --workspace --all-features --target "$target" $flags)
    if [ "$plan_only" = 0 ] \
       && ! rustup target list --installed 2>/dev/null | grep -qx "$target" \
       && ! rustup target add "$target" >/dev/null 2>&1; then
        skip "cross: $target" "the target could not be installed" "${cross[@]}"
        continue
    fi
    gate "cross: $target" "${cross[@]}"
done

echo
echo "static program"
# Built from nothing the second time, so this takes a minute or two on any run.
gate "static program" ci/static-build.sh

echo
echo "public API"
public_api=(env FERROSYS_API_NIGHTLY="$NIGHTLY" ci/public-api.sh)
minimal_versions=(env FERROSYS_API_NIGHTLY="$NIGHTLY" ci/minimal-versions.sh)
semver=(env FERROSYS_API_NIGHTLY="$NIGHTLY" ci/semver.sh)
if [ "$plan_only" = 1 ] \
   || rustup toolchain list 2>/dev/null | grep -q "$NIGHTLY" \
   || rustup toolchain install "$NIGHTLY" --profile minimal --no-self-update >/dev/null 2>&1; then
    gate "public API matches its snapshot" "${public_api[@]}"
    gate "every dependency floor builds" "${minimal_versions[@]}"
else
    skip "public API matches its snapshot" "$NIGHTLY could not be installed" \
        "${public_api[@]}"
    skip "every dependency floor builds" "$NIGHTLY could not be installed" \
        "${minimal_versions[@]}"
fi
# The release is asserted as cargo-deny's is: a release of this tool decides which changes
# it can see, so another one on PATH is another gate under this one's name.
if ! have cargo-semver-checks; then
    skip "an API break comes with a breaking version" \
        "cargo-semver-checks not on PATH" "${semver[@]}"
elif [ "$(cargo semver-checks --version 2>/dev/null)" != "cargo-semver-checks $CARGO_SEMVER_CHECKS" ]; then
    skip "an API break comes with a breaking version" \
        "the cargo-semver-checks on PATH is not the $CARGO_SEMVER_CHECKS the workflow pins" \
        "${semver[@]}"
else
    gate "an API break comes with a breaking version" "${semver[@]}"
fi

echo
echo "MSRV"
msrv=(cargo "+$MSRV" check --all-targets --all-features)
if [ "$plan_only" = 1 ] \
   || rustup toolchain list 2>/dev/null | grep -q "^$MSRV" \
   || rustup toolchain install "$MSRV" --profile minimal --no-self-update >/dev/null 2>&1; then
    gate "cargo +$MSRV check" "${msrv[@]}"
else
    skip "cargo +$MSRV check" "$MSRV could not be installed" "${msrv[@]}"
fi

echo
echo "book"
# A deps directory holding more than one build of the crate makes rustdoc refuse the
# guide's `extern crate ferrosys` as ambiguous, so the book links against a directory
# of its own, apart from whatever else this run has left behind.
book_target="$root/target/preflight-book"

# `mdbook test` spawns `rustdoc` from a temporary directory, outside the reach of
# rust-toolchain.toml, so it runs whatever toolchain rustup defaults to here. The
# crate is built with the pinned one, and a default on any other release fails
# every example on "compiled by an incompatible version of rustc". The workflow names
# the channel for the whole job; this names it for the one command that leaves the tree.
book_channel="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"

# Every family the guide has examples for is named here: a family the crate it links
# against does not carry makes its examples fail to compile, and marking them
# uncompiled instead would let them rot.
book_crate=(env CARGO_TARGET_DIR="$book_target" cargo build --features fat,exfat,btrfs,apfs)
book_build=(mdbook build book)
book_test=(env RUSTUP_TOOLCHAIN="$book_channel" mdbook test book -L "$book_target/debug/deps")

# The version is asserted as cargo-deny's is: a release of mdbook decides what a page may
# hold and how an example is compiled.
book_reason=""
if ! have mdbook; then
    book_reason="mdbook not on PATH"
elif [ "$(mdbook --version 2>/dev/null)" != "mdbook v$MDBOOK" ]; then
    book_reason="the mdbook on PATH is not the $MDBOOK the workflow pins"
fi
if [ -n "$book_reason" ]; then
    # One skip for each gate, under the label the gate registers, so a run that accepts the
    # gap still accounts for all three workflow steps.
    skip "book: build the crate it links against" "$book_reason" "${book_crate[@]}"
    skip "book: mdbook build" "$book_reason" "${book_build[@]}"
    skip "book: guide examples against the crate" "$book_reason" "${book_test[@]}"
else
    # A directory of its own is one half of it, because this one persists between runs and
    # the crate's artifact name carries a hash over its dependency versions. Change a version
    # and the next run writes a second rlib beside the first, and the gate fails on the
    # ambiguity with a diagnostic that reads like a broken example. A fresh checkout has
    # nothing to collide with, so the workflow never meets it. Only the library's own
    # artifacts go; its dependencies stay compiled, so this costs one crate's rebuild.
    if [ "$plan_only" = 0 ]; then
        rm -f "$book_target"/debug/deps/libferrosys-*.rlib \
              "$book_target"/debug/deps/libferrosys-*.rmeta
    fi
    gate "book: build the crate it links against" "${book_crate[@]}"
    gate "book: mdbook build" "${book_build[@]}"
    gate "book: guide examples against the crate" "${book_test[@]}"
fi

echo
echo "host policy (a filesystem that records access times)"
if ! can_unshare; then
    skip "relatime run" "no private mount namespace available here"
elif ! relatime_reason="$(missing_host_tool)"; then
    skip "relatime run" "$relatime_reason"
else
    gate "relatime run (${#NAMESPACE_ARTIFACTS[@]} namespace artifact skipped)" \
        host_policy_run
fi

echo
echo "workflow parity"
if [ "$plan_only" = 1 ]; then
    # Nothing above ran. Every gate registered its command, and this is the one check made.
    parity
    exit $?
fi
gate "every ci.yml run: step is accounted for" parity

echo
echo "───────────────────────────────────────────────────────────────────"
printf 'passed %d   failed %d   skipped %d\n' \
    "${#passed[@]}" "${#failed[@]}" "${#skipped[@]}"
for f in "${failed[@]:-}"; do [ -n "$f" ] && echo "  FAILED   $f"; done
for s in "${skipped[@]:-}"; do [ -n "$s" ] && echo "  SKIPPED  $s"; done

if [ "${#failed[@]}" -ne 0 ]; then
    echo
    echo "not ready to push."
    exit 1
fi
if [ "${#skipped[@]}" -ne 0 ] && [ "$allow_skips" = 0 ]; then
    echo
    echo "the gates above did not run, so they verified nothing. Install what they name,"
    echo "or re-run with --allow-skips to accept the gap deliberately."
    exit 1
fi
echo
echo "ready to push."
