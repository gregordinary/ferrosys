# Fuzzing

libFuzzer targets over the four surfaces that read input this crate did not produce: an
image handed to a family's reader, an image nobody has named a family for, a whole disk whose
partition table is read, and an archive handed to the tar source. Each asserts the same
contract — every malformed input is a returned error, never a crash, an out-of-range read, or
an allocation sized from a number the input claims. The five family readers are held to their
answers as well, by [what the parts say of each other](#held-answers).

## Run

Requires a nightly toolchain and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cargo install cargo-fuzz
limits='-malloc_limit_mb=2048 -rss_limit_mb=8192'
cargo +nightly fuzz run reader_scan corpus/reader_scan seeds/reader_scan \
    -- -max_len=16777216 $limits
cargo +nightly fuzz run reader_inspect corpus/reader_inspect seeds/reader_inspect \
    -- -max_len=16777216 $limits
cargo +nightly fuzz run fat_reader corpus/fat_reader seeds/fat_reader \
    -- -max_len=16777216 $limits
cargo +nightly fuzz run exfat_reader corpus/exfat_reader seeds/exfat_reader \
    -- -max_len=8388608 $limits
cargo +nightly fuzz run btrfs_reader corpus/btrfs_reader seeds/btrfs_reader \
    -- -max_len=83886080 -malloc_limit_mb=2048 -rss_limit_mb=24576
cargo +nightly fuzz run apfs_reader corpus/apfs_reader seeds/apfs_reader \
    -- -max_len=1048576 $limits
cargo +nightly fuzz run image_dispatch corpus/image_dispatch \
    seeds/reader_scan seeds/fat_reader seeds/exfat_reader seeds/apfs_reader \
    -- -max_len=16777216 $limits
cargo +nightly fuzz run partition_locate corpus/partition_locate seeds/partition_locate \
    -- -max_len=1048576 $limits
cargo +nightly fuzz run manifest_check corpus/manifest_check seeds/manifest_check
cargo +nightly fuzz run bad_ranges corpus/bad_ranges seeds/bad_ranges
cargo +nightly fuzz run archive_parse corpus/archive_parse seeds/archive_parse
```

`image_dispatch` has no seeds of its own: it classifies and opens whatever it is handed, so it
starts from the other targets' images. The btrfs ones are left out of that line because their
length would be every input's, and a run that has the memory adds `seeds/btrfs_reader` and
that target's limits.

`-max_len` is the largest seed in the target's directory, and it is not optional. Without
it libFuzzer caps an input at 1 MiB and truncates every seed to that when it loads them, so
an exFAT seed loses its whole cluster heap — which begins past the first MiB — and a btrfs
seed loses every tree. The fuzzer then mutates boot sectors and superblocks and never
reaches a directory. A seed added larger than the figure here raises it.

The two memory limits answer different questions. libFuzzer holds its whole corpus in
memory, so with inputs of megabytes its resident size passes the default 2 GiB on its own
within minutes, and reports that as the input's fault. `-rss_limit_mb` is raised to hold
that corpus. `-malloc_limit_mb` stays at 2 GiB, so a single allocation sized from a number
the input claims, which is the bug these targets exist to find, still fails the run.

The first corpus directory is where libFuzzer writes what it learns, and it must be
`corpus/<target>`: libFuzzer treats the first directory it is given as its working
corpus and adds every interesting input it discovers there. The committed seeds come
second, so they are read as starting points and stay untouched — a run starts from real
filesystems and real archives rather than from random bytes.

Seeding matters for every target and is close to load-bearing for two of them. A tar
header carries a checksum over its own bytes, so random input almost never frames a single
member. A FAT volume carries no magic at all and is recognized by its whole parameter block
agreeing with itself — a sector size, a cluster size, a table size, and a sector count that
are jointly possible — which random bytes reach about as often. Without a real filesystem or
archive to mutate, either run would exercise the header check and nothing past it.

## Seeds

`seeds/<target>/` holds the starting inputs, one filesystem per file for the reader targets,
one whole disk per file for the partition target, two manifests per file for the manifest target,
and one tar archive per file for the archive target. Every one is small on purpose, so the fuzzer mutates them quickly: the ext images are
2 to 16 MiB at a 1 KiB block size, the FAT and exFAT ones 2 to 16 MiB, the btrfs ones 48 to
80 MiB, the disks 1 MiB, the manifests a few lines, and the archive a few members with short
bodies. The images are almost entirely zeros, so the repository stores them in on the order of a
hundred kilobytes however many megabytes they occupy once checked out.

- `ext4-min` — the smallest default filesystem, `metadata_csum` and `64bit` on.
- `ext4-nocsum` — the same without `metadata_csum`, which is a separate read path:
  no checksum tails, and directory blocks with no tail slot.
- `ext4-32bit` — neither `metadata_csum` nor `64bit`, so group descriptors are the
  32-byte form.
- `ext4-populated` — a tree with nested directories, a symlink, a hard link, an
  extended attribute, and a file large enough to need several blocks, so the walk,
  extent, and attribute parsers are all reachable.
- `ext4-multigroup` — two block groups, so descriptor iteration and the per-group
  bitmap and inode-table paths are exercised.
- `ext4-needs-recovery` — a 4 MiB filesystem left needing recovery: its journal carries three
  checksummed transactions written by `debugfs`, the last revoking a block the first logged,
  so reading it replays the log before anything else. The journal superblock, the tags, the
  revoke records, and the commit checksums are all reachable from the first input.
- `ext4-kernel-htree` — a directory with a two-level hash index that a Linux kernel grew a
  name at a time: 600 names of 200 bytes linked into an 8 MiB ext4 at 1 KiB blocks, every
  fifth removed, a run of names sharing one hash split across leaves, and names at the end of
  the hash space. It is the test suite's `ext4-kernel-htree` fixture expanded, and the one
  seed from which a lookup descends an index rather than reading a directory whole.
- `ext4-meta-bg` — `meta_bg` with 256-block groups, so an 8 MiB filesystem has 33 groups
  across three meta-groups, each meta-group's descriptor block in its own first group. Made
  by the pinned `mke2fs` from a small tree, since this crate does not write `meta_bg`.
- `ext4-unclean` — a 4 MiB ext4 without a journal that a Linux kernel had mounted, written
  to, and not unmounted, so its state word records the unclean shutdown. It is the test
  suite's `ext4-kernel-unclean` fixture expanded.
- `ext2-populated` — an ext2 tree (no journal, no extents, no checksums) with a nested
  directory, a symlink, and a file large enough to reach the single-indirect block, so
  the classic direct/indirect block map and its walk are represented rather than only
  the extent path. This is the block-mapped family's counterpart to `ext4-populated`.
- `fat12-populated`, `fat16-populated` — one tree at each of the two narrow entry widths.
  FAT12 packs three bytes to two entries, so an entry may straddle a sector boundary and
  the packing is a read path of its own. Each holds a name that is already its own short
  name, a lower-case one, two that shorten alike so the second takes a numeric tail, a file
  spanning several clusters, and one owning no cluster at all.
- `fat12-4k-sectors` — the same tree at a 4096-byte sector with one table rather than two,
  so the sector-size arithmetic and the single-table volume are both represented.
- `fat32-undersized` — the 32-bit entry width, on a volume below the cluster minimum FAT32
  defines. Every mainstream driver reads such a volume as FAT32 because a zero 16-bit table
  size is what they test before counting anything, so it reaches the whole FAT32 path — the
  information sector, the backup boot sector, the root as a cluster chain — at a fraction of
  the 33 MiB a conformant FAT32 needs.
- `fat16-dirty` — a 16 MiB FAT16 a Linux kernel had mounted, written to, and not unmounted,
  so its boot sector carries the mark a Linux driver records that in. The test suite's
  `fat16-kernel-unclean` fixture expanded.
- `fat12-long-dir` — 200 files with long names in one directory, which spans several
  clusters, so a lookup that stops at its name and a listing that reads to the end take
  different paths through it.
- `fat12-deleted`, `exfat-deleted` — a volume the pinned mtools, or the pinned `libexfat`,
  wrote and then deleted from: a file with a long name, a directory with a file in it, a
  name part of which a later file took, and a file whose clusters a later one took. An entry
  marked deleted is one the live walk passes over, so these are what a walk of the deleted
  entries starts from.
- `exfat-populated`, `exfat-chained`, `exfat-512b-clusters` — a tree on an 8 MiB exFAT at
  4 KiB clusters, the same with its streams chained through the allocation table rather
  than contiguous, and the tree again at 512-byte clusters.
- `exfat-empty` — a 4 MiB exFAT holding nothing but its root, bitmap, and up-case table.
- `exfat-dirty` — an 8 MiB exFAT a Linux kernel had mounted, written to, and not unmounted,
  with `VolumeDirty` set. The test suite's `exfat-kernel-unclean` fixture expanded.
- `exfat-long-dir` — the 200 long names of `fat12-long-dir` on an 8 MiB exFAT.
- `btrfs-min` — an empty btrfs, every tree present and none holding a file.
- `btrfs-populated` — a btrfs holding a tree, with a default subvolume.
- `btrfs-4k-node` — a tree on a btrfs whose tree blocks are 4 KiB rather than 16 KiB, so a
  leaf holds a quarter as much and the trees are deeper for the same items.
- `btrfs-damaged-copy` — a btrfs with `dup` metadata whose root tree's first copy has its
  checksum damaged: a lenient read takes the second copy and a scan names the block, so the
  read-through to a later copy is reachable from the first input. Made with
  `mkfs.btrfs -m dup -d single -r` over a small tree, the copy located with
  `btrfs-map-logical`. The pinned `mkfs.btrfs` makes such a filesystem no smaller than
  114 MiB, and the file ends at 80 MiB, past the last block the filesystem uses: every
  seed stays under the 100 MB a repository host accepts in one file, and the seed gate
  holds them to it.
- `apfs-populated` — a 1 MiB APFS container of one volume holding one of each kind of node
  the reader reads — a file over two blocks with an embedded and a stream attribute, a
  directory, a symbolic link, one file under two names, a named pipe, a device node, a sparse
  file — and a snapshot taken before the first file existed. Assembled byte by byte by the
  crate's own test scaffolding, which makes shapes the writer does not: a snapshot of an
  earlier state of the volume, and a hole in a file.
- `apfs-split` — the same volume with its file-system tree split across leaves under an index
  node, so every read descends through one. Every node carries a checksum, which the target's
  mutator writes again in half its changes, so the descent's own checks are reached as well as
  the checksum's.
- `apfs-compressed` — the same volume holding a file of every compression type and layout
  the reader reads: zlib, LZVN, LZFSE, LZBITMAP and stored content after the header, in a
  stream of the compression attribute's own, and each again in a resource fork, behind a
  table of offsets or, for zlib, a classic resource fork. Every compressed form is in blocks
  no checksum covers, so a change to one reaches its decoder rather than a checksum. Its tree
  is split across leaves to hold them.

The three APFS seeds, and the command line's APFS fixture, are what the crate's forge makes:
`every_image_committed_beside_the_crate_is_the_one_the_forge_makes` holds each to it, and
`every_image_the_forge_commits_reads_whole_and_scans_clean` reads every file of each, live and
at its snapshot. `FERROSYS_BLESS_APFS_IMAGES=1 cargo test -p ferrosys --lib apfs::forge`
writes them again after a change to the forge that means to move them.
- `partition_locate/` — ten whole disks of a mebibyte, each a row of the partition gates in
  `tests/partition.rs`, which holds each seed to the bytes the pinned `sfdisk` or `parted`
  writes for its row (`FERROSYS_BLESS_PARTITION_SEEDS=1 cargo test -p ferrosys --test
  partition` writes them again):
  - `gpt-3` and `gpt-7`, a GPT at 512 and at 4096 bytes a block, three partitions each, one
    past an unused entry, with names and attribute bits;
  - `mbr-9`, an extended partition of type `0x85` holding a chain of three logical
    partitions, and `mbr-10`, one of type `0x0F` holding none;
  - `apm-several-free`, an Apple partition map with entries for the free space between its
    partitions;
  - `gpt-my-lba`, whose primary header is the backup's, so the backup is the table;
  - `gpt-hybrid` and `gpt-stale`, a GPT behind an MBR with and without a `0xEE` record, so
    both readings of two tables in one sector are reachable;
  - `mbr-chain-loop`, whose chain links back to its first EBR;
  - `apm-beside-mbr`, an Apple partition map with an MBR's records in its block 0, which is
    two claims.

  The `image_dispatch` target reads them too, as disks detection names a table of.
- `inspect-huge-group-count` — `ext4-min` claiming as many block groups as its 32-bit
  inode total can count, sixteen million of them, with `s_blocks_count` and
  `s_inodes_count` both agreeing with that many: the crafted superblock the
  `reader_inspect` target exists to guard. It opens, and the group count it implies must
  not size an allocation.
- `manifest_check/` — a recorded manifest, a NUL, and the one held to it, written by hand:
  `same`, two that agree; `version-and-entry`, two versions' with an entry changed, one missing
  and one more; and `order-repeats-crlf`, with a repeated line, another order, a carriage return
  before each newline, bytes that are no text, and a last line nothing ends.
- `bad_ranges/` — a list of an image's bad ranges, a NUL, and the windows to ask of it, written by
  hand: `merged`, ranges out of order that touch and overlap under three words, asked for windows
  that hold several, part of one, and no byte; `last-byte`, ranges that reach the last byte there
  can be, one of no bytes, and a last line nothing ends; `past-the-end`, a range that goes past
  that byte; `long-line`, a comment as long as a line may be and one a byte longer; and `words`, a
  range under one word more than a list may give.
- `rootfs-pax.tar` — the archive seed: a PAX tarball carrying one of each shape the parser
  resolves, so a mutation lands somewhere that matters. A `g` global header, PAX timestamps
  and ownership, a binary `SCHILY.xattr.*` value whose NUL bytes are why records are
  length-delimited, a text `SCHILY.acl.*` record, a symlink, a hard link, a character
  device, a name past the header's 100-byte field, and a body spanning several blocks. It
  parses into a source that formats into an image `e2fsck` accepts, so a mutation starts
  from an archive that is sound end to end.

To regenerate the archive seed, run its generator; every field it writes is fixed, so the
result is byte-reproducible and a change in the file is a deliberate one.

```sh
python3 make-archive-seed.py seeds/archive_parse/rootfs-pax.tar
```

The generator lives beside this file rather than in `seeds/archive_parse/`, because
libFuzzer reads every file in a seed directory as an input.

To regenerate the images, format with the CLI and then craft the last one. `^has_journal`
keeps the images small; `orphan_file` and `metadata_csum_seed` depend on the features
being cleared, so they come off together.

```sh
u=f0e17055-0000-4000-8000-000000000000
off='^has_journal,^orphan_file'
common="--block-size 1024 --uuid $u --time 1700000000"
ferrosys format --size  2M $common -O "$off"                                 ext4-min.img
ferrosys format --size  2M $common -O "$off,^metadata_csum,^metadata_csum_seed"      ext4-nocsum.img
ferrosys format --size  2M $common -O "$off,^metadata_csum,^metadata_csum_seed,^64bit" ext4-32bit.img
ferrosys format --size  4M $common -O "$off" --from-tar tree.tar             ext4-populated.img
ferrosys format --size 16M $common -O "$off"                                 ext4-multigroup.img
# The block-mapped family: `-t ext2` selects the ext2 feature words directly, so the
# tree maps through the classic direct/indirect block map instead of an extent tree.
ferrosys format --size  4M $common -t ext2 --from-tar tree.tar               ext2-populated.img
# The most groups a 32-bit inode total counts, with the block and inode totals agreeing
# with them, since a superblock whose totals disagree with its group count is refused at
# open. s_inodes_count is at superblock offset 0x00, s_first_data_block at 0x14,
# s_blocks_per_group at 0x20, s_inodes_per_group at 0x28, s_blocks_count_lo at 0x04 and
# _hi at 0x150.
python3 - <<'PY'
import shutil, struct
shutil.copy("ext4-min.img", "inspect-huge-group-count.img")
with open("inspect-huge-group-count.img", "r+b") as f:
    f.seek(1024)
    sb = bytearray(f.read(1024))
    first, per_group, inodes = (struct.unpack_from("<I", sb, o)[0] for o in (0x14, 0x20, 0x28))
    groups = 0xFFFFFFFF // inodes
    blocks = groups * per_group + first
    struct.pack_into("<I", sb, 0x00, groups * inodes)
    struct.pack_into("<I", sb, 0x04, blocks & 0xFFFFFFFF)
    struct.pack_into("<I", sb, 0x150, blocks >> 32)
    f.seek(1024)
    f.write(sb)
PY
```

## Held answers

An input has no known right answer, so `one_tree` in `src/lib.rs` holds each family's reader to
itself. Every reader target but `reader_inspect` begins with it:

- A filesystem further into a longer source is the same tree.
- What a strict read gives, a lenient read of the same bytes gives.
- A file is the same bytes read through a window of 4096 bytes and through one of 1021.
- Where a scan is clean, a strict read opens and walks the filesystem, refuses nothing in it as
  damage, and gives each file its declared length; a lenient read passes over nothing; and each
  path the walk gives looks up to what the walk said it is.

The btrfs scan that decides this is the one that reads file data, since `scan` alone does not
hold data to its checksums. An APFS scan stops short of a compressed file's content, so a chunk
that does not decode is allowed there. A tree is compared under limits — 2048 names, 64 KiB of a file, 1 MiB
of content — so an input costs what a small filesystem does.

## Checksums

A byte changed in a checksummed structure is refused at the checksum, and nothing past it runs.
The ext, exFAT, btrfs and APFS targets have a mutator that finds the checksums that hold in the
input, lets libFuzzer change it, and in half the cases writes those checksums again over the
changed bytes. The other half stay as libFuzzer left them, so the refusals are reached too. It
covers the ext superblock, both exFAT boot regions and the entry sets, the btrfs superblock and
tree blocks under CRC-32C, and every 4096-byte APFS object. FAT has no checksum over a structure.

## Targets

- `reader_scan` — `Reader::open` and `open_with`, then `walk`, `verify_checksums`,
  `scan`, and every per-inode read the walk reaches, over the fuzzer's bytes.
- `fat_reader` — `Reader::open` and `open_with` over the FAT family, then `walk`,
  `verify_tables`, `info_sector`, `volume_label`, `chain`, and every per-node read the walk
  reaches, plus a lenient `scan` and its three rendered projections. Driven strictly at the
  start of the source, leniently for the scan, and once more with a code page named and a
  nonzero base offset — three configurations because they take different branches: a strict
  read stops at the first deviation, a scan follows every chain and every directory entry,
  and a named code page is what turns a short name's bytes into characters.
- `reader_inspect` — the `inspect` command's sequence: list every group descriptor
  (grown from the descriptors that exist, never pre-sized from the claimed count),
  scan, and render the report as JSON, as a table, and as SARIF. Guards the
  inspection path against a superblock that claims billions of groups.
- `exfat_reader` — the same over the exFAT family: a strict walk and a lookup of every path
  it reaches, a lenient scan and its projections, and a second open at a nonzero base offset.
- `btrfs_reader` — the address space and the trees through `Volume`, then the filesystem
  view through `Reader`: a walk, a lookup and a read of every file it reaches, a
  verification of each file's data checksums, and a scan.
- `apfs_reader` — the container through `Container`, then every volume it lists through
  `Reader`, leniently and strictly at the start of the source: a walk, a lookup and a read of
  every file it reaches at several offsets, a scan and its projections, and every snapshot the
  volume lists, opened through that volume's reader and read the same way. File content is
  read under a cap; attribute values, link targets and the scan are read again with none,
  since the image bounds each of them. A second open at a nonzero base offset. The lenient
  read is the one the command line falls back to, and the only one that reaches a container
  whose block zero is damaged or whose newer checkpoints were passed over.
- `image_dispatch` — what a caller reaches before it has a family's reader, and what it
  reaches through the surface every family shares: the classification and the count of
  families that claim an image, the root's open under both policies, each family opened by
  name, a survey, a listing and its lookups, the tree recorded in a manifest under a budget
  and read again against it, and the tree as a source for another format. It
  also drives `ext::rewrite_identity`, the one verb that writes into an image it was handed. A
  change it refuses must leave every byte as it was, and one it makes must leave an image that
  opens and records what was asked for.
- `partition_locate` — `partition::locate` over the fuzzer's bytes, and `locate_with` over
  the same bytes as a region of a longer source, once at its start and once further in. Every
  table it answers with keeps what the module documents: each region ends inside the one read
  or is empty, no two partitions share a number, and an anomaly's severity is its kind's. The
  bytes past a region never change the answer, and a region further in gives the same table
  with every offset moved, where none of its regions is clipped or out of range. Detection
  answers with the same tables. Every count a table holds is the image's own claim, so this is
  where an entry array, an EBR chain or a map that never ends would be found.
- `manifest_check` — `ManifestCheck` over two manifests of the fuzzer's bytes. A recorded
  manifest is a file a caller names, so any bytes may be one. What the check answers, a line at
  a time and holding neither, is what a plain count of the two's lines gives.
- `bad_ranges` — `BadRanges::parse` over the fuzzer's bytes. A list is a file a caller names, so
  any bytes may be one. A line that is no range is refused by its number, and what a list that
  reads holds is what its lines give when each is taken alone.
- `archive_parse` — both tar entry points: `ArchiveSource::from_reader`, which reads
  every body, and `ArchiveSource::from_path`, which locates each body and leaves it on
  disk. The seeking one computes an offset from a declared size, and a PAX `size`
  record carries a full `u64`, so this is where an unrepresentable length would land.
  The fuzzer's bytes are written to a scratch file so the by-path parser is driven as a
  caller reaches it.

A deterministic subset of this — degenerate geometry, truncations, and bit-flips of
a valid image — also runs on stable as the `reader_never_panics_on_mangled_images`
unit test, its FAT counterpart as `the_reader_never_panics_on_mangled_images`, and the
archive one as `a_mangled_archive_never_panics`, so the never-panic contract is guarded on
every `cargo test`.

This package sets its own `[workspace]`, so the crate's build never compiles it and a
target could otherwise rot unnoticed. On every run, `ci/fuzz-targets.sh` builds each target
with the pinned toolchain and runs it once over every seed it starts from. CI checks the
seeds too — every image still opens, the archive still parses and formats, and its generator
still reproduces it byte for byte — since a seed is the one part of this setup with no
compiler to catch its drift. The image half of that check is
`every_committed_fuzz_seed_still_opens_and_walks_without_naming_a_family` in
`tests/seam.rs`, which opens each one through `ferrosys::open` and walks it: written in the
crate's family-agnostic vocabulary, so one case covers every family's seeds. The disks are
held by `every_committed_partition_seed_is_the_disk_its_row_writes` in `tests/partition.rs`
instead, and `ci/fuzz-seeds.sh` reads each through `detect`, which names the table it holds.
