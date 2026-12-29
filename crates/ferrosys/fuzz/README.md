# Fuzzing

This package has the libFuzzer targets of the `ferrosys` crate. They cover the four surfaces that
read input this crate did not produce:

- An image given to a family's reader
- An image whose family is not known
- A whole disk whose partition table is read
- An archive given to the tar source

Every target checks the same contract: every malformed input is a returned error. It is never a
crash, an out-of-range read, or an allocation sized from a number that the input claims. The five
family readers must also give consistent results, as [Held answers](#held-answers) describes.

## Run

The fuzzers require a nightly toolchain and
[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz):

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

`image_dispatch` has no seeds of its own. It classifies and opens whatever it is given, so it starts
from the other targets' images. Its command leaves out the btrfs seeds, because the length limit
they need would then apply to every input. If the machine has enough memory, add
`seeds/btrfs_reader` and use the limits of the `btrfs_reader` target.

### Input length

`-max_len` is the size of the largest seed in the target's directory, and it is required. Without
it, libFuzzer caps an input at 1 MiB and truncates every seed to that length when it loads them. An
exFAT seed then loses its whole cluster heap, which begins past the first MiB, and a btrfs seed
loses every tree. The fuzzer then mutates boot sectors and superblocks, but never gets to a
directory. If you add a seed that is larger than the value here, raise the value.

### Memory limits

The two memory limits have different purposes:

- `-rss_limit_mb` is raised to make room for the corpus. libFuzzer keeps its whole corpus in memory.
  With inputs of several megabytes, its resident size passes the default 2 GiB on its own within
  minutes, and libFuzzer reports that as the input's fault.
- `-malloc_limit_mb` stays at 2 GiB. A single allocation sized from a number that the input claims
  therefore still fails the run. That is the bug these targets exist to find.

### Corpus directories

libFuzzer treats the first directory on its command line as its working corpus, and adds every
interesting input it discovers there. That directory must therefore be `corpus/<target>`. The
committed seeds come second, so libFuzzer reads them as starting points and leaves them unchanged. A
run starts from real filesystems and real archives, not from random bytes.

Every target benefits from seeds, and two of them find almost nothing without them:

- **The archive target.** A tar header has a checksum over its own bytes, so random input almost
  never frames a single member.
- **The FAT target.** A FAT volume has no magic number. It is recognized when its whole parameter
  block is consistent. The sector size, the cluster size, the table size, and the sector count must
  be possible together. Random bytes produce such a block about as rarely.

Without a real filesystem or archive to mutate, either run would exercise the header check and
nothing past it.

## Seeds

`seeds/<target>/` has the starting inputs. A file there is one of these:

- One filesystem, for a reader target
- One whole disk, for the partition target
- Two manifests, for the manifest target
- One tar archive, for the archive target
- One list of bad ranges and the windows to ask of it, for the bad range target

Every seed is small, so that the fuzzer mutates it quickly:

| Seeds | Size |
|---|---|
| ext images | 2 to 16 MiB, at a 1 KiB block size |
| FAT and exFAT images | 2 to 16 MiB |
| btrfs images | 48 to 80 MiB |
| Disks | 1 MiB |
| Manifests | A few lines |
| The archive | A few members with short bodies |

The images are almost entirely zeros. The repository therefore stores them in about a hundred
kilobytes, however many megabytes they occupy once they are checked out.

### ext seeds

- `ext4-min`: the smallest default filesystem, with `metadata_csum` and `64bit` on.
- `ext4-nocsum`: the same without `metadata_csum`, which is a separate read path. It has no checksum
  tails, and its directory blocks have no tail slot.
- `ext4-32bit`: neither `metadata_csum` nor `64bit`, so group descriptors are the 32-byte form.
- `ext4-populated`: a tree with nested directories, a symlink, a hard link, an extended attribute,
  and a file large enough to need several blocks. The walk, extent, and attribute parsers are
  therefore all reachable.
- `ext4-multigroup`: two block groups, which exercise descriptor iteration and the per-group bitmap
  and inode-table paths.
- `ext4-needs-recovery`: a 4 MiB filesystem left needing recovery, so reading it replays the log
  before anything else. Its journal contains three checksummed transactions written by `debugfs`,
  and the last one revokes a block that the first one logged. The journal superblock, the tags, the
  revoke records, and the commit checksums are all reachable from the first input.
- `ext4-kernel-htree`: a directory with a two-level hash index that a Linux kernel grew one name at
  a time. It is the only seed from which a lookup descends an index. In the others, a lookup reads
  the directory whole. The image is the test suite's `ext4-kernel-htree` fixture, expanded. To make
  it, 600 names of 200 bytes were linked into an 8 MiB ext4 at 1 KiB blocks, and every fifth was
  removed. A run of names that share one hash is split across leaves, and there are names at the end
  of the hash space.
- `ext4-meta-bg`: `meta_bg` with 256-block groups, so an 8 MiB filesystem has 33 groups across three
  meta-groups. Each meta-group's descriptor block is in its own first group. The pinned `mke2fs`
  made this image from a small tree, because this crate does not write `meta_bg`.
- `ext4-unclean`: a 4 MiB ext4 without a journal. A Linux kernel mounted it, wrote to it, and did
  not unmount it, so its state word records the unclean shutdown. It is the test suite's
  `ext4-kernel-unclean` fixture, expanded.
- `ext2-populated`: an ext2 tree, which has no journal, no extents, and no checksums. It has a
  nested directory, a symlink, and a file large enough to need the single-indirect block. The
  classic direct/indirect block map and its walk are therefore covered as well as the extent path.
  This is the block-mapped counterpart to `ext4-populated`.
- `inspect-huge-group-count`: the crafted superblock that the `reader_inspect` target exists to
  guard against. It is `ext4-min`, changed to claim as many block groups as its 32-bit inode total
  can count, which is sixteen million. `s_blocks_count` and `s_inodes_count` both agree with that
  many. It opens, and the group count it implies must not size an allocation.

### FAT seeds

- `fat12-populated`, `fat16-populated`: one tree at each of the two narrow entry widths. FAT12 packs
  two entries into three bytes, so an entry can straddle a sector boundary, and the packing is a
  read path of its own. In each tree, one name is already its own short name, one is in lower case,
  and two shorten alike. The second of those two takes a numeric tail. One file spans several
  clusters, and one has no cluster at all.
- `fat12-4k-sectors`: the same tree at a 4096-byte sector, with one table instead of two. It covers
  both the sector-size arithmetic and the single-table volume.
- `fat32-undersized`: the 32-bit entry width, on a volume below the cluster minimum that FAT32
  defines. Every mainstream driver reads such a volume as FAT32, because the driver tests for a zero
  16-bit table size before it counts anything. The seed therefore gets to the whole FAT32 path: the
  information sector, the backup boot sector, and the root as a cluster chain. It does so at a
  fraction of the 33 MiB that a conformant FAT32 needs.
- `fat16-dirty`: a 16 MiB FAT16 that a Linux kernel mounted, wrote to, and did not unmount. Its boot
  sector has the mark that a Linux driver records that in. It is the test suite's
  `fat16-kernel-unclean` fixture, expanded.
- `fat12-long-dir`: 200 files with long names in one directory, which spans several clusters. A
  lookup stops at its name and a listing reads to the end, so the two take different paths through
  it.
- `fat12-deleted`: a volume that the pinned mtools wrote and then deleted from. The first two
  deleted entries are a file with a long name, and a directory with a file in it. The others are a
  name that a later file partly took, and a file whose clusters a later one took. The live walk
  passes over an entry marked deleted, so a walk of the deleted entries starts from this seed.

### exFAT seeds

- `exfat-deleted`: the same as `fat12-deleted` on exFAT, made with the pinned `libexfat`.
- `exfat-populated`, `exfat-chained`, `exfat-512b-clusters`: one tree on an 8 MiB exFAT, in three
  forms. The first has 4 KiB clusters. The second is the same, but its streams are chained through
  the allocation table instead of being contiguous. The third has 512-byte clusters.
- `exfat-empty`: a 4 MiB exFAT that contains only its root, bitmap, and up-case table.
- `exfat-dirty`: an 8 MiB exFAT that a Linux kernel mounted, wrote to, and did not unmount, with
  `VolumeDirty` set. It is the test suite's `exfat-kernel-unclean` fixture, expanded.
- `exfat-long-dir`: the 200 long names of `fat12-long-dir`, on an 8 MiB exFAT.

### btrfs seeds

- `btrfs-min`: an empty btrfs, with every tree present and no file in any of them.
- `btrfs-populated`: a btrfs with a tree of files and a default subvolume.
- `btrfs-4k-node`: a tree of files on a btrfs whose tree blocks are 4 KiB instead of 16 KiB. A leaf
  has room for a quarter as much, so the trees are deeper for the same items.
- `btrfs-damaged-copy`: a btrfs with `dup` metadata, in which the first copy of the root tree has a
  damaged checksum. A lenient read uses the second copy, and a scan reports the block. Falling back
  to a later copy is therefore reachable from the first input. The image was made with
  `mkfs.btrfs -m dup -d single -r` over a small tree, and the copy was located with
  `btrfs-map-logical`.

The pinned `mkfs.btrfs` makes a filesystem like `btrfs-damaged-copy` no smaller than 114 MiB. The
seed's file ends at 80 MiB, past the last block that the filesystem uses. Every seed must stay under
the 100 MB that a repository host accepts in one file, and the seed gate checks that.

### APFS seeds

- `apfs-populated`: a 1 MiB APFS container with one volume, and a snapshot taken before the first
  file existed. The volume has one of each kind of node that the reader reads. The regular files
  are one over two blocks with an embedded and a stream attribute, one under two names, and a
  sparse one. The other nodes are a directory, a symbolic link, a named pipe, and a device node.
  The crate's own test scaffolding assembles the image byte by byte. It makes shapes that the
  writer does not: a snapshot of an earlier state of the volume, and a hole in a file.
- `apfs-split`: the same volume, with its file-system tree split across leaves under an index node.
  Every read therefore descends through an index node. Every node has a checksum, and the target's
  mutator writes that checksum again in half its changes. A mutation can therefore get to the
  descent's own checks as well as to the checksum's.
- `apfs-compressed`: the same volume, with a file of every compression type and layout that the
  reader reads. The types are zlib, LZVN, LZFSE, LZBITMAP, and stored content. For each type, one
  file has its compressed content after the header, in a stream that belongs to the compression
  attribute. Another file has it in a resource fork. A table of offsets comes first there, except
  that zlib uses a classic resource fork. No checksum covers the blocks of any compressed form, so
  a change to one gets to its decoder. The tree is split across leaves to make room for these
  files.

The crate's test scaffolding, which its source calls the forge, makes the three APFS seeds and the
command line's APFS fixture. Two tests check them:

- `every_image_committed_beside_the_crate_is_the_one_the_forge_makes` compares each one with what
  the forge makes.
- `every_image_the_forge_commits_reads_whole_and_scans_clean` reads every file of each, both live
  and at its snapshot.

If you change the forge in a way that is meant to change these images, run
`FERROSYS_BLESS_APFS_IMAGES=1 cargo test -p ferrosys --lib apfs::forge` to write them again.

### Partition table seeds

`partition_locate/` has fourteen whole disks of a mebibyte. Each one is a row of the partition
gates in `tests/partition.rs`. The test compares each seed with the bytes that the pinned `sfdisk`
or `parted` writes for its row. To write the seeds again, run
`FERROSYS_BLESS_PARTITION_SEEDS=1 cargo test -p ferrosys --test partition`. The disks are:

- `gpt-3`, `gpt-7`: a GPT at 512 and at 4096 bytes a block. Each has three partitions, one of them
  past an unused entry, with names and attribute bits.
- `mbr-9`: an extended partition of type `0x85` that contains a chain of three logical partitions.
- `mbr-10`: an extended partition of type `0x0F` that contains no logical partitions.
- `apm-several-free`: an Apple partition map with entries for the free space between its partitions.
- `gpt-my-lba`: a GPT whose primary header is the backup's, so the backup is the table.
- `gpt-backup-only`: a GPT whose primary array has lost one of its entries, so only the backup
  lists that partition.
- `gpt-header-reserved`: a GPT with text in the primary header's block, after the header ends.
- `gpt-residual-entry`: a GPT with one entry's type set to zero in both arrays, and the rest of the
  entry still there.
- `mbr-residual-link`: an MBR chain that ends at its first EBR, because the type and the count of
  that EBR's link are zero.
- `gpt-hybrid`, `gpt-stale`: a GPT behind an MBR, with and without a `0xEE` record. Both readings of
  two tables in one sector are therefore reachable.
- `mbr-chain-loop`: an MBR whose chain links back to its first EBR.
- `apm-beside-mbr`: an Apple partition map with an MBR's records in its block 0, which is two
  claims.

The `image_dispatch` target reads these too, as disks in which detection finds a partition table.

### Manifest seeds

Each file in `manifest_check/` is a recorded manifest, a NUL, and the manifest that is compared with
it. All of them are written by hand:

- `same`: two manifests that agree.
- `version-and-entry`: manifests from two versions, with one entry changed, one missing, and one
  more.
- `order-repeats-crlf`: a repeated line, another order, a carriage return before each newline, bytes
  that are not text, and a last line that has no newline.

### Bad range seeds

Each file in `bad_ranges/` is a list of an image's bad ranges, a NUL, and the windows to ask of it.
All of them are written by hand:

- `merged`: ranges out of order that touch and overlap, under three words. The windows contain
  several ranges, part of one, and no byte.
- `last-byte`: ranges that extend to the last byte there can be, one range of no bytes, and a last
  line that has no newline.
- `past-the-end`: a range that goes past that byte.
- `long-line`: a comment as long as a line can be, and one that is a byte longer.
- `words`: ranges under one word more than a list can use.
- `comments`: a comment with bytes that are not text, and one as long as a line can be that ends in a
  carriage return and a newline.

### Archive seed

`rootfs-pax.tar` is a PAX tarball with one of each shape that the parser resolves, so that a
mutation affects something the parser uses:

- A `g` global header
- PAX timestamps and ownership
- A binary `SCHILY.xattr.*` value, whose NUL bytes are why records are length-delimited
- A text `SCHILY.acl.*` record
- A symlink, a hard link, and a character device
- A name past the header's 100-byte field
- A body that spans several blocks

The archive parses into a source that formats into an image `e2fsck` accepts. A mutation therefore
starts from an archive that is sound from end to end.

To regenerate the archive seed, run its generator. Every field it writes is fixed, so the result is
byte-reproducible, and a change in the file is a deliberate one.

```sh
python3 make-archive-seed.py seeds/archive_parse/rootfs-pax.tar
```

The generator is in the same directory as this file. It is not in `seeds/archive_parse/`, because
libFuzzer reads every file in a seed directory as an input.

### Regenerating the images

These commands make seven of the ext images. They format the images with the CLI, and then craft
the last one from the first. `^has_journal` keeps the images small. `orphan_file` and
`metadata_csum_seed` depend on the features that are cleared, so the commands clear them too.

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

There is no known right result for an arbitrary input. The function `one_tree` in `src/lib.rs`
therefore checks that each family's reader is consistent with itself. Every reader target except
`reader_inspect` begins with it:

- A filesystem gives the same tree when it starts further into a longer source.
- If a strict read returns something, a lenient read of the same bytes returns the same thing.
- A file has the same bytes through a read window of 4096 bytes and through one of 1021.

If a scan is clean, these must be true as well:

- A strict read opens and walks the filesystem.
- A strict read refuses nothing in the filesystem as damage, and gives each file its declared
  length.
- A lenient read passes over nothing.
- A lookup of each path that the walk gives finds what the walk said it is.

For btrfs, the scan that decides this is the one that reads file data. On its own, `scan` does not
check data against its checksums. An APFS scan does not read a compressed file's content, so a
chunk that does not decode is allowed there.

Trees are compared under limits: 2048 names, 64 KiB of a file, and 1 MiB of content. An input
therefore takes no more work than a small filesystem does.

## Checksums

If a byte changes in a checksummed structure, the reader refuses the structure at its checksum, and
no code past that check runs. The ext, exFAT, btrfs and APFS targets therefore have a mutator of
their own:

1. It finds the checksums that are correct in the input.
2. It lets libFuzzer change the input.
3. In half the cases, it writes those checksums again over the changed bytes.

The other half stay as libFuzzer left them, so the refusals are exercised too.

The mutator covers these structures:

- The ext superblock
- Both exFAT boot regions, and the entry sets
- The btrfs superblock and tree blocks, under CRC-32C
- Every 4096-byte APFS object

FAT has no checksum over a structure.

## Targets

### `reader_scan`

This target calls `Reader::open` and `open_with` over the fuzzer's bytes. It then calls `walk`,
`verify_checksums`, `scan`, and every per-inode read that the walk gets to.

### `fat_reader`

This target calls `Reader::open` and `open_with` over the FAT family. It then calls `walk`,
`verify_tables`, `info_sector`, `volume_label`, `chain`, and every per-node read that the walk gets
to. It also runs a lenient `scan` and its three rendered projections.

It uses three configurations, because each one takes different branches:

- Strict, at the start of the source. A strict read stops at the first deviation.
- Lenient, for the scan. A scan follows every chain and every directory entry.
- With a code page given and a nonzero base offset. A code page is what turns a short name's bytes
  into characters.

### `reader_inspect`

This target runs the `inspect` command's sequence. It lists every group descriptor, scans, and
renders the report as JSON, as a table, and as SARIF. The descriptor list grows from the descriptors
that exist, and is never pre-sized from the claimed count. The target guards the inspection path
against a superblock that claims billions of groups.

### `exfat_reader`

This target does the same over the exFAT family:

- A strict walk, and a lookup of every path it gets to
- A lenient scan and its projections
- A second open at a nonzero base offset

### `btrfs_reader`

This target reads the address space and the trees through `Volume`, and then the filesystem view
through `Reader`:

- A walk, with a lookup and a read of every file it gets to
- A verification of each file's data checksums
- A scan

### `apfs_reader`

This target opens the container through `Container`, and then every volume that it lists through
`Reader`. It reads each volume leniently and strictly at the start of the source:

- A walk, with a lookup and a read of every file it gets to, at several offsets
- A scan and its projections
- Every snapshot that the volume lists, opened through that volume's reader and read the same way

File content is read under a cap. Attribute values, link targets and the scan are read again with no
cap, because the image bounds each of them. There is also a second open at a nonzero base offset.

The lenient read is the one that the command line falls back to. It is the only one that can open a
container whose block zero is damaged, or whose newer checkpoints were passed over.

### `image_dispatch`

This target covers what a caller uses before it has a family's reader, and what it uses through the
surface that every family shares:

- The classification, and the count of families that claim an image
- The crate root's open under both policies, and each family opened by name
- A survey, and a listing with its lookups
- The tree recorded in a manifest under a budget, and read again against it
- The tree as a source for another format

It also runs `ext::rewrite_identity`, the one operation that writes into an image it was given. If
it refuses a change, every byte must stay as it was. If it makes one, the image must open and record
what was asked for.

### `partition_locate`

This target runs `partition::locate` over the fuzzer's bytes. It also runs `locate_with` over the
same bytes as a region of a longer source, once at its start and once further in. Every table that
they return must follow what the module documents:

- Each region ends inside the one that was read, or is empty.
- No two partitions share a number.
- An anomaly's severity is the one its kind has.

The bytes past a region must never change the result. If none of a table's regions is clipped or out
of range, a region further in must give the same table with every offset moved. Detection must
return the same tables.

Every count in a table is the image's own claim. This target is therefore where an entry array, an
EBR chain or a map that never ends would be found.

### `manifest_check`

This target runs `ManifestCheck` over two manifests made of the fuzzer's bytes. A recorded manifest
is a file that a caller chooses, so it can contain any bytes. The check reads a line at a time and
keeps neither manifest in memory. Its result must match a plain count of the two manifests' lines.

### `bad_ranges`

This target runs `BadRanges::parse` over the fuzzer's bytes. A list is a file that a caller chooses,
so it can contain any bytes. If a line is not a range, the error must give the line's number. If the
list parses, it must contain what its lines give when each is read on its own.

### `archive_parse`

This target runs both tar entry points:

- `ArchiveSource::from_reader`, which reads every body
- `ArchiveSource::from_path`, which locates each body and leaves it on disk

The second one seeks, and computes an offset from a declared size. A PAX `size` record can be any
`u64`, so an unrepresentable length would be found here. The fuzzer's bytes are written to a scratch
file, so that the by-path parser runs in the way a caller uses it.

## Checks in the test suite and CI

A deterministic subset of this fuzzing also runs on stable, over degenerate geometry, truncations,
and bit-flips of a valid image. Every `cargo test` therefore checks the never-panic contract:

- `reader_never_panics_on_mangled_images` is the ext unit test.
- `the_reader_never_panics_on_mangled_images` is the FAT one.
- `a_mangled_archive_never_panics` is the archive one.

This package sets its own `[workspace]`, so the crate's build never compiles it, and a target that
stops building would go unnoticed. On every run, `ci/fuzz-targets.sh` therefore builds each target
with the pinned toolchain, and runs it once over every seed it starts from.

CI checks the seeds too, because no compiler catches a seed that has drifted. Every image must still
open. The archive must still parse and format, and its generator must still reproduce it byte for
byte. These checks cover the images and the disks:

- `every_committed_fuzz_seed_still_opens_and_walks_without_naming_a_family` in `tests/seam.rs` opens
  each image through `ferrosys::open` and walks it. It uses only the crate's family-agnostic
  interface, so one test covers every family's seeds.
- `every_committed_partition_seed_is_the_disk_its_row_writes` in `tests/partition.rs` checks the
  disks instead.
- `ci/fuzz-seeds.sh` reads each disk through `detect`, which says which partition table is on it.
