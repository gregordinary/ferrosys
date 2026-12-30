# ferrosys

ferrosys is a pure-Rust library for building and reading filesystem images. It works in
userspace, over ordinary byte streams, in safe Rust, and the images it writes are
byte-reproducible. Each filesystem family is a module behind its own Cargo feature:

- `ext` is ext2, ext3, and ext4, with resize-safe geometry
- `fat` is FAT12, FAT16, and FAT32
- `exfat` is the interchange format that SDXC cards specify
- `btrfs` is the copy-on-write filesystem that Fedora and openSUSE boot from
- `apfs` is the container format of every Mac and of the disk images macOS makes. This crate
  reads and writes it, including the volumes' snapshots and the files macOS compresses

The default build includes the first four families and the decoders they use. In that build, all
of this project's code is under MIT OR Apache-2.0. To add APFS, enable it along with the
decoders for its compressed files. Some of those features add a crate that has its own license:

| Feature | The crate it adds | Its license |
|---|---|---|
| `apfs` | `ferrosys-ucd`, the Unicode tables used to compare APFS names | Unicode-3.0 |
| `lzvn`, `lzfse` | `ferrosys-lzfse`, the LZVN and LZFSE decoders, derived from Apple's lzfse | BSD-3-Clause |

```sh
cargo add ferrosys                                        # ext, FAT, exFAT and btrfs
cargo add ferrosys --features apfs,lzvn,lzfse,lzbitmap    # and APFS, with every decoder
```

Formatting has two phases. A planner works out the complete on-disk layout in memory, and then a
materializer writes the bytes from that plan. In every family, `FormatPlan::fit` plans an image
that is sized to fit your source, with as much free space as you ask for.

The UUID, hash seed, and timestamps are inputs, so the same inputs always give the same image,
byte for byte. This guarantee is for one ferrosys version. The crate builds on Rust 1.88 or
newer.

> **Status:** ferrosys is under active development, and its version numbers follow Cargo's
> `0.x` rules. A breaking change increases the minor version, and a `0.x` requirement only
> resolves within that minor version. You only get a breaking release if you ask for it.

This example formats an ext image and reads it back:

```rust
use ferrosys::ext::{
    format, FormatOptions, GrowReservation, Metadata, Reader, Timestamp, TreeBuilder,
};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
    .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), Metadata::new(0o644, time));

// Format a 64 MiB image reserving descriptor blocks to grow up to 32 GiB.
let mut options = FormatOptions::new([0x11; 16], time, [0u8; 16]);
options.grow = GrowReservation::UpTo(32 << 30);
let image = format(source, 64 << 20, options).expect("format");

// Read it back, over any Read + Seek source.
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open");
let root = reader.inode(2).expect("root inode");
let contents = reader.read_dir(&root).expect("read root");
assert!(contents.iter().any(|e| e.name == b"etc"));
```

With the `fat` feature, you can describe a FAT volume's contents in the same way. This one is an
EFI system partition. Its type depends on the number of clusters:

```rust
# #[cfg(feature = "fat")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferrosys::fat::{FatType, FormatOptions, Timestamp, VolumeLabel, format};
use ferrosys::{Metadata, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/EFI".to_vec(), Metadata::new(0o755, time))
    .file(b"/EFI/BOOTX64.EFI".to_vec(), b"MZ", Metadata::new(0o644, time));

let options = FormatOptions::new(0x1234_abcd, time).label(VolumeLabel::new("ESP")?);
let image = format(source, 64 << 20, options)?;
assert_eq!(image.layout().fat_type, FatType::Fat16);
# Ok(())
# }
# #[cfg(not(feature = "fat"))]
# fn main() {}
```

With the `exfat` feature, you can write an exFAT volume. One input is enough to make the output
byte-reproducible, because an empty exFAT volume doesn't record a time at all:

```rust
# #[cfg(feature = "exfat")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferrosys::exfat::{FormatOptions, Timestamp, VolumeLabel, format};
use ferrosys::{Metadata, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/DCIM".to_vec(), Metadata::new(0o755, time))
    .file(b"/DCIM/IMG_0001.JPG".to_vec(), vec![0xff; 4096], Metadata::new(0o644, time));

let options = FormatOptions::new(0x1234_abcd).label(VolumeLabel::new("CARD")?);
let image = format(source, 64 << 20, options)?;
assert_eq!(image.layout().bytes_per_cluster, 4 << 10);
# Ok(())
# }
# #[cfg(not(feature = "exfat"))]
# fn main() {}
```

With the `btrfs` feature, you can write a btrfs. In this example, one of the source's directories
becomes a subvolume. A mount that doesn't ask for a subvolume gets that one:

```rust
# #[cfg(feature = "btrfs")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferrosys::btrfs::{FormatOptions, Reader, SubvolumeRequest, format};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/@root".to_vec(), Metadata::new(0o755, time))
    .file(b"/@root/hostname".to_vec(), b"ferrosys\n".to_vec(), Metadata::new(0o644, time));

// Every identifier a formatter would invent is an input, so two formats are one image.
let options = FormatOptions::new([0x11; 16], time)
    .chunk_tree_uuid([0x22; 16])
    .device_uuid([0x33; 16])
    .subvolume_uuid([0x44; 16])
    .subvolume(SubvolumeRequest::new(b"/@root".to_vec(), [0x55; 16]))
    .default_subvolume(b"/@root".to_vec());
let image = format(source, 1 << 30, options)?;

// Read it back: a path crosses the subvolume boundary without being told it is there.
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
let node = reader.lookup(b"/@root/hostname")?;
assert_eq!(reader.read_data(&node)?, b"ferrosys\n");
# Ok(())
# }
# #[cfg(not(feature = "btrfs"))]
# fn main() {}
```

With the `apfs` feature, you can read an APFS container. It can have several volumes, so the options
say which one to read. They can also choose one of the volume's snapshots:

```rust,no_run
# #[cfg(feature = "apfs")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferrosys::apfs::{Container, OpenOptions, Reader, VolumeSelector};

let container = Container::open(std::fs::File::open("disk.img")?)?;
for volume in container.volumes() {
    println!("{}: {}", volume.slot, String::from_utf8_lossy(volume.name()));
}

let options = OpenOptions::new().volume(VolumeSelector::Name(b"Data".to_vec()));
let mut reader = Reader::open_with(std::fs::File::open("disk.img")?, &options)?;
let node = reader.lookup(b"/Users/Shared/notes.txt")?;
print!("{}", String::from_utf8_lossy(&reader.read_data(&node)?));
# Ok(())
# }
# #[cfg(not(feature = "apfs"))]
# fn main() {}
```

## Capabilities

### The ext family

- **Resize-safe geometry**. You can grow an image in place later, and its descriptor table stays
  where it is. The writer places superblock and group-descriptor backups, and reserves GDT blocks
  for the growth. The grow reservation decides how many: none, enough for a target size, or as many
  as the format allows within a share of the filesystem. The block size can be 1024, 2048, or 4096.
- **Tunable geometry**. The inode count can follow a bytes-per-inode ratio or be an exact value.
  The space reserved for the super-user is a percentage to two decimal places, exact to the
  block. A volume label can be up to sixteen bytes. If you leave one of these out, it defaults to
  what the size implies.
- **Every file type**. An image can have regular files, directories, fast and slow symlinks, hard
  links, and character device, block device, FIFO, and socket nodes. Each one keeps its
  ownership, its mode bits, and its access, change, and modification times to the nanosecond.
- **Extent trees of any depth**. As a file grows, its mapping spills from the inode into external
  extent nodes. Only the filesystem limits the size of a file.
- **Hash-indexed directories** (`dir_index`). A directory that outgrows one block gets an htree,
  ordered by the half-MD4, TEA, or legacy name hash. The image records the hash and the
  signedness of the bytes in a name, so the output doesn't depend on the build host. The reader
  looks a name up through an index, whichever tool built it. A scan reports a name that is filed
  under the wrong leaf.
- **Extended attributes and POSIX ACLs**. They are stored inline in the inode and in an external
  attribute block. That includes `security.capability`, SELinux labels, and
  `system.posix_acl_*`.
- **Metadata checksums** (`metadata_csum`, `metadata_csum_seed`). A crc32c covers the superblock,
  group descriptors, inodes, bitmaps, directory blocks, and attribute blocks. A checker can
  therefore detect corruption of the filesystem's own metadata.
- **A format-time journal** (`has_journal`). The writer puts a jbd2 v2 log in the journal inode,
  sized to fit the filesystem, so the kernel journals writes from the first mount.
- **Journal replay**. If a journal needs recovery, the reader replays it in memory and writes
  nothing. You can read the filesystem of a machine that crashed, and see what a mount would
  show.
- **Reading by a superblock copy**. If the first superblock and descriptor table are overwritten,
  you can open the filesystem by a copy further in. Its files are read from their inodes as they
  stand, and each inode is checked against its checksum. `superblock_copies` finds the copies in
  a region.
- **Files that no path leads to**. If a directory or the root is overwritten, `Reader::unreached`
  gives you the files it had, as a separate tree. Each file keeps its content and its metadata.
  It also keeps every name that a surviving directory still gives it.
- **Names that outlived their inodes**. If the inode tables are overwritten,
  `Reader::lost_names` finds the directory blocks that are left and gives you the names in them.
  Each name comes with its inode number and, if it's known, the directory it was in.
- **Files read from bad ranges**. Pass `OpenOptions::bad_ranges` the list of what an imager could
  not read. A read of any family then says which parts of a file came from those ranges. If a
  btrfs has another copy of a part, the read uses that copy. You get the same report for the
  records used to find a file, including its directory.
- **An orphan file** (`orphan_file`). The inodes that are waiting to be deleted are recorded in a
  dedicated file, so concurrent deletions don't have to share a list.
- **A robust reader**. It reads an image from any `Read + Seek` source, at any byte offset, such
  as a partition inside a whole-disk image. It bounds-checks every field, so a malformed image is
  a typed error. A strict conformance policy rejects anything that a conformant modern ext4
  wouldn't have.
- **A bounded scan**. A lenient scan goes through the whole image and collects every deviation as
  a typed anomaly. Each one becomes a `Finding`, a type that all the families share, and can be
  rendered as JSON, SARIF, or a table. The memory a scan allocates is limited by the bytes in the
  source, not by a count that the image claims. If an image could be hostile, use a scan.
- **Images from other tools**. The reader supports any inode size, including the 128-byte inode.
  It reads both the extent tree and the classic direct/indirect map that ext2 and ext3 use. It
  verifies a checksum against the object's own bytes, so it can read an object with a field that
  this crate doesn't model.
- **Descriptors in meta-groups**. The reader supports `meta_bg`, the descriptor layout that
  `mke2fs` uses on very large filesystems. A kernel can also convert a filesystem to it while
  growing it online.
- **Path lookup**. `lookup` resolves a path through symbolic links, starting from the image's own
  root.
- **Less common ext4 features**. The reader supports content kept in the inode (`inline_data`),
  attribute values kept in their own inodes (`ea_inode`), case-folded directories (`casefold`),
  and three-level directory indexes (`large_dir`). In a case-folded directory, a name has to be
  given as it is stored.
- **Multiple-mount protection** (`mmp`). The reader checks the block's magic and its checksum. A
  scan reports a record that a host or a running checker left in it.
- **Encrypted directories** (`encrypt`). You can read everything that is stored in the clear. The
  reader refuses an encrypted file's data, an encrypted directory's names, and an encrypted
  link's target, and the error says which. It never returns ciphertext as content.
- **Streaming writes**. `format_to` writes an image to any seekable destination, and only touches
  the blocks the filesystem uses. The file stays sparse, and the filesystem can be larger than
  memory. `format` collects the same bytes in memory. A source can return a file's contents as a
  handle instead of a buffer. The writer reads a handle one mebibyte at a time, so peak memory
  doesn't grow with the files.
- **Streaming reads**. `read_into` reads a range of a file, and `read_data_to` streams a file to a
  writer one window at a time. `walk_with` walks the tree lazily, and passes each entry to a
  callback that can read as it goes. Extracting a multi-gigabyte file takes a working set of
  memory, not the size of the file.
- **64-bit addressing**. Block numbers can go beyond 2^32, for filesystems larger than 16 TiB.

### The FAT family

- **A type that follows from the cluster count**. A driver works out which of the three types a
  volume is. It counts the clusters and compares the count with two thresholds. The planner solves
  that circular count the way the format's own reference computation does, and the result decides
  the type.
- **Cluster counts that drivers agree on**. Two mainstream drivers read two particular counts as
  two different filesystems, so the planner never writes a volume with either one. It declares the
  largest count that neither driver disputes, and leaves the few clusters in between unused.
- **Every geometry the format defines**. Sectors can be 512, 1024, 2048, or 4096 bytes. A volume
  has one or two file allocation tables. Its allocation unit can be up to 32 KiB, which is where
  the format's own guidance stops. The reserved, root, and table regions are cluster-aligned, so
  the data region begins on a cluster boundary. The filesystem describes the whole volume you
  give it.
- **Byte-reproducible output**. The volume serial number and the times in a directory entry are
  inputs, and dates are converted in UTC. Only those inputs get into the image.
- **Volume identity**. The label can be up to eleven bytes. It is upper-cased, checked against what a
  directory entry's name field can contain, and written to both the boot sector and the root
  directory. The media descriptor is an input, and must be one of the values the format defines.
  You can also set the partition's start offset, the disk geometry that the boot sector records,
  and the boot loader's own bytes.
- **A reader for any conformant volume with one or two tables, whatever wrote it**. It follows
  chains at all three entry widths. It reassembles long names, and matches each one to its short
  entry by checksum.
- **A whole-volume scan**. It reports what a checker would. It finds a copy of the allocation
  table that disagrees with the first, and a long name that belongs to no entry. It finds a chain
  that loops, or that two files both claim. It also finds clusters that are allocated but that
  nothing leads to.
- **An empty volume that matches the pinned `mkfs.fat`**. An empty FAT12, FAT16 or FAT32 volume is
  byte for byte what `mkfs.fat --invariant` from dosfstools 4.2 formats, except for two deliberate
  differences. Both must be given the same parameters, serial number, time, OEM name and boot
  code. The first difference is the hint in a FAT32 volume for where to look for a free cluster.
  This crate records the first free cluster, and `mkfs.fat` records cluster 2. The second is that
  if `mkfs.fat` rounds a volume down to whole tracks, this crate still describes all of it.

  The test `the_writer_is_byte_identical_to_the_baseline_at_every_type` and three beside it check
  this at every type, table count, cluster size, disk geometry and reserved-sector count.
- **The code page of short names**. No FAT volume records the code page its short names are
  written in. It depended on the machine and the moment each name was created. The code page is
  therefore an input, and the reader never guesses it. By default, the reader interprets nothing
  and returns the bytes as they are. Five single-byte OEM pages are built in, and you can supply a
  table for any other.
- **The clock that wrote the times**. A FAT volume records no time zone, so the reader takes its
  times as UTC. If you know the zone, or how far the clock was out, a `WriterClock` corrects each
  time. The zone can be a fixed offset, or a POSIX `TZ` rule with summer time. If a change of the
  clock leaves a time in doubt, the reader says so. An exFAT time with no zone is read the same
  way.

### The exFAT family

- **Byte-reproducible from one input**. An empty exFAT volume doesn't record a time anywhere. The
  volume serial number is the only value that a formatter would otherwise take from its
  environment. The only times in an image are the ones that come with your files.
- **An empty volume that matches the pinned `mkfs.exfat`**. An empty exFAT volume is byte for byte
  what `mkfs.exfat` from exfatprogs 1.4.3 formats. Both must be given the same size, sector size,
  cluster size, label, serial number and boot code. The test
  `an_empty_volume_this_crate_writes_is_byte_identical_to_the_baseline` checks this from 4 MiB to
  8 GiB, at sectors of 512 and 4096 bytes and clusters of 512 bytes to 128 KiB.
- **Name matching with the volume's own up-case table**. exFAT folds names for comparison through
  a table that each volume has in its cluster heap. The reader uses that table and not a copy of
  its own, so a lookup finds the same file that a driver would. The writer emits the mapping that
  the format recommends. The reader decodes whichever table it finds, compressed or literal, and
  checks it against its own checksum.
- **Timestamps with a time zone**. Each file has three times, and each one has a UTC offset stored
  beside it. The creation and modification times are stored to ten milliseconds, and the access
  time to two seconds. An instant therefore stays the same if the volume is read in a different
  time zone.
- **Consecutive runs with no chain in the allocation table**. A stream flagged `NoFatChain` takes
  a run of clusters that is worked out by arithmetic. The writer allocates every run that way. The
  reader reads both shapes, so a volume that another implementation chained through the table
  reads back identically.
- **An allocation bitmap that a scan checks**. The bitmap has one bit per cluster, and is written
  from the same planned allocation as the table. A scan checks it in both directions. It finds a
  cluster in use that no stream leads to, and a cluster that a stream occupies but that the bitmap
  calls free. A checker does not look for the second one.
- **A reader for any conformant volume, whatever wrote it**. It reassembles each entry set, checks
  it against its set checksum and name hash, and follows both shapes of run. Every field is
  limited to the range the format gives. A whole-volume scan collects each deviation as a typed
  anomaly.
- **Bounded lengths**. The reader limits every length in an image to what the volume could hold.
  The cost of a crafted field therefore depends on the bytes that are there, not on the number it
  claims.

### The btrfs family

This crate reads a whole btrfs, and writes one from a source tree:

- **The logical address space and its trees**. Every address in a btrfs is logical, and a chunk
  tree maps that space onto the device. The format has two layers, so there are two entry points.
  `Volume` is the map and the trees you read through it. `Reader` is the filesystem view built on
  it.
- **Verified metadata blocks**. The reader recomputes every block's checksum from the bytes that
  came off the device. It doesn't compare against a value re-serialized through this crate's own
  types, so a filesystem that another tool wrote verifies as itself. A block also records its own
  address and the filesystem it belongs to. The reader checks both against what it expected when
  it went to fetch the block.
- **Verified file data**. The filesystem has a checksum for each sector of file data, in a tree of
  its own, and you can check a file against them. This finds a file whose bytes decayed on the
  medium, even though the trees above it are entirely well-formed. No other family here has data
  checksums.
- **Every checksum algorithm the format defines**: crc32c, xxhash64, SHA-256, and BLAKE2b.
  Metadata and data are verified with whichever one the filesystem was formatted with.
- **Subvolumes as part of one tree**. A subvolume is mounted at a directory entry that points to a
  `ROOT_ITEM`. A walk continues across that boundary, and a path across it is a single path. A
  node identifies a subvolume and an inode together, because an inode number means nothing on its
  own.
- **Reads past a lost tree block**. If a block of a subvolume's tree doesn't read and has no other
  copy, a lenient read goes on without it. The read says which records the block held.
  `Reader::unreached` gives the files that such a block cut off from their paths, each under the
  name its own inode records.
- **An earlier root**. The superblock keeps the roots of its last four transactions.
  `RootChoice::Generation` reads the filesystem as one of them left it, as far as its blocks are
  still there. A block that a later transaction wrote over is refused, and a lenient walk goes on
  without it.
- **Checks for crafted images**. The items of a leaf must be packed the way the format packs them.
  An item's data must be inside its leaf, and that check uses 64-bit arithmetic on every target.
  Each step down a tree must go one level lower, and must not lead to a block already visited. A
  superblock copy that records another place as its own is caught too.
- **A whole source tree, written in one transaction**. The writer makes ten trees, and one more for
  each subvolume. Every block has a checksum, and so does every sector of file data. You choose
  which of the format's four algorithms to use. The extent tree records every allocated block with
  the tree that uses it. The writer also fills in every superblock copy the device has room for.
- **Subvolumes from your directories**. You choose which directories of the source become
  subvolumes, and which one a mount gets if it doesn't ask for one.
- **Sparse output**. The writer streams into a seekable destination, and only touches the blocks it
  uses. A volume far larger than memory therefore becomes a file that stays sparse.
- **Byte-reproducible from five inputs**. The five values that a formatter would conventionally
  invent are inputs, so two formats with the same parameters give the same bytes.

### The APFS family

This crate reads an APFS container, and writes one from a source tree:

- **A container of volumes**. `Container` gives you the checkpoint that macOS mounts, the object
  map, and every volume the container lists. `Reader` reads one volume as files. Choose the volume by
  name, slot, or identifier. Each volume is a separate filesystem, so you read one at a time.
- **Verified objects**. The reader recomputes each object's checksum from the bytes that came off
  the source. It also checks the object's type, its identifier, and the transaction that wrote it
  against the reference that led to it. A tree node's first key is checked against the key its
  parent has for it.
- **Name comparison**. A path finds the entry that is stored exactly as you wrote it. If there
  isn't one, it finds the entry that the volume takes as the same name. Two names are the same if
  their canonical decompositions are, with case folded if the volume folds case.
- **Snapshots as views**. You can list a volume's snapshots, with their transactions and
  identifiers. Open any one of them to read the volume as that snapshot keeps it.
- **An older checkpoint, or the newest**. If the newest checkpoint is damaged, macOS mounts the one
  before it, and so does the reader. `CheckpointChoice::Newest` reads the newest one instead, because
  the damage can be in a part that no file is read through. `CheckpointChoice::Transaction` reads
  any whole checkpoint that the container still keeps, and `Container::checkpoints` lists them.
- **Reads past a lost tree node**. If a node of the volume's file-system tree doesn't read, a
  lenient read goes on without it. The read says which records the node held. `Reader::unreached`
  gives the files that such a node cut off from their paths, each under the name its own inode
  records.
- **Compressed files**. If macOS compressed a file with zlib, LZVN, LZFSE or LZBITMAP, you get the
  file's original content. The same goes for a file it keeps as it is behind a one-byte marker.
  The content can follow the compression header or be in the resource fork. If this crate doesn't
  decode a compression type, it refuses the file and the error gives the type's number.
- **Refusals that say why**. The reader refuses an encrypted volume, a sealed one, a Fusion
  container, and a feature bit that this crate doesn't read. The error says what it would take to
  read them.
- **A scan that checks a volume against its own records**. It checks the superblock's counts, each
  directory's child count and each link count against the records. It checks each entry's type and
  hash against its inode and name, and each reference count against the inodes or streams that use
  it. It also reads every inode that a name leads to as a normal read would, but it does not decode
  the content.
- **A source tree for each volume**. `format` makes the container's first volume from the source you
  pass, and each other volume from its own source. A volume keeps every property its source has.
  That includes owners, modes, four times, hard links, device nodes, extended attributes, BSD
  flags, and a compressed file in its stored form. A name must be one that macOS would create.
  Identifiers are assigned the way `hdiutil` assigns them.
- **An empty container that matches `newfs_apfs`**. `plan_layout` places every object that a newly
  formatted container has, and `format` writes them in the same two transactions. For one volume,
  every block is the one `newfs_apfs` writes into a file of that size and block size. This is true
  on macOS 14, 15, 26 and 27. The test
  `every_container_newfs_apfs_formatted_is_written_as_it_wrote_it` checks 7,390 of them.
- **Container options as inputs**. The identifiers and the one instant are inputs, so two formats
  with the same options give the same bytes. Each volume can fold case or keep it, and a container
  can have as many volumes as it has slots for.
- **A container sized to its contents**. `FormatPlan::fit` finds a container that fits your source,
  with as much free space as you ask for. It plans candidate sizes, and places every volume's
  content into each. The content fits at the size it returns, and does not fit at one block less.

### Records, partitions and deleted files

- **A manifest of an image**. `Manifest` records an image by its length and SHA-256, and every
  entry it was made from or contains, as one JSON object per line. You can check a later run
  against it.
- **A chosen part of a tree**. `choose` takes a list of paths and gives a `TreePart`, and
  `FsTree::keep_to` holds a reader to it. A sink then writes those paths, and the directories above
  them.
- **File digests**. `Digest` computes the SHA-256, SHA-1 or MD5 of the bytes written to it. These
  are the digests that a record can identify a file by.
- **The partitions of a whole disk**. `partition::locate` reads a GPT, an MBR or an Apple partition
  map. Use a partition's offset and length to open the filesystem in it.
- **Deleted files on a FAT or exFAT volume**. Each reader's `walk_deleted` finds the entries that a
  deletion left behind. It says which of their clusters are free, and you can read what they
  contain.

## Features

There are fourteen features, and the first five are the filesystem families. The default build
includes the first four families and the three decoders they use. It can read what a Linux kernel
mounts, including a compressed btrfs root. To add APFS, enable it along with the decoders for a
Mac's compressed files: `--features apfs,lzvn,lzfse,lzbitmap`. If you turn the default features
off, you only get the families you name.

| Feature | Default | The module it adds |
|---|---|---|
| `ext` | on | The whole ext surface, under `ext`: the formatter, the reader, the feature model, and the on-disk structures |
| `fat` | on | The FAT12, FAT16, and FAT32 formatter, reader, geometry planner, on-disk structures, and classifier, under `fat` |
| `exfat` | on | The same set for exFAT, under `exfat` |
| `btrfs` | on | The btrfs reader, logical address space, B-trees, geometry planner, writer with subvolumes, on-disk structures, and classifier, under `btrfs` |
| `apfs` | off | The APFS container and volume reader, snapshots, scan, geometry planner, formatter, on-disk structures, and classifier, under `apfs`. It depends on `ferrosys-ucd`, under Unicode-3.0 |

There is one feature per *family* and not one per format, because the formats in a family are one
lineage and share their on-disk structures. exFAT is a separate family and not a fourth FAT. It
shares the name but none of the bytes.

You can also turn every family off. The build then only has the parts that belong to no family: the
`crc32c` primitive, the source and extraction vocabulary, `detect` and `partition`. `detect` says
which filesystem is in an image, and `partition` lists a whole disk's partitions. This build has no
family code at all, and only depends on `thiserror`. Use it if you want to classify images without
reading them.

### Decoder features

Six more features are each for one compression algorithm. A build needs the matching feature to
read a file that is stored that way:

- btrfs extents use `zlib` for DEFLATE, `lzo` for LZO1X, and `zstd` for Zstandard. All three are
  in the default build.
- APFS compressed files also use `zlib`. The others are `lzvn` for LZVN, `lzfse` for LZFSE, and
  `lzbitmap` for LZBITMAP, and you enable those three along with `apfs`.

Each of these features has the name of an algorithm and not of a family. An encoding is a property
of the bytes, not of the format around them. btrfs and APFS are the families here that store bytes
that way.

If your build names its own features, name a decoder beside the family: `--features btrfs,zstd`.
Without the decoder for the algorithm a file was stored with, a build refuses that *file*, and the
error says which algorithm it is. A filesystem can also advertise an algorithm in its feature
word. A build without a decoder for that algorithm refuses the whole *filesystem*, because that is
what the feature word means.

`lzo` and `lzbitmap` add no dependency, because their decoders are in this crate. `zlib` adds
`miniz_oxide` and `zstd` adds `ruzstd`. Both are only used for decoding, and no other feature uses
them. `lzvn` and `lzfse` add `ferrosys-lzfse`, whose decoders are derived from Apple's lzfse
project and are under its BSD-3-Clause license. `lzfse` also turns `lzvn` on, because an LZFSE
stream has LZVN blocks among its own.

You don't need a decoder to verify checksums. The checksums in a filesystem cover the bytes it
stored, so a compressed extent is verified without being expanded.

### Archive, directory and serialization features

The last three features are off by default, and none of them belongs to a family. A source can feed
any family the writer makes, and a sink can take any family the reader opened. For example,
`--no-default-features --features fat,dir` can format a FAT volume from a directory tree and
extract one back, with no ext code compiled. The three features are:

- **`tar`**. `ArchiveSource` builds a filesystem from a tar stream, with its PAX timestamps,
  `SCHILY.xattr.*` attributes, and `SCHILY.acl.*` ACL records. `ArchiveSource::from_path` leaves
  each member's bytes on disk until that file is placed. `ArchiveSink` writes a filesystem back
  out as a tar stream, and streams each member.
- **`dir`**. `DirectorySource` makes a filesystem from a directory tree on your machine. It keeps
  modes, ownership, all three times, symlinks, hard links, device, FIFO and socket nodes, and
  extended attributes with their POSIX ACLs. It reads each file's bytes as that file is placed,
  and has no descriptor open for the file in between. The tree can therefore have any number of
  files. `owner(uid, gid)` replaces the host's ownership, which is what you want in a build that
  does not run as root.
- **`dir`, reading back**. `DirectorySink` writes a filesystem back out as a tree. It creates each
  directory and then opens it, so a name in the image can never lead to a place outside the
  destination. Both types read or write Linux's metadata and attributes, so they are built on
  Linux. On other platforms the feature compiles to nothing. `ArchiveSource` and `ArchiveSink` are
  the portable way to describe and emit a tree.
- **`serde`**. This adds `Serialize` to the findings types (`Finding`, `FindingReport`,
  `Severity`, `Family`), the `FidelityReport`, and `Usage`. It also adds it to each family's scan
  types (`ScanReport`, `Anomaly`, `Category`) and planned geometry (`Layout`, `FatLayout`,
  `ExfatLayout`, `BtrfsLayout`, `ApfsLayout`, and their parts), and to ext's feature model
  (`FeatureSet`, `Profile`). A closed set serializes as the word the crate prints for it, and a
  flag word as the on-disk word it wraps. The crate's own `to_json` and `to_sarif` emitters are
  unaffected, and stay the schema-versioned canonical form.

## Safety

An automated check enforces each of these four claims.

**Every crate is Rust.** Every crate in a build of the library builds from Rust, for every feature
and every target. None of them links a native library, and none depends on a tool that compiles C.

**This workspace forbids `unsafe`.** `ferrosys`, `ferrosys-ucd`, `ferrosys-lzfse` and
`ferrosys-cli` each declare `#![forbid(unsafe_code)]` at their root. No item in a crate can
override that level.

**What each feature adds.** Features add other crates to a build, and some of those crates use
`unsafe`. The table counts a Linux build of the library with no other feature on. A dependency's
derive macros run while the build compiles, so they aren't counted among the crates it is made of.

<!-- readme-facts: the table below is generated by ci/readme-facts.py -->

| Features | The crates they add | `unsafe` |
|---|---|---|
| every build | `thiserror` | None in the source of `thiserror` |
| `ext`, `fat`, `exfat`, `btrfs`, `lzo`, `lzbitmap` | none | |
| `apfs` | `ferrosys-ucd` | Forbidden in `ferrosys-ucd` |
| `tar` | `cfg-if`, `filetime`, `libc`, `tar` | Used in `filetime`, `libc`, `tar`. None in the source of `cfg-if` |
| `dir` | `bitflags`, `linux-raw-sys`, `rustix` | Used in `bitflags`, `linux-raw-sys`, `rustix` |
| `zlib` | `adler2`, `miniz_oxide` | Forbidden in `adler2`, `miniz_oxide` |
| `zstd` | `ruzstd` | Used in `ruzstd` |
| `lzvn`, `lzfse` | `ferrosys-lzfse` | Forbidden in `ferrosys-lzfse` |
| `serde` | `serde`, `serde_core` | Used in `serde`, `serde_core` |

The default build adds `adler2`, `miniz_oxide` and `ruzstd`, and of those `ruzstd` uses `unsafe`.

<!-- readme-facts: end of the generated table -->

**Malformed input is an error.** The fuzz targets in `crates/ferrosys/fuzz` pass arbitrary bytes to
each family's reader and scan, to detection, to the partition locator, and to the tar source. A
target fails on a panic, an out-of-range read, or an allocation sized from a number the input
claims. CI runs every target over its seeds. If an image declares a length, the reader checks it
against what the image could hold before it allocates anything for it.

## Command line

[`ferrosys-cli`](https://crates.io/crates/ferrosys-cli) is this crate as a command. It installs the
`ferrosys` binary, which has five subcommands: `format`, `inspect`, `extract`, `detect`, and
`identity`.

## Documentation

The [guide](https://gregordinary.github.io/ferrosys/) introduces the library step by step, and the
[API reference](https://gregordinary.github.io/ferrosys/api/) documents every public item.

## License

Licensed under either of Apache License, Version 2.0 or the MIT license, at your option.
The LZBITMAP decoder reads the layout libzbitmap decodes, and the hashes of an ext filesystem
follow ext4-view and FreeBSD's ext2fs. `THIRD-PARTY-NOTICES` has their notices in attribution,
and [PROVENANCE.md](PROVENANCE.md) says what each part of the crate is written from.

The `apfs` feature depends on `ferrosys-ucd`, whose tables are data from the Unicode Character
Database, distributed under the Unicode License v3. The `lzvn` and `lzfse` features depend on
`ferrosys-lzfse`, whose decoders are derived from Apple's lzfse project, distributed under the
BSD-3-Clause license. Each of those crates has its own license.
