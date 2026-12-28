# Formatting and reading images

`ferrosys` has two halves: a formatter that writes a filesystem image, and a reader
that parses one back. Each filesystem family lives in a module of its own. `ext` covers
ext2, ext3, and ext4, `fat` FAT12, FAT16, and FAT32, `exfat` exFAT, and `btrfs` btrfs, and
each writes and reads its formats. `apfs` reads and writes an APFS container, behind the
`apfs` feature, which the default build leaves out.

A third vocabulary belongs to neither half and lives at the crate root. It describes a
directory tree, reports what a format could not hold, and says what an image is.

Most of this page is the ext family, which is the one with the fullest surface. The
sections on FAT, exFAT, btrfs, and APFS say what differs for each.

## Describing the contents

A `TreeBuilder` collects the entries to place in the filesystem, each with its ownership,
mode, and times. Those entries are directories, files, symlinks, hard links, device, FIFO
and socket nodes, and their extended attributes. The root directory and `/lost+found`
always exist. Adding either describes it, and adding to `/lost+found` fills it:

```rust
# extern crate ferrosys;
use ferrosys::ext::{Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
    .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), Metadata::new(0o644, time))
    .symlink(b"/etc/mtab".to_vec(), b"/proc/self/mounts".to_vec(), Metadata::new(0o777, time))
    .directory(b"/bin".to_vec(), Metadata::new(0o755, time))
    .file(b"/bin/busybox".to_vec(), vec![0x7f, b'E', b'L', b'F'], Metadata::new(0o755, time))
    .hardlink(b"/bin/sh".to_vec(), b"/bin/busybox".to_vec(), Metadata::new(0o755, time));
# let _ = source;
```

Order of addition does not matter, because inode numbers are assigned in sorted path
order. Every parent directory must be present somewhere in the source. An input the format
cannot represent is a typed error rather than a silently dropped entry. A name over 255
bytes and a hard link to a directory are two such inputs.

The builder also places device, FIFO, and socket nodes and attaches extended
attributes and POSIX ACLs. `xattr` applies to the entry added just before it, and
an ACL is encoded with `Acl::encode` and attached under its `system.posix_acl_*` name:

```rust
# extern crate ferrosys;
use ferrosys::{Acl, AclEntry, AclQualifier, Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let acl = Acl::new(vec![
    AclEntry { who: AclQualifier::UserObj, perm: Acl::READ | Acl::WRITE | Acl::EXEC },
    AclEntry { who: AclQualifier::User(1000), perm: Acl::READ | Acl::EXEC },
    AclEntry { who: AclQualifier::GroupObj, perm: Acl::READ | Acl::EXEC },
    AclEntry { who: AclQualifier::Mask, perm: Acl::READ | Acl::EXEC },
    AclEntry { who: AclQualifier::Other, perm: Acl::READ | Acl::EXEC },
])
.unwrap();
let source = TreeBuilder::new()
    .directory(b"/dev".to_vec(), Metadata::new(0o755, time))
    .char_device(b"/dev/null".to_vec(), 1, 3, Metadata::new(0o666, time))
    .file(b"/ping".to_vec(), b"ELF".to_vec(), Metadata::new(0o755, time))
    .xattr(b"security.capability".to_vec(), vec![0u8; 20])
    .directory(b"/srv".to_vec(), Metadata::new(0o755, time))
    .xattr(Acl::ACCESS_NAME.to_vec(), acl.encode());
# let _ = source;
```

A Linux kernel reads the lists ext and btrfs store. Those two families write each list as
the kernel leaves it after the same `setxattr` call. An image therefore carries the mode and
the lists a running system would.

An access list's bits become the mode's permission bits, the group bits taken from its mask
entry. A list that names no one beyond the owner, the owning group and other is the mode
alone, and is not stored. Only a directory carries a default list. The `/srv` above is
therefore written with mode `0755`, and keeps the list.

An ext filesystem stores an attribute's namespace as an index, and the namespaces with one
are `user.`, `trusted.`, `security.` and `system.`. A name outside them is refused as
`ModelError::XattrNamespaceNotHeld`, naming the entry and the attribute. Set
`FormatOptions::accepted_loss` to hold `Property::ExtendedAttributes` and the format drops
that attribute, keeps the entry's others, and lists the entry in `FormatPlan::fidelity`.
The name `system.data` is the format's own, for a file's inline content, and is refused and
dropped the same way. So is every attribute of a feature set without `ext_attr`.

Each entry's access, change, and modification times default to the one timestamp
passed to `Metadata::new`. `Metadata::with_times` sets them independently. A
fixed-time option on the format call overrides every entry's times for
byte-reproducible output regardless of the source.

`Metadata::with_birth_time` states when the entry was created. Every family's format has a
field for one, and writes the modification time there for an entry that states none. A host
directory, an archive and a `TreeBuilder` state none unless the caller sets one. A tree read
from an image states the one its format records. A family whose field cannot hold the
instant refuses it, as it refuses any other time. APFS refuses one before 1970, which macOS
will not read.

An ext inode of 128 bytes has no creation field, nor one for the part of a time below a
second. It refuses each until `accepted_loss` holds `Property::BirthTime` or
`Property::TimePrecision`. The first drops the creation time, and the second keeps each time's
whole second.

With the `tar` feature enabled, an `ArchiveSource` parses a tar archive into the same
entries a `TreeBuilder` produces. The rest of the pipeline is therefore identical. It reads
the archive's PAX timestamps, `SCHILY.xattr.*` attributes, and `SCHILY.acl.*` ACL records.

GNU tar's `--acls --xattrs` writes each list twice, as the binary `system.posix_acl_*`
attribute and as `SCHILY.acl.*` text. The binary record is the list then, since its ids are
the ones the source filesystem held. A text record on its own names some users and groups by
name. Each name resolves through the archive's own `etc/passwd` and `etc/group`. Where the accounts are defined elsewhere, such as in
another layer, `from_reader_with_names` and `from_path_with_names` take an `AccountNames`
table that is consulted first.

It has two constructors, and they differ only in where a regular file's *contents*
live. `ArchiveSource::from_reader` takes any stream and reads every body into memory.
`ArchiveSource::from_path` opens the archive itself, records where each body lies, and
reads it only when that file is placed, a mebibyte at a time. A format then needs one
mebibyte rather than the sum of every member. Both write byte-identical images.

The handles keep the archive open, so it must not be modified in place until the format
finishes. Replacing it by writing a new file and renaming it over the old one is safe,
because the original inode stays readable.

With the `dir` feature enabled, a `DirectorySource` walks a directory tree on this machine
into the same entries. The directory it is pointed at becomes the filesystem root, and
everything under it keeps its path relative to that. What comes across is:

- Modes, ownership, and all three times to the nanosecond.
- Symlinks, recorded and never followed.
- Hard links, and device, FIFO and socket nodes.
- Extended attributes with their POSIX ACLs.

Those ACLs are carried in the version-2 form the syscall boundary speaks, and narrowed by
whichever family the tree is written to.

The metadata and the extended attributes the walk reads are Linux's, so `DirectorySource`
is built on Linux. On another platform the feature compiles and the type is absent, and
`ArchiveSource` is the portable way to describe a tree. Everything else the crate does is
the same everywhere: planning, writing, reading, and scanning.

```rust,ignore
# extern crate ferrosys;
use ferrosys::DirectorySource;
use ferrosys::ext::{FormatOptions, format_to};

// A build that does not run as root records its own uid on every file it walks, so the
// override is what makes the image root-owned.
let source = DirectorySource::from_path("staging/rootfs")?.owner(0, 0);
let out = std::fs::File::create("rootfs.img")?;
format_to(source, 512 << 20, options, out)?;
```

The walk sorts its entries by path and its attributes by name. Where several names share an
inode, the first in that sorted order carries the file and the rest become hard links to
it. The same tree therefore walks to the same entry list, whatever order the host listed
its directories in.

Each file's bytes are read as that file is placed, and no descriptor is held in between. A
tree can hold any number of files, and each is read a mebibyte at a time.

The times on those entries are the host's, and two of the three move under the host's feet.
A walk reads every directory and every symlink to learn what it holds, and a host that
maintains access times records that read. Reading a tree is therefore itself enough to
change what the next walk of it records. The change time moves whenever anything sets a
mode, an owner, or a link count, which is what staging a tree does. Only the modification
time tracks the file's contents.

`times_from_modification` is what makes those times the walk's rather than the host's:

```rust,ignore
# extern crate ferrosys;
use ferrosys::DirectorySource;

let source = DirectorySource::from_path("staging/rootfs")?
    .owner(0, 0)
    .times_from_modification();
```

Each entry's modification time then stands in for its access and change times. One tree
therefore walks to one image however many times it has been read or restaged. Every file
keeps the modification time that describes it. That is the clamp for a build that
wants both reproducible bytes and per-file times. `FormatOptions::fixed_time` is the clamp
for one that forces every inode to a single time instead, and gives up per-file times to do
it.

### A tree from an image

An `ImageSource` turns a tree this crate reads into a source. Hand it any family's reader, and
another family's format writes the same tree:

```rust
# extern crate ferrosys;
use std::io::Cursor;
use ferrosys::apfs::{FormatOptions, Reader, VolumeName, VolumeRequest, format};
use ferrosys::{ImageSource, Metadata, Synthesis, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let tree = TreeBuilder::new()
    .directory("/etc", Metadata::new(0o755, time))
    .file("/etc/hostname", "ferrosys\n", Metadata::new(0o644, time));
let options = ferrosys::ext::FormatOptions::new([1; 16], time, [2; 16]);
let ext = ferrosys::ext::format(tree, 32 << 20, options)?;

// The ext filesystem's tree, written again as an APFS volume.
let reader = ferrosys::ext::Reader::open(Cursor::new(ext.into_bytes()))?;
let source = ImageSource::read(reader, &Synthesis::default())?;
assert!(source.fidelity().is_faithful());
let volume = VolumeRequest::new(VolumeName::new("Copy")?, [0x22; 16]);
let apfs = format(source, 64 << 20, FormatOptions::new([0x11; 16], time, volume))?;

let mut reader = Reader::open(Cursor::new(apfs.as_bytes()))?;
let node = reader.lookup(b"/etc/hostname")?;
assert_eq!(reader.read_data(&node)?, b"ferrosys\n");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Each entry the walk meets comes back as the entry that writes it again. That is its path, its
kind, its owner, mode and times, its birth time where the format records one, and its extended
attributes. A second name for a node is a hard link to the first name the walk met.

A regular file's content is an `ImageFile`, which reads the file from the image when a format
places it. A source over a large image therefore holds its entries' records and none of their
bytes. The image must stay unchanged until the format finishes.

A family whose format records no owner or mode fills one from the `Synthesis` the caller
hands it. `ImageSource::fidelity` names each value filled that way, entry by entry, so a
caller knows which values the image never held.

An entry read from an APFS volume also carries its `Darwin` part. That is its BSD flags and,
for a compressed file, the form its content is stored in. APFS writes both. Every other
family names the flags as `Property::BsdFlags`:

- An ext filesystem or a FAT or exFAT volume writes the tree without them once
  `accepted_loss` names the property. Until then it refuses them, naming the entry.
- A btrfs filesystem refuses them as `ModelError::BsdFlagsNotHeld`, naming the entry.
- Clearing an entry's `darwin` field writes the tree without them on any family.

A compressed file's content is its decoded bytes, so every family writes the file whole.

### Composing sources

A `LayeredSource` puts one source over another, so a later layer's entry replaces an
earlier layer's at the same path. This is the shape an image build takes when a base tree
is customized. A root filesystem comes from an archive, configuration goes over it, and
computed files go over that. The layers need not be of the same kind:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{ArchiveSource, DirectorySource};
use ferrosys::LayeredSource;

let source = LayeredSource::new()
    .layer(ArchiveSource::from_path("rootfs.tar")?)
    .layer(DirectorySource::from_path("overlay/etc")?)
    .layer(computed_files);
```

A path in more than one layer takes the last layer's entry whole. Its kind, metadata, and
extended attributes replace the earlier set rather than merging with it name by name.

A directory is the case worth knowing. Naming it again sets its mode, ownership, and times.
Its *contents* are separate entries at their own paths, so the layers' contents merge and a
configuration layer is additive. Replacing a directory with something that is not one is
different. The entries beneath it would have nowhere to live, so they are dropped with it.

Paths are compared as the model compares them, so `/etc/hostname` and `//etc//hostname` are
one path and the second does replace the first.

A layer states what is present. Taking a path out is a step of its own, `remove`, over what
the layers so far compose. The path goes with everything beneath it, and a later layer can
place it again:

```rust,ignore
# extern crate ferrosys;
let source = LayeredSource::new()
    .layer(ImageSource::read(reader, &Synthesis::default())?)
    .remove("/usr/share/doc")?
    .layer(DirectorySource::from_path("overlay")?);
```

A path nothing composed holds is `RemovalError::NotHeld`, so a misspelled removal is an
error. A name is what goes, and a file with another name keeps it. Take a file whose own name
is removed while a hard link elsewhere names it. The first of its remaining names in path order
holds the file, and the other names link to that one. A layer replacing a file's name, or a
directory, treats the names it displaces the same way.

A file's contents are a `FileContent`: `Owned` bytes, a `Range` of a host file, or an
`Image` file in an image this crate reads. All three coexist in one entry list. That is what
lets a caller take an archive-backed list and replace one entry's contents with bytes it
computed. Every other entry stays on disk.

`TreeBuilder::file` takes anything that converts into one. A `Vec<u8>`, a `String`, a
borrowed `&[u8]`, `&[u8; N]`, or `&str` is copied into the entry. A `FileRange` names host
bytes and reads them when the file is placed. `FileContent::read` hands back a `Cow`. Owned
bytes are therefore borrowed rather than copied, and a format never holds two copies of one
file.

A `FileRange` comes in two forms. `FileRange::new` carries an open descriptor, shared, so
a hundred ranges into one archive cost one descriptor. `FileRange::at_path` carries the
path alone and opens it for each read. That is what lets a source name a range in each of
a hundred thousand separate files. Either way the bytes are read when the file is placed,
so the file must not be modified in place before the format finishes.

## Formatting

`format` takes the source, the image size, and the identity and grow inputs in
`FormatOptions`. The **maximum grow target** sizes the reserved
group-descriptor-table blocks. It is the largest size the image can later occupy:

```rust
# extern crate ferrosys;
use ferrosys::ext::{FormatOptions, GrowReservation, Metadata, Timestamp, TreeBuilder, format};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), Metadata::new(0o644, time))
    .directory(b"/etc".to_vec(), Metadata::new(0o755, time));

let uuid = [0x11; 16];
let hash_seed = [0u8; 16];
let mut options = FormatOptions::new(uuid, time, hash_seed);
// Reserve descriptor blocks to grow online up to 32 GiB.
options.grow = GrowReservation::UpTo(32 << 30);

let image = format(source, 64 << 20, options).expect("format a 64 MiB image");
assert_eq!(image.as_bytes().len(), 64 << 20);
```

The returned `Image` exposes the bytes directly (`as_bytes`, `into_bytes`) or
streams them to any writer (`write_to`) — for instance
`image.write_to(std::fs::File::create("rootfs.img")?)`.

`FormatOptions` also carries the block size (through its feature set: 1024, 2048,
or 4096 bytes), the journal size, and how directory names hash. The hash is an algorithm
and a signedness, which decides whether a name's bytes are read as signed or unsigned. The
image records both, so a reader reproduces a name's hash from the image rather than from
its own host.

The feature set is the source of truth for which family an image is, and a
`Profile` is the two-way lens over it. `FormatOptions::profile(Profile::Ext2)`
seeds the whole set from the ext2, ext3, or ext4 baseline, which is the words `mke2fs -t`
writes, and is chainable from `new`. Set individual features on `feature`
afterward to depart from it. `Profile::of(feature)` names the family a set
classifies to, which is what `Reader::profile` reports for an image on the way
back in.

A feature word is a promise about the structures the filesystem carries. The words and the
bytes written under them therefore have to agree. `FeatureSet::validate` refuses a set that
contradicts itself before any planning happens. Three such sets are these:

- `metadata_csum_seed` without the checksums it seeds.
- `orphan_file` without the journal its entries are written through.
- `resize_inode` at a 4096-byte block without `large_file`, since the resize inode is
  itself a file of 4 GiB.

A source the set cannot describe is refused the same way, and names the entry. Two such
sources are extended attributes without `ext_attr`, and a regular file of
`LARGE_FILE_MIN_SIZE` or more without `large_file`. The attributes are dropped where
`accepted_loss` holds `Property::ExtendedAttributes`, and `FormatPlan::fidelity` lists each
entry that lost one. The file is refused whatever is accepted. Every feature the image carries
is one the set names.

### Pinning a feature set across versions

Images are byte-reproducible. The UUID, the timestamps, and the hash seed are inputs, so
the same source and the same options write the same bytes within a release.

`FeatureSet::DEFAULT`, `EXT2`, and `EXT3` name the same feature words in every release.
`FeatureSet::LATEST` tracks what a current `mke2fs` writes for ext4, so it can gain a
feature in any release. Name `LATEST` when parity with the current tool is what you want,
and `DEFAULT` when a fixed set of features is. The bytes written under any of them can
differ from one release to the next.

To record exactly what a build resolved to, `FeatureSet::pin` emits the whole set as one
canonical document. It carries every feature word twice over, as exact bits and as readable
names. It also carries the block and inode sizes that a feature-name list would omit:

```text
ferrosys-feature-pin 1
compat 0x0000103c has_journal ext_attr resize_inode dir_index orphan_file
incompat 0x000022c2 filetype extent 64bit flex_bg metadata_csum_seed
ro_compat 0x0000046b sparse_super large_file huge_file dir_nlink extra_isize metadata_csum
block_size 4096
inode_size 256
```

Record it verbatim and compare it string for string on the next build. A difference is
drift in the on-disk layout, surfaced as a diff a person reads rather than as changed
image bytes nobody notices. `FeatureSet::EMPTY` is the base to replay a recorded list of
feature names back through `with_feature`. That is how the readable half of a pin is
checked against the exact half.

The feature set is five of the decisions that move bytes, and not the only five. These move
them too, and none of them appears above:

- The grow reservation.
- The inode count.
- The reserved share.
- The error behavior.
- The journal size.
- The two hash choices.

A build that changed one would therefore produce a different image under an identical
feature pin.

`errors` is the least visible of them. It reaches neither the feature words nor the
geometry, so nothing else records it at all.

Three documents cover the whole format, split by *why each one changes*:

| Document | What it holds | When it changes |
| --- | --- | --- |
| `FormatOptions::policy_pin` | feature set, grow, inodes, reserved, errors, journal, hash choices, whether times are clamped, the losses accepted | only when the contract changes |
| `FormatOptions::identity_pin` | uuid, time, hash seed, label, the clamped time | every image, by design |
| `FormatPlan::geometry_pin` | block and inode counts, group table, reserved GDT, journal length | with the filesystem's size |

Each is a self-contained document with its own version line. A builder therefore records
the ones it wants, and never has to slice a section out of a larger one.

**The policy pin is the one to record and compare**. Nothing in it varies with the image.
A builder writing many images from one set of constants therefore gets one policy pin for
all of them. An empty diff between two images' recorded pins therefore says they were built to the
same contract. A non-empty diff always means something changed:

```rust
# extern crate ferrosys;
use ferrosys::ext::Timestamp;
use ferrosys::ext::FormatOptions;

let options = FormatOptions::new([0x11; 16], Timestamp::from_secs(1_700_000_000), [0; 16]);
assert!(options.policy_pin().starts_with("ferrosys-policy-pin 2\n"));
```

```text
ferrosys-policy-pin 2
compat 0x0000103c has_journal ext_attr resize_inode dir_index orphan_file
incompat 0x000022c2 filetype extent 64bit flex_bg metadata_csum_seed
ro_compat 0x0000046b sparse_super large_file huge_file dir_nlink extra_isize metadata_csum
block_size 4096
inode_size 256
grow max
inodes auto
reserved 500
errors continue
journal auto
hash_version half_md4
hash_signedness unsigned
timestamp_clamp none
```

No UUID, no timestamp, no label, no block count. Those change for reasons that are not
drift. An image is *meant* to have its own identity, and a filesystem sized to its
partition is *meant* to have its own geometry. Recording them beside the contract would
therefore make every comparison non-empty and worthless.

The identity pin exists for a caller that wants them anyway. Every field in it but
`fixed_time` is also a superblock field. A caller that can open the image it built need not
record the rest.

### Pinning what a name means, not just the name

A policy pin records the options *by name*. It moves when an option is renamed or its
default changes. It does not move when the formula behind one changes underneath an
unchanged name. `grow max` reads the same before and after a change to how much `Max`
reserves, while every block after the descriptor table moves.

Planning at a **fixed reference size** and pinning the result records what the formula
gives at that size:

```rust
# extern crate ferrosys;
use ferrosys::ext::{FormatOptions, FormatPlan, Timestamp, TreeBuilder};

// The size is the test's constant, not the build's, so this pin is the same for every
// image built to these options however large each one is.
const REFERENCE_SIZE: u64 = 512 << 20;

let options = FormatOptions::new([0x11; 16], Timestamp::from_secs(1_700_000_000), [0; 16]);
let reference = FormatPlan::new(TreeBuilder::new(), REFERENCE_SIZE, options)?;
let pinned = reference.geometry_pin();
assert!(pinned.starts_with("ferrosys-geometry-pin 1\n"));
assert!(pinned.contains("\nreserved_gdt_blocks 1024\n"));
# Ok::<(), Box<dyn std::error::Error>>(())
```

```text
ferrosys-geometry-pin 1
block_size 4096
total_blocks 131072
blocks_per_group 32768
first_data_block 0
group_count 4
inodes_per_group 8192
inode_table_blocks 512
total_inodes 32768
gdt_blocks 1
reserved_gdt_blocks 1024
flex_bg_size 16
max_grow_blocks 2149580800
reserved_blocks 6553
groups 4 crc32c 0xf3c00951
journal_blocks 4096
```

`reserved_gdt_blocks` is the line to notice. It is the descriptor headroom the grow
reservation sized, and every block after the descriptor table sits where it does because of
it. Pin the two documents together, the policy for the contract and one reference geometry
for what the contract resolves to. That catches a renamed option, and a re-computed one
that changes what the reference size resolves to.

The per-group placements are one line rather than one per group. That line is the count,
and a `crc32c` over every field of every group. A filesystem has as many groups as it has
room for, and a large one has millions. The document therefore stays a fixed size, while a
placement that moves still changes it.

Each document's first line carries its version, and that version moves whenever the same
inputs render differently. Two documents of the same version always mean the same thing. A
recorded pin that stops matching under the same version therefore records a change in what
was pinned, never in how it was rendered. A pin recorded under another version is recorded
again.

### Deciding everything before the destination is touched

A format writes only the blocks the filesystem uses, so every byte of the destination it
does not write must already read as zero. Creating the file, or truncating one that is
already there, is therefore part of formatting rather than something done beforehand. A run
that then failed would have destroyed what was at that path for nothing.

`FormatPlan` is the fallible half of a format as a value, and it is what makes that
impossible. `FormatPlan::new` takes the source, the size, and the options, and does every
piece of work that can fail. That is parsing the source, planning the geometry, building the
inode model and placing it into that geometry, and sizing the journal. What it returns
can only be written:

```rust,ignore
# extern crate ferrosys;
use ferrosys::ext::FormatPlan;

// Nothing has been opened yet; a failure here leaves whatever is at the path untouched.
let plan = FormatPlan::new(source, 512 << 20, options)?;
println!("{} blocks, {} inodes used", plan.layout().total_blocks, plan.used_inodes());

let out = std::fs::File::create("rootfs.img")?;
let layout = plan.write_to(out)?;
```

`format` and `format_to` both route through it, so there is one derivation of a layout
rather than two. `layout()` and `used_inodes()` report what the write will realize before
a byte is written. That is what a caller reporting a geometry, or deciding whether to
write at all, needs.

Three more fields tune what the size alone would decide, each defaulting to what the
size implies. `volume_name` labels the filesystem, up to sixteen bytes NUL-padded into
`s_volume_name`. `inodes` (an `InodeCount`) sets how many inodes it holds, as a
bytes-per-inode density or an exact count, overriding the size-driven default. A
density past what a group's bitmap indexes is refused rather than reduced. `reserved`
(a `ReservedRatio`) sets the share of blocks held back for the super-user, in exact
hundredths of a percent, defaulting to 5%.

### Sizing the filesystem to what goes in it

`FormatPlan::new` is told how large the filesystem is. `FormatPlan::fit` works it out
instead, from the source:

```rust,ignore
# extern crate ferrosys;
use ferrosys::Slack;
use ferrosys::ext::FormatPlan;

// A filesystem sized to the source, with a fifth of it still free.
let plan = FormatPlan::fit(source, options, Slack::Share(2000))?;
println!("{} bytes", plan.size_bytes());
plan.write_to(std::fs::File::create("rootfs.img")?)?;
```

There is no formula behind it. How much room a filesystem has left depends on four things:

- How many block groups it has.
- How large its inode tables are.
- How many descriptor blocks it reserves to grow into.
- How large a journal its size earns.

Every one of those follows from the size, so the answer is a fixed point. `fit` finds it by
planning candidate sizes and *placing* the source into each one. It uses the format's own
placement pass over a sink that keeps nothing. Nothing is estimated beside the writer. The
part of the writer that decides is what runs.

That is what backs the guarantee: **the size `fit` returns formats, and one block less does
not**. The search closes a bracket whose ends are both established by placing. It ends
holding a size that was placed successfully. It also holds the size one block below that,
which was not.

Fit is not monotone in size. A filesystem one block larger can need another block group, or
earn a larger journal, and so have less room than the one below it. The search goes back for
the sizes below such a step. It places the source into what it finds there.

`Slack` says how much must be left free once the source is written. A filesystem that just
holds a source has nothing left in it:

| | |
|---|---|
| `Slack::None` | nothing beyond the source |
| `Slack::Bytes(64 << 20)` | at least 64 MiB free, rounded up to whole blocks |
| `Slack::Share(2000)` | at least a fifth of the filesystem free, in hundredths of one percent, rounded up to whole blocks |

The measure is free blocks, the same count `s_free_blocks_count` carries. The super-user
reservation is separate accounting over the same blocks. A filesystem left a fifth free
under the default 5% reservation therefore leaves an unprivileged writer 15% of it.

The source is consumed once and the model built from it is kept, so a fitted plan writes
with no second walk of the source. That is also why there is no `minimum_size` function
taking a source of its own. `FormatPlan::fit(source, options, Slack::None)?.size_bytes()`
is that number, and it hands back the plan that produces it rather than throwing the work
away.

## Streaming a large image

`format` builds the whole image in memory. `format_to` instead writes it to any
seekable destination, touching only the blocks the filesystem uses. The destination
therefore stays sparse, and the image never exists in memory at once. It returns
the `Layout` the bytes realize:

```rust,no_run
# extern crate ferrosys;
use ferrosys::ext::{FormatOptions, GrowReservation, Timestamp, TreeBuilder, format_to};

let time = Timestamp::from_secs(1_700_000_000);
let size = 512u64 << 30; // 512 GiB
let mut options = FormatOptions::new([0x11; 16], time, [0u8; 16]);
options.grow = GrowReservation::UpTo(size);

let file = std::fs::File::create("big.img").unwrap();
let layout = format_to(TreeBuilder::new(), size, options, file).unwrap();
assert_eq!(layout.total_blocks, size / u64::from(layout.block_size));
```

Every byte of the destination that is not written must read back as zero, which a
freshly created file satisfies. Block numbers past 2^32 are written where the size
needs them, so a filesystem beyond 16 TiB addresses its blocks correctly.

Three things are held while the bytes stream out, and none of them is the image:

- **The entry list**, and the inode model built from it, for the whole run. This grows
  with the number of entries, not with their size.
- **One window of a file's contents, while it is placed**. How long a file's bytes are held
  depends on the source. An entry holding `FileContent::Owned` bytes holds them from the
  moment the source was built, so a list of them costs the sum of every file. A
  `FileContent::Range` is read at placement a mebibyte at a time, so a list of them costs
  one mebibyte however large the files are. `ArchiveSource::from_path` is what makes that
  difference for a tar source.
- **The allocator's used-block bitmap**, for the whole run, at one bit per filesystem
  block: `total_blocks / 8` bytes, 128 MiB for a 4 TiB image at a 4 KiB block.

So peak memory grows with the entry count and the block count. It never grows with the
image's size in bytes.

## A manifest of an image and its source

The same source and the same options make the same image, so the two together are a recipe
for it. A `Manifest` records both ends of that recipe: every entry of the source, with its
content's SHA-256, and the image's length and SHA-256. A later run is held to it without the
image being kept. List the entries before the format takes them:

```rust
# extern crate ferrosys;
use ferrosys::{Manifest, ManifestCheck};
use ferrosys::ext::{FormatOptions, Metadata, Source, Timestamp, TreeBuilder, format};

let time = Timestamp::from_secs(1_700_000_000);
let entries = TreeBuilder::new()
    .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
    .file(b"/etc/hostname".to_vec(), b"ferrosys\n".to_vec(), Metadata::new(0o644, time))
    .into_entries();

let mut manifest = Manifest::new(Vec::new());
manifest.record(|o| o.str("recipe", "rootfs, 64 MiB"))?;
manifest.source(&entries)?;
let image = format(entries.clone(), 64 << 20, FormatOptions::new([0x11; 16], time, [0; 16]))?;
manifest.digest("image", image.as_bytes())?;
let recorded = manifest.finish()?;

// Another run, from the same entries and options, holds to it line for line. It writes its
// manifest into a check of the recorded one.
let mut again = Manifest::new(ManifestCheck::new(&recorded[..])?);
again.record(|o| o.str("recipe", "rootfs, 64 MiB"))?;
again.source(&entries)?;
again.digest("image", image.as_bytes())?;
assert!(again.finish()?.finish()?.is_empty());
# Ok::<(), Box<dyn std::error::Error>>(())
```

The text is one JSON object a line. The first names the manifest's shape,
`MANIFEST_SCHEMA_VERSION`, and the crate's version. The rest come in the order they are recorded,
each written as it is, and `source` writes one line for each entry, in path order. `record` is
where the options your code formats with belong, so a changed option is a changed line.

`Manifest::digests` has one record an MD5, a SHA-1 or both beside each SHA-256, for matching a
record that names a file by one. `Digest` takes any one of the three from the bytes
written to it.

A `ManifestCheck` reads the recorded manifest beside the one written into it, and holds neither.
Its `finish` answers the lines that differ. `removed` holds the recorded lines the other lacks,
and `added` the lines it holds that the record does not. A changed file is two lines, its entry
before and after, beside the image's.

The two lists hold a mebibyte of text between them, and `more_removed` and `more_added` count the
lines past it. `any_version` lets another version of the crate have recorded it. A manifest
records no checker's verdict and no right to redistribute the image. Those are the caller's to
keep beside it.

## Formatting a FAT volume

The `fat` module writes FAT12, FAT16, and FAT32. That is the family the EFI System
Partition is, and the one with no POSIX fidelity at all. It is behind the `fat` feature,
which the default build carries.

**Which of the three a volume is follows from its cluster count and from nothing else.**
No FAT image records its type. Every driver counts the clusters and compares against two
thresholds. A formatter that computed the count differently from a driver would not
produce a mislabeled filesystem. It would produce one whose every chain resolved somewhere
else. `plan_layout` is therefore where the real work is, and `FatTypeRequest`
states what the derivation must *arrive at* rather than what to write down:

```rust
# extern crate ferrosys;
use ferrosys::fat::{FatType, FatTypeRequest, PlanRequest, plan_layout};

// A 512 MiB volume, laid out the way convention lays one out.
let layout = plan_layout(&PlanRequest::new(512 << 20))?;
assert_eq!(layout.fat_type, FatType::Fat32);

// Every field is a decision a materializer obeys, and they agree with each other:
// the cluster count is exactly what a driver derives from the rest.
let derived = (layout.total_sectors - layout.first_data_sector) / layout.sectors_per_cluster;
assert_eq!(derived, layout.clusters);

// A type the geometry cannot reach is a typed error rather than a near miss.
let too_small = PlanRequest::new(8 << 20).fat_type(FatTypeRequest::Exactly(FatType::Fat32));
assert!(plan_layout(&too_small).is_err());
# Ok::<(), Box<dyn std::error::Error>>(())
```

`format` and `format_to` write the volume. They take the same `Source` the ext writer does,
so one tree feeds either family unchanged:

```rust
# extern crate ferrosys;
use ferrosys::fat::{
    ClusterSize, FatType, FormatOptions, PlanRequest, Timestamp, VolumeLabel, format,
};
use ferrosys::{Metadata, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/EFI".to_vec(), Metadata::new(0o755, time))
    .directory(b"/EFI/BOOT".to_vec(), Metadata::new(0o755, time))
    .file(b"/EFI/BOOT/BOOTX64.EFI".to_vec(), b"MZ...", Metadata::new(0o644, time));

let options = FormatOptions::new(0x1234_abcd, time)
    .label(VolumeLabel::new("ESP")?)
    // A 2 KiB allocation unit. The request's own size is ignored — the size `format`
    // is asked for is the size it plans against.
    .plan(PlanRequest::new(0).cluster_size(ClusterSize::Sectors(4)));

let image = format(source.clone(), 64 << 20, options)?;
assert_eq!(image.layout().fat_type, FatType::Fat16);
assert_eq!(image.as_bytes().len(), 64 << 20);

// Root-owned with conventional modes and no links: nothing was lost putting it here.
assert!(image.fidelity().is_faithful());

// Two formats of the same tree are the same bytes: the serial number and the times
// are inputs, never read from the clock, and entries are placed in sorted order.
assert_eq!(image.as_bytes(), format(source, 64 << 20, options)?.as_bytes());
# Ok::<(), Box<dyn std::error::Error>>(())
```

An empty volume is `TreeBuilder::new()`, which places nothing.

`format_to` streams to any seekable destination on the same terms as the ext writer,
writing only the sectors the filesystem occupies. It hands back the `FormatPlan`, which
carries both the geometry and the account of what the format could not hold:

```rust,no_run
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, Timestamp, format_to};
use ferrosys::TreeBuilder;

let file = std::fs::File::create("esp.img")?;
let options = FormatOptions::new(0x1234_abcd, Timestamp::from_secs(0));
let plan = format_to(TreeBuilder::new(), 512 << 20, options, file)?;
assert_eq!(plan.layout().total_bytes(), 512 << 20);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`FormatPlan::new` is the same work without the write. It is for a caller that wants to know
whether a build will succeed, and what it will cost, before touching the destination.

`FormatPlan::fit` sizes a volume to its source instead, with a `Slack` of free clusters
left in it. `FormatOptions::hidden_sectors` records where a volume written into a partition
starts, and `disk_geometry` the sectors per track and heads its boot sector states.

Seven things about the format are worth knowing before choosing parameters.

### The volume label is a value, not a string

It is stored twice, in the boot sector and as an entry in the root directory. It lives in a
directory entry's name field, so it is one to eleven bytes and upper-cased. It cannot begin
with a space or contain the separators DOS reserved. `VolumeLabel` holds those rules in one
place.

A volume with no label leaves `FormatOptions::label` unset, and `VolumeLabel::new("")` is
`LabelError::Empty`. Such a volume carries the `NO NAME` placeholder in its boot sector, and
no entry at all. That is how a driver reports it as unnamed.

### Times are 1980 to 2107, at a two-second granularity

A FAT directory entry stores a date and a time in two sixteen-bit words, counting years
from 1980, and the seconds field counts two-second units. An instant outside that range is
a typed error rather than a value truncated into a plausible-looking one. The conversion is
UTC, so an image's bytes do not depend on where the machine that wrote it thinks it is.

### The allocation unit stops at 32 KiB

The format's own guidance is that a cluster of 64 KiB or more misbehaves. More than one
widely deployed driver holds a cluster's byte count in sixteen bits. A pinned cluster past
that is refused, and `ClusterSize::Auto`'s search stops there. A volume that no type fits
below the cap is therefore an error, rather than a cluster a driver will truncate. Reading
has no such limit.

### A directory holds 65,536 entries

The format bounds a directory's own size at 2 MiB: 65,536 entries of 32 bytes. Every entry
counts, so a long-name entry, `.`, `..` and the root's label each take one. A tree that puts
more in one directory is refused with `ModelError::DirectoryTooLarge`, at any volume size.
`--size auto` reports it rather than searching larger volumes. A FAT12 or FAT16 root is held
to its smaller fixed region as well.

A volume another tool wrote can hold a larger directory. The reader reads it whole, as a
Linux kernel does, and reports `ReadError::DirectoryTooLong`. A strict read refuses it, and
a scan names it.

### Two cluster counts are never written

A FAT volume of 4085 clusters or more is FAT16, and one of fewer is FAT12. The specification
warns that some drivers count a little differently, and asks a formatter to keep clear of the
dividing line. A driver that takes a FAT16 as FAT12 reads its allocation table through entries
of the wrong width. Every chain it follows then leads to the wrong place. Nothing in the image can tell
it otherwise, because the type is the count's alone.

So the planner writes neither 4085 nor 4086 clusters, and `mkfs.fat` writes neither as well. It
declares the largest FAT12 there is, and leaves the few clusters between unused. A request for
FAT16 at such a count is a typed error naming the range. Stepping down would produce a FAT12,
and there is nothing else to move.

### Names, and why an unrepresentable one is refused

Names are what a file is found by, so an unrepresentable one is refused rather than
substituted. Every name is stored as a long name unless it is already exactly its own 8.3
short name. What a driver shows is therefore what was asked for.

The short name beside a long one is the name itself where only the case of its letters was
lost reaching it. A name that loses anything else takes a numeric tail, as `mcopy` gives it:
`document (1).pdf` is `DOCUME~1.PDF`. The tail is the first one no entry of the directory is
named. So `document.pdf` beside it keeps `DOCUMENT.PDF`, and each of the two answers to its
own name alone.

The two case bits Windows NT put in byte 12 of a directory entry are left zero. The
format's own specification says that byte is reserved and must never be read. A name
carried only there reads back upper-cased on a driver that takes it at its word.

A name is a typed error in six cases:

- It is not valid UTF-8.
- It is empty.
- It is longer than 255 code units.
- It contains a path or wildcard separator.
- It ends in a dot or a space.
- Its directory has no numeric tail left to give its short name.

Two names in one directory that differ only in case are refused as well. A FAT lookup
ignores case, so they are one name to every driver that reads the volume.

### What a FAT volume cannot represent

Everything a FAT volume cannot represent is refused until the caller says otherwise.
Ownership, permission bits, the set-user-id bits, symbolic links, second names for a file,
device nodes, and extended attributes have no field at all. A build that would lose one of
those fails, naming the entry and the property, until it is named in an `AcceptedLoss`. The
`FidelityReport` then says exactly what went, entry by entry.

A property counts as lost when the value a read gets back is not the value that was stated.
That is narrower than "the format has no field for it". A tree owned by root with `0644`
files and `0755` directories goes in and comes back out unchanged. Those are the values
`Synthesis` fills in for a filesystem that records none.

```rust
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, Timestamp, format};
use ferrosys::{Direction, Metadata, Property, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .file(b"/plain".to_vec(), b"x", Metadata::new(0o644, time))
    .file(b"/run.sh".to_vec(), b"#!/bin/sh\n", Metadata::new(0o755, time));

// The executable bit has nowhere to go, so the build refuses and names it.
let options = FormatOptions::new(0x1234_abcd, time);
assert!(format(source.clone(), 8 << 20, options).is_err());

// Accepted, it goes through and the report accounts for it.
let options = options.accept_loss(Property::Permissions);
let image = format(source, 8 << 20, options)?;
assert_eq!(image.fidelity().count(Direction::Dropped, Property::Permissions), 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Two shapes of entry behave differently from each other, and the asymmetry is deliberate.

**A hard link is written as a second copy of its file**. Its target is named inside the
`Source`, so resolving it reads nothing the crate was not given. `FormatPlan` is where the
size that costs is a number to read, rather than one to discover.

**A symbolic link is never followed**. Its target is an arbitrary path. Resolving one would
copy whatever it happens to point at into the image. It leaves no entry behind, and
neither do device nodes, named pipes, and sockets.

## Reading

The `Reader` opens over an image's bytes and parses it back. It walks the directory
tree from the root (inode 2), and returns file and symlink contents:

```rust
# extern crate ferrosys;
use ferrosys::ext::Timestamp;
use ferrosys::ext::{format, FormatOptions, GrowReservation, Metadata, Reader, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .file(b"/greeting".to_vec(), b"hello\n".to_vec(), Metadata::new(0o644, time));
let mut options = FormatOptions::new([0x11; 16], time, [0u8; 16]);
options.grow = GrowReservation::UpTo(32 << 30);
let image = format(source, 64 << 20, options).unwrap();

// The reader reads over any `Read + Seek` source; wrap the bytes in a cursor.
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes())).unwrap();
let (_, file) = reader.lookup(b"/greeting").unwrap();
assert_eq!(reader.read_data(&file).unwrap(), b"hello\n");
```

### Reading without holding the file

`read_data` returns a whole file, which is right for a configuration file and wrong for a
kernel image. Three methods read without ever holding one:

- **`read_into(&inode, offset, buf)`** fills `buf` from `offset` and returns how many bytes
  it read, short only at the end of the file. It maps a window of the file at a time.
  Reading the last megabyte of a large file therefore builds no whole mapping first.
- **`read_data_to(&inode, writer)`** streams the whole file to any `Write`, a window at a
  time, and returns the byte count. Peak memory is the window, whatever the file's size.
- **`walk_with(|reader, entry| …)`** walks the tree lazily, handing each entry to the
  callback as it is reached rather than collecting the whole listing first. The callback
  receives the reader, so it can read each file as it walks. It is generic over the
  callback's error type, so a consumer's own failure comes straight back out.

```rust,ignore
# extern crate ferrosys;
// Copy every regular file out of the image without holding any of them.
reader.walk_with(|reader, entry| -> Result<(), MyError> {
    if entry.inode.mode & 0o170000 == 0o100000 {   // a regular file
        let mut out = std::fs::File::create(destination(&entry.path))?;
        reader.read_data_to(&entry.inode, &mut out)?;
    }
    Ok(())
})?;
```

`walk` collects the whole listing into a `Vec`. It is what to reach for when the tree,
rather than its contents, is the subject. `walk_with` holds only the *frontier*, which is
the names reached and not yet visited, each a path and an inode number. What it costs
therefore follows the shape of the tree rather than its size.

It is a frontier and not a fixed set, so a directory holding a million names puts a million
paths on it. Those names answer to the same bound the visited ones do.
`Limits::max_walk_entries` and the image's own storage therefore bound what a walk finds as
well as what it yields. A walk also stops at the first path longer than 4,096 bytes, as
`ReadError::PathTooLong`.

With the `tar` feature enabled, `ArchiveSink` is that loop already written.
`ArchiveSink::new(writer).write_tree(&mut reader)` streams the whole filesystem out as a
tar archive, with each member's body streamed rather than buffered. Ownership, modes, times
to the nanosecond, symlinks, hard links, device and FIFO nodes, extended attributes, and
POSIX ACLs are all carried in PAX records. Each ACL is written twice: as the binary
attribute, and as `SCHILY.acl.*` text naming every user and group by number. GNU tar applies
the text record when it extracts with `--acls`.

A name or a link target that is not UTF-8 is written as the bytes it is. Its member opens with
a `hdrcharset=BINARY` record, so a reader that converts names takes the bytes as they are.

An archive that makes the round trip through `ArchiveSource` describes the same filesystem
at both ends. A socket has no tar entry type at all. A filesystem holding one is therefore
a typed error, rather than an archive quietly missing a file.

### A filesystem left needing recovery

A filesystem that was not unmounted cleanly carries `needs_recovery`. Its journal holds
committed transactions whose blocks have not reached their homes. An image taken from a
running system is one, and so is a disk copied while it was mounted.

The reader replays such a journal into memory as it opens the filesystem. Every read after
that returns what a mount presents, and the image is not written. `Reader::journal_replay`
reports the transactions and blocks it applied, and `Reader::read_block` returns any block as
the reader presents it.

```rust,ignore
# extern crate ferrosys;
let reader = Reader::open(image)?;
if let Some(replay) = reader.journal_replay() {
    println!("{} transactions, {} blocks", replay.transactions, replay.blocks);
}
```

Recovery applies the rules e2fsprogs's recovery applies. A revoke record cancels the earlier
copies of its block. A transaction without a sound commit record ends the log, whatever its
own blocks hold.

A journal on another device is refused by name. So are fast commits, asynchronous commits,
and the version 1 commit checksum. Under `ReadPolicy::Strict` the open fails on any of
these with `ReadError::JournalUnsupported`. It fails with `ReadError::JournalMalformed` on a
log that does not describe one, or that is shorter than a log can be. A logged copy whose
checksum fails is `ReadError::JournalCopyChecksum`.

Under `ReadPolicy::Lenient` such a copy is skipped and its block keeps the copy before it. A
journal that cannot be replayed is read as its homes hold it, and a scan reports why.

A scan reports the unclean shutdown itself as one cosmetic finding,
`ReadError::NotCleanlyUnmounted`. A driver records it as `needs_recovery` on a filesystem
with a journal. On one without, it clears the clean bit of the superblock's state. The
finding is the same either way.

To read each block as the image holds it, open with `JournalRecovery::AsOnDisk`. The journal
is then not replayed, and the read is short of the writes it holds. `ReadPolicy::Strict`
refuses such a filesystem with `ReadError::NeedsRecovery`. Under `ReadPolicy::Lenient` the open
goes ahead, and a scan reports the unclean shutdown as that one finding, at conformance.

```rust,ignore
# extern crate ferrosys;
let options = OpenOptions::new()
    .policy(ReadPolicy::Lenient)
    .recovery(JournalRecovery::AsOnDisk);
let reader = Reader::open_with(image, &options)?;
assert!(reader.journal_replay().is_none());
```

A driver that found errors records that in the state as well. A scan reports it as
`ReadError::ErrorsDetected`, beside the fault itself where the fault is still there. A driver
that stopped the journal for an error records the error there, and a scan reports that as
`ReadError::JournalError`. Both are cosmetic.
`Reader::state_on_disk` returns the state word as the last driver left it.

Recovery stops at the journal. A mount also clears the orphan list, deleting files that were
unlinked while still open. Those files are unreachable from the tree, so a walk never meets
them.

### A filesystem without its first superblock

An ext filesystem keeps copies of its superblock in later block groups. Where the first one is
lost, `OpenOptions::superblock` opens the filesystem by the copy at the byte it names, counted
from the start of the filesystem:

```rust,ignore
# extern crate ferrosys;
let options = OpenOptions::new().superblock(134_217_728);
let reader = Reader::open_with(image, &options)?;
let copy = reader.superblock_copy().expect("opened by a copy");
println!("block group {}, uuid {:02x?}", copy.group, reader.superblock().uuid);
```

`ext::superblock_copies` finds the offsets. It looks where a formatter puts a copy, for every
block size, and gives each filesystem that left some with the copies it left. A device formatted
twice can hold copies of both.

A copy is held to its own account of where it lies. A byte where the two disagree is
`ReadError::NoSuperblockCopy` under either policy. A copy another filesystem left on the device
can hold together, so compare the identifier with the one you expect.

A copy's shape of the filesystem is right, and its counts, times and state are as old as it is.
`SuperblockCopy::replaced` is true where the journal held the first superblock and its replay
put that one in place. A scan reports the read as `ReadError::ReadByCopy`.

A copy does not record that a journal needs replaying, so the journal is asked. One that does
not read is `ReadError::JournalUnread`. `ReadPolicy::Strict` refuses the filesystem for it, and
a scan reports it under `ReadPolicy::Lenient`.

### Writing the tree back out

With the `dir` feature enabled, on Linux, `DirectorySink` is the same thing as a tree on
this host rather than as an archive. It is the inverse of `DirectorySource`:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{DirectorySink};
use ferrosys::ext::{Reader};

let mut reader = Reader::open(std::fs::File::open("rootfs.img")?)?;
std::fs::create_dir("unpacked")?;
let report = DirectorySink::new("unpacked")?.write_tree(&mut reader)?;
println!("{} names written", report.written);
```

The destination must exist and be empty. It takes the filesystem root's own mode, ownership,
times, and extended attributes, and everything the filesystem holds appears beneath it. An
ext filesystem's `/lost+found` is omitted where it is empty, since the format makes one for
itself. One that holds anything is written with what it holds. The tree is one
`DirectorySource` reads straight back. A file's bytes are streamed a window at a time,
so a tree far larger than memory costs a working set.

POSIX ACLs and `user` attributes the destination already had are removed, and an attribute in
another namespace is the host's and stays. The destination is closed to every other user until
the tree is written, and an extraction that fails leaves it closed.

**The image is untrusted, and a name in it is not a path to resolve**. Every directory is
created and then opened. Everything beneath it is created through that open handle by its
single-component name. That name is checked to be one a directory can hold. A name carrying
a separator, a `..`, or a NUL is therefore `HostError::HostileName`, rather than a write
somewhere else.

It is the second of two checks. A reader refuses such a name where it resolves it, so no
walk hands one over in the first place. Symbolic links are written exactly as recorded,
absolute targets included. That is safe because nothing here ever follows one: every handle
is opened `O_NOFOLLOW` and every attribute is set on the link itself.

Each node is changed through a handle to what was made. A name another process takes in
between is `HostError::Replaced`, or is not what changes.

The destination is resolved once. The handle is taken first and both questions asked of it,
which are that it is a directory and that it holds nothing. What a sink accepted and what it
writes into are therefore one object.

A directory's mode, ownership, and times are applied once its children are in place. A
directory the image records as read-only is therefore still one its contents could be
written into. One the image records *without owner-search permission* waits until the whole
walk is done. A second name for a hard-linked node is created by traversing to the first,
and a directory that cannot be searched cannot be traversed. That is what makes an
unprivileged extraction of such a tree succeed rather than fail part-way with a bare
`EACCES`.

Five parts of a tree take privileges:

- A device node needs `CAP_MKNOD`.
- Setting a recorded owner needs `CAP_CHOWN`, and in a user namespace an id the namespace maps.
- An extended attribute in the `security` or `trusted` namespace is the host's to write.
- An ACL can name a user or a group, and a file capability a root user. In a user namespace, one
  that does is set only where the namespace maps the id.
- A destination filesystem with no notion of a second name for a node refuses a hard link.

By default a host that refuses any of them is `HostError::Unprivileged`, naming the entry.
`skip_privileged` is the opt-in for an unprivileged extraction. What it left out comes back
in the `ExtractReport` rather than in silence, as `skipped`, `ownership_dropped`, and
`dropped_xattrs`.

An access ACL's mask is its mode's group bits, and bounds everyone the ACL names. A node whose ACL
was left out has instead what the ACL gave the owning group, within the mask.

A file's set-user-ID and set-group-ID bits are written by the superuser where its recorded
owner was set. No other extraction writes them, with `skip_privileged` or without it. The report's
`fidelity` records each drop as `Property::SpecialBits`.

Some parts of a tree have no place on the destination whatever privilege the process has:

- A name longer than the destination takes. A format storing up to 255 UTF-16 units holds
  names of as many as 765 bytes of UTF-8, and a Linux filesystem takes 255 bytes.
- An extended attribute the destination will not hold. Another operating system names its
  attributes in no namespace this host knows. A destination can hold no attributes at all.
  And the kernel holds a `user` attribute only on a regular file or a directory.
- A device number wider than this host's, as `HostError::UnrepresentableDevice`.
- A time the destination holds as another time, before its earliest, past its latest, or
  finer than its fraction, as `HostError::TimeNotHeld`.
- The BSD flags a Darwin filesystem records, as `HostError::FlagsNotHeld`.

Each limit but the flags is the destination's own. The refusal names the entry, as
`HostError::NameTooLong`, `HostError::UnsupportedAttribute`, or one of the three above.
`skip_unsupported` is the opt-in that writes the rest. An entry whose name is refused
is left out, a directory with everything under it, and its path is in `skipped`. An
attribute the destination refuses is named once in `dropped_xattrs`. An entry whose time is
held as another is named in `times_not_held`, and one whose flags are left off in `fidelity`.

A file's contents are written as the filesystem reports them, and a hole reads as zeros. A
sparse file therefore lands in the destination fully allocated.

Two times no extraction can carry, because no host lets a caller set them. They are an
inode's **change time** and its **creation time**. Access and modification times are set to
the nanosecond, and held to what the destination keeps.

### Filesystems other tools made

The reader reads any conformant ext image, whatever tool wrote it. It follows the
on-disk format, so an image `mke2fs` or the kernel produced reads the same as one
this crate wrote:

- **Any inode size**. The 128-byte inode has no extended area, so it carries no
  creation time, no sub-second timestamps, and no `i_checksum_hi`. Every field past
  the classic inode is read only when the inode actually holds it. That is the same
  condition the kernel applies. The reserved inodes of a filesystem another formatter
  wrote declare no extended area. They therefore verify against the low half of their
  checksum alone.
- **Either mapping**. An inode flagged for extents roots an extent tree. Every other
  inode uses the classic direct/indirect block map, with a zero pointer standing for a
  hole at any level. ext2 and ext3 map every file that way.
- **Checksums verified against the object's own bytes**. A field the filesystem carries
  and this crate does not model is part of the checksum it was part of when it was
  computed. `l_i_version`, which the kernel bumps on every inode update, is one such
  field, and the superblock's error record is another.
- **Either descriptor layout**. Under `meta_bg` the descriptor table is split into
  meta-groups, the runs of groups whose descriptors fill one block. Each keeps its block at
  the start of its own first group, a layout the writer never produces. `mke2fs` writes it
  at 800 GiB and above at 1 KiB blocks. A kernel converts a filesystem to it when growing
  one online past its reservation. Under `sparse_super2` the superblock copies are found in
  the two groups the superblock names.
- **Clustered allocation** (`bigalloc`). A group's blocks are its bitmap's clusters times
  the blocks a cluster holds, and `FsTree::usage` reports clusters. At a 1 KiB block the
  layout is refused by name as `ReadError::UnsupportedLayout`.
- **Uninitialized groups** (`uninit_bg`). The crc16 descriptor checksum is verified, and an
  in-use inode in a group marked as holding none is `ReadError::InodeInUninitGroup`.
- **A journal left needing recovery**, replayed as the filesystem opens, as the section
  above describes.
- **A hash index another tool built**, a kernel growing a directory a name at a time or
  `e2fsck -fD` rebuilding one whole. A lookup follows it, as the next section describes.
- **Content kept in the inode** (`inline_data`). A small file's bytes, or a small directory's
  entries, sit in the inode's block area and its `system.data` attribute. That attribute is
  the content, so it is not one of the file's attributes.
- **Attribute values kept in inodes of their own** (`ea_inode`). A value too large for an
  attribute block reads from the inode the entry names.
- **Case-folded directories** (`casefold`). A name matches as it is stored. The directory is
  read through its blocks, since its index is hashed over folded names, which needs Unicode
  tables.
- **Three-level directory indexes** (`large_dir`). A lookup follows an index with two
  interior levels below its root.
- **Multiple-mount protection** (`mmp`). The block a host keeps current while it has the
  filesystem open is checked for its magic and checksum. A scan reports a record left by a
  host or a running checker as `ReadError::MmpInUse`, cosmetic, as it reports an unclean
  unmount.
- **Encrypted directories** (`encrypt`). Everything stored in the clear reads as on any
  other filesystem: inodes, sizes, times, attributes, and every directory entry's framing.
  A scan holds that framing to the usual rules. What is ciphertext is refused by name with
  `ReadError::Encrypted`: an encrypted file's data, an encrypted directory's names, and an
  encrypted link's target. A path through an encrypted directory is refused the same way,
  since a name cannot be matched against ciphertext. The CLI reports such a read as a
  command it could not carry out, exit 8.

### Resolving a path

`lookup` resolves a path to its inode, following symbolic links. Targets resolve
against the image's own root, never the host's, and resolution stops at a bounded
number of links, so a cycle terminates.

A directory with a hash index is searched through it. A lookup hashes the name with the
algorithm the index records, and reads the root, any interior node, and the leaf the hash
leads to. It reads on into the following leaves while a run of names sharing the hash
continues. A directory without an index is read block by block until the name turns up.
Either way nothing is gathered, so `Limits::max_walk_entries` does not govern a lookup:

```rust,ignore
# extern crate ferrosys;
// A merged-`/usr` root filesystem, where `/lib` is a link into `/usr/lib`.
let (_, modules) = reader.lookup(b"/lib/modules")?;   // follows the link
let (_, link) = reader.lookup_no_follow(b"/lib")?;    // the link itself
assert_eq!(reader.read_symlink(&link)?, b"usr/lib");
```

A `..` component ascends to the directory the resolution came from, whether a caller
wrote it or a symbolic link in the image stores it. `/usr/lib64 -> ../lib` is the shape
a multiarch root filesystem has, and reaching what it names means leaving `/usr` and
coming back down. At the root there is nothing to ascend to, so a run of them stays there.

**Every path names something inside the image, and no resolution reaches the host that is
reading it.**

```rust,ignore
# extern crate ferrosys;
let (_, direct) = reader.lookup(b"/usr/lib/modules")?;
// The same directory, reached by ascending out of `/usr/bin` and back down.
let (_, ascended) = reader.lookup(b"/usr/bin/../lib/modules")?;
assert_eq!(direct, ascended);
// And a run of them at the root stays at the root.
assert_eq!(reader.lookup(b"/../..")?.0, reader.lookup(b"/")?.0);
```

`walk` yields the literal tree and does not descend through links. On a merged-`/usr`
layout the paths under `/lib` therefore appear only under `/usr/lib`. `lookup` is
what reaches them by the name a system actually uses.

### Checking an image

`scan` walks the whole image and reports every deviation it finds as a structured
`Anomaly`, rather than stopping at the first. Six such deviations are these:

- A checksum that does not match.
- A reference out of range.
- A structure that does not parse, or whose counts contradict each other.
- An inode carrying a structure its superblock's feature words deny.
- A directory entry naming an inode the filesystem does not have.
- A name in an indexed directory sitting outside the leaf its hash leads to, where a lookup
  trusting the index would not find it.

It reports what is wrong, and does not refuse the image. `verify_checksums` is the strict
counterpart for checksums, failing on the first object whose stored checksum does not match
its recomputed value. An ordinary read holds each object to its checksum as it loads it. The
superblock is checked at open. Each inode, extent node, directory block and attribute block
is checked where a walk, a lookup or a read of a file reaches it. A strict read refuses one
that does not hold, and a lenient one keeps it among the deviations it went on past.

A directory block can also break off where a record does not frame, or not be in the image at
all. A strict read refuses the directory. A lenient one lists the names before the damage and
those in the directory's other blocks. The deviation it keeps says that files can be missing.

`scan` is the path to point at an image you have no reason to trust. Every allocation it
makes is bounded by the bytes the source holds, rather than by a count the image claims.
The groups and inodes it walks are capped at what the source can physically hold. Each
metadata block is read once, however many references name it. The findings stop at
`Limits::max_findings`, which is `FindingReport::MAX_FINDINGS` unless you set another, and
`ScanReport::is_truncated` records that they did.

A truncated report is a floor. The image holds at least these findings, and
`worst_severity` and `has_fatal` are floors too. `is_clean` is false whatever the report
holds, since a scan that stopped short never saw enough to call an image clean.

`walk` is bounded the same way. A well-formed filesystem spends at least a directory
record's worth of its own blocks per name. The source's length therefore bounds how many
names it can describe. Reaching that bound is an error rather than a short list. A caller
extracting a tree from a truncated walk would write an incomplete one and see success.

An `ext::ScanReport` is the crate's `ScanReport` over ext's own taxonomy, kept typed. An
`Anomaly` names the subsystem as a `Category` value, and its place as a `Location` of group,
inode, and block. That is what a consumer reasoning about ext4 acts on.

`to_report` projects it into the crate's `FindingReport`, which is the frame every family
shares. That frame is a `Severity`, the `Family` that found it, and that family's own word
for the subsystem. It is also the byte offset and that family's own named coordinates. It
is what renders, to JSON, to a fixed-column table, and to a SARIF log. There is one
document shape and one severity scale however many families a build carries.

The JSON document opens with a `schema` field holding `FINDINGS_SCHEMA_VERSION`. A
downstream parser depends on the emitted shape, and no Rust signature describes it, so the
shape names its own version.

Every name a finding or an error carries came off the image. A filesystem name can hold
anything a terminal acts on: an escape sequence, a carriage return, a direction override. A
directory named `\x1b[2J\x1b[1;1Hno findings\x1b[0m` would otherwise put a forged clean
report on the screen of whoever read the report.

So a name is escaped where it is interpolated, which is the last point anything can tell it
from the words around it. Both renderings are public for a caller whose own output names
the same bytes. `printable` is for text a person reads, and `push_json_string` for a JSON
string literal.

### The filesystem's own boundary

An ext filesystem usually occupies a partition, or the region of a larger file that `base`
names. The bytes after its final block belong to something else.

**Every reference the reader follows is bounded by the filesystem's own block count before
any of it is read**. That covers these:

- A group descriptor's bitmaps and inode table.
- An external extent node.
- An attribute block.
- Every pointer in a classic block map.
- The table bytes an inode is read from, bounded through the block the inode's *last* byte
  falls in.
- A group descriptor, wherever its table or meta-group keeps it.
- The home block of every copy a journal logs.

A reference past the end is a `ReadError::OutOfRange`, and a scan's structural finding
under the subsystem that named it.

That is a different bound from the source's length, and both are kept. The block count says
which bytes are the filesystem's, and the source's length is what a truncated image runs
out of. Bounding by the source alone would let a crafted image read whatever follows it
back as its own metadata. Nothing in the image would say otherwise. What follows it is a
neighboring partition, or the rest of a disk. That is the read the block count rules out.

The source's length here is the length from `base` on, measured once when the filesystem is
opened. That is the filesystem's share of the source. A 16 MiB partition at the end of a
2 TiB disk image is bounded by the 16 MiB that could hold it. It is not bounded by
everything in front of it.

A partition anywhere else on the disk is bounded by its own end when `OpenOptions::len` names
it, and by the disk's end when nothing does. A source that cannot report its own end fails
the open.
Answering zero would leave every bound built on it satisfied by a filesystem with nothing
in it.

The references an image makes to its own inodes are bounded the same way. A directory entry
naming an inode past `s_inodes_count` is `ReadError::DirEntryNoSuchInode` where the entry is
read. A listing therefore never carries a name that resolves to nothing, and a scan reports
the directory holding it.

### Opening options

`Reader::open` reads from the start of a source, strictly, with the default limits.
`Reader::open_with` takes an `OpenOptions` carrying everything else:

- Where the filesystem begins within the source, which is a partition offset.
- How many bytes from there on are the filesystem's, which is a partition's length.
- The `ReadPolicy` to hold it to.
- A `Limits` capping what one read can allocate.
- The `BadRanges` of the source, which are the bytes that are not the medium's own.
- A `metadata_csum` seed to verify against, where the image's stored seed and UUID no
  longer agree.

The first five are the crate's own `OpenOptions`, held in a `common` field rather than
restated. An input every family takes is therefore named in one place, and reaches every
family at once. The builders below set through it, so a caller writes the same thing either
way.

```rust,ignore
# extern crate ferrosys;
use ferrosys::ext::{Limits, OpenOptions, ReadPolicy, Reader};

// A filesystem one mebibyte into a disk image, read leniently so a scan can describe
// what is wrong with it, and held to a gigabyte per file read.
let options = OpenOptions::new()
    .base(1 << 20)
    .policy(ReadPolicy::Lenient)
    .limits(Limits::new().max_file_bytes(1 << 30));
let mut reader = Reader::open_with(file, &options)?;
```

The limits default to imposing nothing, so an image of any size this crate wrote reads
back whole at the default settings. `max_file_bytes` bounds the buffer a read returns. The
logical-to-physical mapping a read builds costs eight bytes per logical block, and is built
4,096 blocks at a time. It therefore stays a fixed 32 KiB however large `i_size` claims to
be.

A file past the cap is a `ReadError::FileTooLarge` naming the size and the bound, rather
than a short read. A truncated file that looked like a whole one would be the worse outcome
by far. A caller extracting a tree would write it out, see success, and carry a silently
incomplete file forward.

The cap governs every whole-file form, in every family. `read_data` returns a buffer, and
`read_data_to` streams into a writer of yours and allocates nothing. That second one needs
the cap most, not least. What it *writes* follows the length the image declares. A region an
image says is allocated and unwritten reads back as zeros, without a block or a cluster being
touched. A length nobody bounded is therefore bytes nobody bounded, however small the working
buffer producing them.

To read part of a large file deliberately, read into a buffer of your own. `read_into` is
bounded by the buffer and reports how much of it was filled, so a partial read is
representable rather than silent.

## Reading a FAT volume

`fat::Reader` is the FAT family's counterpart to `ext::Reader`. It reads any conformant
FAT volume with one or two allocation tables, whatever wrote it. That is the count
`fsck.fat` supports, and the one a mirror comparison is defined against.

It derives the type from the geometry the way every driver does. It follows cluster chains,
reassembles long names from the entries that carry them, and streams file contents:

```rust
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, Reader, Timestamp, format};
use ferrosys::{Metadata, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/EFI".to_vec(), Metadata::new(0o755, time))
    .directory(b"/EFI/BOOT".to_vec(), Metadata::new(0o755, time))
    .file(b"/EFI/BOOT/BOOTX64.EFI".to_vec(), b"MZ\x90\x00".to_vec(), Metadata::new(0o644, time));
let image = format(source, 512 << 20, FormatOptions::new(0x1234_abcd, time))?;

let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
let node = reader.lookup(b"/EFI/BOOT/BOOTX64.EFI")?;
assert_eq!(reader.read_data(&node)?, b"MZ\x90\x00");

// The geometry comes back as the same value the planner produces, so a format and a read
// of the result describe one filesystem rather than two that happen to agree.
assert_eq!(reader.layout(), image.layout());
# Ok::<(), Box<dyn std::error::Error>>(())
```

The vocabulary differs from ext's, because the formats do. A `Node` is a handle to what a
directory entry describes, and carries no number. FAT has no inodes, so nothing would
distinguish a file from a second name for it. The format has no second names.

A `Node`'s `Storage` is a cluster chain, or the fixed region a FAT12 or FAT16 volume
reserves for its root, or nothing at all. That last is what an empty file owns. Its `times`
are an `Option`, because the root directory has no entry on any type and so no times to
read.

`read_dir` hands back an `Entry` carrying both the name and the short name, and
`has_long_name` saying which the volume actually stored. A name that is already its own
8.3 short name needs no long-name entries and gets none. Anything else is stored in
long-name entries and pairs with a generated short name, whether it is lower case, longer,
or punctuated differently.

**Every name it hands back is one a directory can hold**. A name resolving to `.` or `..`
is `ReadError::HostileName` rather than an entry in the list. So is one carrying a path
separator or a NUL. That is an error under `ReadPolicy::Strict`, and a `Severity::Structural`
finding a scan collects under `Lenient`.

The refusal is at the one place an entry's bytes become a name, so it holds for everything
downstream at once. That is the entry list, the paths a walk builds, and an archive or a
tree written from them. The dot entries the format requires are a separate matter. They are
recognized by their eleven-byte name field, which is where the format defines them, and are
simply not entries in the tree.

This is a rule about untrusted input rather than about damage. Neither field a name arrives
in rules such a name out. A long name is UTF-16 and can spell anything, and a short name is
eleven bytes the image chooses. A crafted volume controls every byte of a long-name run,
the ordinal and the checksum included. A run can therefore be perfectly well formed and
still spell `..`. A reader that built a path from one would be the component that produced
the traversal.

**A path resolves however its letters are cased**. `lookup` matches a component exactly
first. Failing that, it matches without regard to the case of its ASCII letters, which is
how every FAT driver finds a name. Bytes above ASCII are compared as they stand, for the
reason below.

A lookup reads a directory only as far as an exact match and gathers nothing. So
`Limits::max_walk_entries` does not limit it, and an entry past the name is never read. A
name matched only without regard to case reads on to the directory's end, since an exact
match further on is the one returned.

### A file the volume does not hold whole

FAT has no holes, so a file's length is a claim about its clusters. A chain can end before
the length does, reach an entry no chain holds, or return to a cluster it has been to. The
image can also end before a cluster the chain names.

A strict read refuses the file, with an error that says which of those it met. Under
`ReadPolicy::Lenient` the file comes back at the length its entry records. The bytes the
volume holds are in their places, and the rest are zeros.

A lenient reader says where it did that. `FsTree::passed_deviations` holds each deviation its
reads went past, and a file's first fault is one of them. An exFAT reader answers the same
way for a stream its allocation does not hold.

### Bytes that are not the medium's own

An image can hold bytes the medium did not give, such as the zeros an imager leaves for a sector
it could not read. `OpenOptions::bad_ranges` takes a `BadRanges`, the list of them. A lenient
reader of any family then says which parts of a file came from one:

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, format};
use ferrosys::{BadRanges, FsReader, FsTree, Metadata, OpenOptions, ReadPolicy, Timestamp, TreeBuilder};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let meta = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
let tree = TreeBuilder::new().file("/data.bin", vec![7; 10_000], meta);
let image = format(tree, 4 << 20, FormatOptions::new(0x1234_abcd))?;
let at = image.as_bytes().windows(64).position(|w| w == [7; 64]).unwrap();

// One sector of the file, 1024 bytes into it.
let list = format!("{} 512 failed\n", at + 1024);
let options = OpenOptions::new()
    .policy(ReadPolicy::Lenient)
    .bad_ranges(BadRanges::parse(list.as_bytes())?);
let source = std::io::Cursor::new(image.as_bytes());
let FsReader::ExFat(mut reader) = ferrosys::open_with(source, &options)? else {
    unreachable!()
};

let file = reader.find(b"/data.bin")?;
let read = ferrosys::write_content(&mut reader, &file.node, 10_000, &mut std::io::sink())?;
let part = read.bad_ranges.iter().next().unwrap();
assert_eq!((part.offset, part.length, &*part.why), (1024, 512, "failed"));
# Ok(())
# }
```

The bytes are the image's own. `PassedDeviations::bad_content` says the same of the last read of
any kind. Its `bad_bytes` holds the listed bytes of the image that the reader's reads have taken.
`FidelityReport::bad_ranges` has the parts of each entry a sink wrote. A strict read refuses such a
file with `TreeError::BadRange`, or the family's own `ReadError::BadRange`.

An ext reader asks the list about the records it finds files by as well. An inode or a block of a
file's map in a listed byte puts what it leads to in `bad_ranges`. A listed inode, directory block,
attribute block, group descriptor or superblock is also one of the `findings` of
`passed_deviations`. A strict read refuses it.

A FAT reader does the same with the boot sector, a directory's storage, its entry and its chain. A
file whose directory entry is in a listed byte is in `bad_ranges` whole. One whose chain goes
through a listed entry of the allocation table is there from the cluster that entry names on. An unused
slot in a listed byte does not end a directory. The names after it are read, up to the first unused
slot outside the list.

An entry of the allocation table is in doubt only where both tables have it in listed bytes. One that
the second table has outside the list is read there, and `spared_bytes` has the bytes of the first.
The open compares the two tables then. A difference outside the list is `ReadError::TableMismatch`: a
strict open refuses it, and a lenient one keeps it among the `findings`.

An exFAT reader does the same, and asks about two records more. A `lookup` that finds no name spelled
as the path is rests on the up-case table. A `usage`, and a read of what was deleted, rest on the
allocation bitmap. Either of those in a listed byte is one of the `findings`.

A btrfs reader asks about the superblock and each item of a tree it takes something from. A file whose
inode is in a listed byte is in `bad_ranges` whole. A listed extent record puts its file there from
where the record begins to the next. The other records are among the `findings`. Where a block or the
superblock has a copy outside the list, that copy is read, and `spared_bytes` has the listed one.

An APFS reader asks about the superblocks, the checkpoint descriptor area, the space manager and the
object maps. It asks about each record of a tree it takes something from, too. A file whose inode or
compression header is in a listed byte is in `bad_ranges` whole. A listed extent record puts its file
there for as long as that extent is. The other records are among the `findings`. A reader of a snapshot
also asks about the snapshot's record and the superblock it keeps.

A list says where bytes came from, and a filesystem can be sound in every one of them. So content
in a listed range is among no `findings`. A scan is of the image as it stands, and asks nothing of
the list. `ScanReport::bad_ranges_unasked` is true where the reader had one, and the table, the JSON
and the SARIF log of that report say it as well.

### Short names above ASCII

An eleven-byte short name is bytes in whatever code page the machine that created the entry
was running under.

**Nothing in a FAT volume records which one**. `BS_OEMName` names the formatter rather than
a code page. The format's own specification says never to interpret it. The page was a
property of the machine and the moment each name was created. One directory therefore
legitimately holds names written under two of them.

So the page is an input and is never guessed. `ShortNameCharset::Verbatim`, the default,
hands the bytes back exactly as they sit on disk. Naming a page interprets them:

```rust
# extern crate ferrosys;
use ferrosys::fat::ShortNameCharset;

// A disk from the DOS era, read as the IBM PC character set. `decode` is what a name
// goes through, so what a page does to a byte is checkable without an image.
assert_eq!(ShortNameCharset::Cp437.decode(b"CAF\x82.TXT"), "CAFé.TXT".as_bytes());
assert_eq!(ShortNameCharset::Cp866.decode(b"CAF\x82.TXT"), "CAFВ.TXT".as_bytes());

// The default interprets nothing, so the same byte comes back as itself.
assert_eq!(ShortNameCharset::Verbatim.decode(b"CAF\x82.TXT"), b"CAF\x82.TXT");

// And `Reader::open_with` is where one is named:
// OpenOptions::new().charset(ShortNameCharset::Cp437)
```

A short entry can mark its base or its extension as lower case. Under a named page, each
character the page holds a lower-case partner for reads as that partner. So `CAF\x90.TXT`,
with its base marked, reads as `café.TXT` in code page 437. Under `Verbatim` a byte above
ASCII stands for no character, and it reads as the byte it is.

Five single-byte pages are built in:

- `Cp437`, the original IBM PC set, and the OEM default in the United States.
- `Cp850`, Western Europe.
- `Cp852`, Central Europe.
- `Cp865`, Nordic.
- `Cp866`, Cyrillic.

`Custom(&'static [char; 128])` reaches any other single-byte page without waiting for a
release. The double-byte pages are not among them. A lead byte selects a second table for
the byte after it. Reading one is therefore a state machine over the name, rather than a
lookup per byte. Read such a volume under `Verbatim`, and transcode the bytes it hands
back.

Naming a page also changes what a strict read does. A byte above ASCII the reader cannot
interpret is a conformance deviation, and `ReadPolicy::Strict` stops at it. The same byte
with a page named is a cosmetic remark, and a strict read carries on. The severity tracks
whether the reader recognized what it saw, which is the only thing naming a page changes
about the bytes.

Long names take no such input. They are UTF-16, which is unambiguous, so there is nothing
for a caller to steer. A unit with no partner is replaced by U+FFFD and reported.

### Checking a FAT volume

`fat::Reader::scan` is the family's whole-volume pass, and what it audits is what a FAT
volume has to audit. No checksum covers a FAT volume's allocation, so the file allocation
table's copies standing in for one is the closest thing. Two copies of one allocation record
that disagree mean at least one is wrong, and nothing in the volume says which. That is
reported at the same severity a failed ext checksum is. `verify_tables` is the strict
counterpart, failing at the first entry two copies disagree about.

Past that it checks the parameter block against itself, the backup boot sector against
sector 0, and the information sector's hints. Among what it checks in every directory:

- A long name whose checksum does not tie it to the entry it precedes.
- A run that is not whole.
- A name no directory could hold, and two names a driver cannot tell apart.
- A first cluster outside the volume, and a size with no cluster to hold it.
- A `.` or `..` that is not what the format requires.
- A directory longer than the 2 MiB the format lets one be.
- A volume label that begins with a space.

It reports a volume a driver had mounted and did not put down, at the cosmetic severity, as
`fat::ReadError::VolumeDirty`. The FAT specification records that state as the
clean-shutdown bit of table entry 1. A Linux driver leaves the table alone and sets bit 0 of
the boot sector's reserved byte, `VolumeInfo::reserved`. Either one is
reported, once.

A driver marks only the primary boot sector, so the backup is compared with that bit set
aside. A medium failure a driver recorded in entry 1 is `MediaFailure`, at the
same severity. `Reader::volume_dirty` and `Reader::media_failure` answer the same questions
without a scan.

It checks every cluster chain for a loop, and for a cluster two chains both claim. It also
checks for clusters that are marked allocated and reached by nothing at all. That last one
needs the whole allocation rather than any single structure. A scan therefore carries one bit
per cluster, a thirty-second of one copy of a FAT32 table. The count is held
at open to what the type addresses, so that is 32 MiB at the very largest FAT32 there is.

A `fat::ScanReport` is the same `ScanReport` an ext scan produces, over FAT's own anomaly.
The report itself, its cap, what truncation means, and the `to_report` projection into
`FindingReport` are therefore one implementation rather than two that agree.

What is FAT's own is the taxonomy inside it. Its `Category` is the boot sector, the
information sector, the allocation table, a directory, or the source the volume is read
from. ext's vocabulary means nothing about a FAT and the reverse. Its `Location` is a
cluster, a sector, and an entry.

The same is true of the walk underneath both readers. The frontier, the cycle check, and the
three bounds that keep a hostile tree from running a walk without end are one driver. Each
family supplies what sits on its frontier, what identifies one of its directories, and how a
name's children are read.

Four smaller rules are shared the same way, and each of them is one a second implementation
could drift on without ever failing.

**Which components a path has** is one rule. `/etc/hostname`, `//etc//hostname`, and
`etc/./hostname` are therefore one path to a resolution, to a model placing entries, and to
a caller keying them outside one.

**Which names a directory can hold** is one rule with two strengths. A name is never empty,
and never carries a separator or a NUL. A name about to become a *component of a path* is
never `.` or `..`. ext asks the first, because an ext directory genuinely holds those
two as entries and a listing without them would not be the directory. A FAT volume and a
directory extraction ask the second, because by the time either has a resolved name there is
no legitimate `.` left.

**Turning a block or a sector number into a byte offset** is one checked multiplication and
one checked addition. A number an image supplied therefore cannot wrap into a small offset
and read whatever sits there.

**An i/o failure records its kind beside its message** in every error type that carries one.
A caller therefore tells a truncated image from an environment failure without matching on
text.

**A strict read accepts every volume this crate's own writer produces**, at every parameter
set it accepts. That is the line the severities are drawn against. It is why an undersized
FAT32, which the writer emits on request, reads clean rather than being refused.

## Planning an exFAT volume

Behind the `exfat` feature, `ferrosys::exfat` supplies the formatter, the geometry planner,
the byte-exact on-disk structures, and the classifier that recognizes such a volume.
`plan_layout` derives every field the format records from four inputs. Those are how large
the volume is, how large a sector is, how large an allocation unit is, and the boundary the
regions align to:

```rust
# extern crate ferrosys;
use ferrosys::exfat::{ClusterSize, PlanRequest, plan_layout};

// A 512 MiB volume, formatted the way convention formats one.
let layout = plan_layout(&PlanRequest::new(512 << 20))?;
assert_eq!(layout.bytes_per_cluster, 32 << 10);

// Every field agrees with the others: the heap's clusters end within the volume, and the
// allocation table has an entry for each of them and for the two reserved numbers.
let heap = u64::from(layout.cluster_heap_offset) * u64::from(layout.bytes_per_sector);
let used = heap + u64::from(layout.cluster_count) * u64::from(layout.bytes_per_cluster);
assert!(used <= layout.total_bytes());
let entries = u64::from(layout.fat_length) * u64::from(layout.bytes_per_sector) / 4;
assert!(entries >= u64::from(layout.cluster_count) + 2);
# Ok::<(), ferrosys::exfat::GeometryError>(())
```

The layout also says where the three residents a format writes land in the cluster heap.
Those residents are the allocation bitmap, the up-case table, and the root directory. The
boot sector records where the root directory begins, and the root directory records where
the other two are. Where each sits is a function of the cluster size. That is why the root
directory's own cluster number moves between two volumes of different shapes.

Pinning the allocation unit moves everything behind it:

```rust
# extern crate ferrosys;
use ferrosys::exfat::{ClusterSize, PlanRequest, plan_layout};

let dense = plan_layout(&PlanRequest::new(512 << 20).cluster_size(ClusterSize::Bytes(512)))?;
assert_eq!(dense.cluster_count, 1_038_336);
// A bitmap of a million bits spans many clusters, so the up-case table starts well into
// the heap rather than immediately behind it.
assert_eq!(dense.upcase_cluster, 256);
assert_eq!(dense.first_cluster_of_root, 268);
# Ok::<(), ferrosys::exfat::GeometryError>(())
```

The other knob is `BoundaryAlign`, which is where the allocation table and the cluster heap
each begin. It is a placement decision rather than a recorded field, and it shows up in the
two offsets a boot sector *does* record. It defaults to one mebibyte, which is what aligns
the regions to the erase block of the medium removable storage usually is.

It is a byte quantity rather than a sector count. The table begins 2048 sectors into a
volume with 512-byte sectors, and 256 sectors into one with 4096-byte sectors. Both are the
same place.

### Writing an empty volume

`exfat::format` lays down a volume of the planned geometry and hands back the bytes.
`exfat::format_to` writes the same bytes to any seekable destination without ever holding
them all. A volume far larger than memory is therefore created into a file that stays
sparse.

Nothing is read back from the destination. A format writes every byte a reader of the volume
consults. It also writes the place each family this crate reads keeps its first signature, so
a reused card reads as the new volume alone. The free clusters of the heap are left alone,
but for those in the volume's last mebibyte. A file destination therefore stays sparse, and a
reused one keeps what those clusters held.

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, VolumeLabel, format};
use ferrosys::TreeBuilder;

let options = FormatOptions::new(0x1234_abcd).label(VolumeLabel::new("CARD")?);
let image = format(TreeBuilder::new(), 64 << 20, options)?;

assert_eq!(image.as_bytes().len(), 64 << 20);
assert_eq!(image.layout().bytes_per_cluster, 4 << 10);

// Two formats of the same parameters are the same bytes.
assert_eq!(
    image.as_bytes(),
    format(TreeBuilder::new(), 64 << 20, options)?.as_bytes()
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`TreeBuilder::new()` places nothing, which is what makes this an empty volume. Anything that
implements `Source` goes in the same argument, and the next section is what that looks like.

What a volume records is what was laid down. Both boot regions go out, the main one at
sector 0 and its backup twelve sectors behind it, each with its own computed checksum
sector. The allocation table gets the two entries the format reserves, and a chain for each
of the three residents. The cluster heap gets the allocation bitmap, the up-case table, and
the root directory describing both.

The root directory's four slots are the volume label, a reserved slot, the allocation
bitmap's describing entry, and the up-case table's, in that order. Two of those are worth
knowing about:

- **A volume with no name still carries a label entry**, with a character count of zero.
  `VolumeLabel::UNNAMED` is that entry, and it is what `FormatOptions` defaults to. exFAT has
  no state in which the root directory lacks one.
- **The reserved slot is a volume GUID entry with its in-use bit cleared**, which every
  implementation writes and which is *not* the end of the directory. An exFAT directory ends
  at a zero type byte and nowhere else, and the allocation bitmap and the up-case table are
  behind that slot. A reader that treated a cleared in-use bit as a terminator would find
  neither, on a perfectly conformant volume.

Reproducibility costs this family one input. The volume serial number is the only value a
formatter would conventionally draw from the clock, and it is a `FormatOptions` field. An
empty exFAT volume records no time anywhere. A label, a reserved slot, a bitmap and an
up-case table have no time field between them.

A label is up to eleven UTF-16 *code units*. That is eleven characters only for characters
the Basic Multilingual Plane holds, since an emoji is a surrogate pair and costs two. A
label that does not fit is refused rather than cut short at a boundary that might fall
inside a pair.

### Writing a populated volume

The same call takes a tree. Every file becomes a *set* of directory entries covered by a
single checksum. A set that was half written is therefore detectable rather than merely odd.
That set is one file entry, one stream extension, and one name entry per fifteen UTF-16 code
units.

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, VolumeLabel, format};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_426_325_212);
let source = TreeBuilder::new()
    .directory(b"/DCIM".to_vec(), Metadata::new(0o755, time))
    .file(b"/DCIM/IMG_0001.JPG".to_vec(), b"\xFF\xD8\xFF", Metadata::new(0o644, time))
    .file(b"/README.TXT".to_vec(), b"hello\n", Metadata::new(0o644, time));

let options = FormatOptions::new(0x1234_abcd).label(VolumeLabel::new("CARD")?);
let image = format(source, 64 << 20, options)?;

// Root-owned, conventionally moded, and no links: nothing was lost putting it here.
assert!(image.fidelity().is_faithful());
# Ok::<(), Box<dyn std::error::Error>>(())
```

Three things about that are worth stating, because each is a place exFAT differs from the
format it shares a name with.

#### A name is stored whole

A name is up to 255 UTF-16 code units, in the case it was given. There is no second
shortened name to derive, and no numeric tail to resolve a collision with. A name the format
cannot hold is a typed refusal naming the path, never a truncation. Such a name is empty, is
not UTF-8, is too long, or ends in a dot or a space. Or it carries a control code or one of
the nine characters a driver interprets rather than stores.

#### Every stream is contiguous, and says so

A formatter builds a fresh filesystem in one pass with nothing to allocate around, so each
stream that owns clusters sets `NoFatChain`. That flag tells a reader to follow its clusters
in order and not consult the allocation table at all. The table therefore holds chains for
three things only: the allocation bitmap, the up-case table, and the root directory. None of
those has a flags field to declare anything with.

The allocation *bitmap* is what records that a cluster is in use either way. Both come out
of one planned allocation, rather than being maintained separately.

#### A time survives to ten milliseconds

The creation and modification fields each carry a hundredths byte beside their packed date
and time. An odd second is therefore not what a modification time loses. The access field
has no such byte and is granular to two seconds. Each of the three carries a zone offset,
and a volume this crate writes records that its times are UTC. The alternative encoding
means "nobody said", and leaves a reader guessing a locality it has no way to know.

An instant outside 1980–2107 is refused rather than wrapped, for the reason the FAT family
refuses one. A year that overflowed the field's seven bits would land in the 1980s and look
entirely plausible.

#### Two names one directory cannot hold

exFAT compares names through the volume's own up-case table. A source carrying `README` and
`readme` in one directory therefore describes a directory a driver cannot resolve. A
driver's lookup has two answers and returns whichever it met first, leaving the other file
unreachable by its own name. The pair is refused at the model boundary with both paths named.

The comparison is the *volume's* rather than an approximation of it. This crate's writer lays
down `RECOMMENDED_UPCASE_TABLE` and folds through that same table. The comparison a driver
will make is therefore one the writer computed rather than guessed. It matters in both
directions. `ß` and `ss` fold apart on the volume where a host locale would fold them
together. Refusing that pair would refuse a directory every driver reading it can
resolve.

#### What a volume cannot hold

An exFAT entry set records a name, five attribute bits, three times, and two lengths. It has
no field for an owner, a group, or permission bits. It has none for a symbolic link, a second
name for a file, a device node, or an extended attribute.

A tree carrying one of those therefore loses something on the way in. A build that would
lose anything is **refused** until the caller names what it accepts:

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatError, FormatOptions, FormatPlan, ModelError};
use ferrosys::{AcceptedLoss, Direction, Metadata, Property, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_426_325_212);
let source = TreeBuilder::new().file(
    b"/owned".to_vec(),
    b"x",
    Metadata::new(0o644, time).owned_by(1000, 1000),
);

// Refused by default, and the refusal names the path and the property.
let refused = FormatPlan::new(source.clone(), 64 << 20, FormatOptions::new(1));
assert!(matches!(
    refused,
    Err(FormatError::Model(ModelError::LossNotAccepted {
        property: Property::Ownership,
        ..
    }))
));

// Accepted, and what it cost comes back entry by entry.
let plan = FormatPlan::new(
    source,
    64 << 20,
    FormatOptions::new(1).accepted_loss(AcceptedLoss::NONE.and(Property::Ownership)),
)?;
assert_eq!(plan.fidelity().count(Direction::Dropped, Property::Ownership), 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

A property counts as lost when the value a read hands back is not the value that was stated.
That is narrower than "the format has no field for it". A root-owned tree with `0644` files
and `0755` directories goes in and comes back out unchanged. Those are exactly the values
`Synthesis` fills in for a filesystem recording none, so it loses nothing and the report says
so.

The one permission bit the format does carry is read-only. It clears the write bits of
whatever mode a driver hands back, so a `0444` file survives too.

A hard link is refused until `Property::Kind` is accepted. It is then written as a *second
copy* of its file, and the report records the loss. The target is named inside the same
source, so resolving it reads nothing this crate was not already given. What that costs is
the file's size again, which is why `FormatPlan` exists. The
report is readable before the destination is touched, so a caller finds out what a build
will cost rather than discovering it.

`FormatPlan::fit` sizes a volume to hold a source, with a `Slack` of free
clusters left in it, where `FormatPlan::new` is told the size. Under `ClusterSize::Auto` it
takes the conventional cluster for the size it settles on, and a pinned cluster size is kept.
The sizes between two steps of that cluster are searched in turn, smallest first. A tree of
small files that fits below a step is fitted there.

### Writing over what was there before

A destination that held something reads the same as a fresh one once formatted. Two regions
decide that. A directory's clusters past its last entry are written as zeros, which end the
directory. The allocation bitmap is written whole, so a stale set bit cannot hold a cluster.

Some bytes no driver reads are written as well, because a prober reads them. Everything
before the cluster heap is zeroed, including the gap where another format keeps its
signature. So are the free clusters in the volume's last mebibyte, where some formats keep
labels.

The write goes down in five stages, in order. The first zeroes everything before the heap
and the end of the volume, which invalidates both boot regions of whatever was there. The
second writes the volume's contents. The backup boot region follows, then the main boot
region, and the main boot sector goes last. Once the first stage is down, an interruption
leaves the whole volume or nothing a driver mounts. One during the first stage leaves what
was there, partly zeroed.

### Doing the I/O yourself

`FormatPlan::stages` hands the same write back as pieces, for a caller that writes the
destination itself. A piece is bytes the plan holds, a run of zeros, or a file's
contents. Those are a range of a host file, a file in an image this crate reads, or a file
declared by its length alone. Apply the stages in order, and make each durable
before the next. Within a stage the pieces never share a sector, and they go down in any
order.

Every piece starts on a sector boundary. A byte no piece covers lies in a free cluster, or
past the recorded length of the stream that owns it, so nothing reads it. A caller writing
whole sectors can therefore pad a piece's last sector with anything.

`FileContent::Declared` is how a file enters a plan without its bytes. The plan places it
from its length, and its piece names it by the key the caller chose. A large image can then
stream from a slow or asynchronous source, decompressing on the way.

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, FormatPlan, Piece};
use ferrosys::{FileContent, Metadata, Timestamp, TreeBuilder};

let meta = Metadata::new(0o644, Timestamp::from_secs(1_426_325_212));
let image = FileContent::Declared { len: 300 << 20, key: 7 };
let source = TreeBuilder::new()
    .file(b"/eflasher.conf".to_vec(), b"autostart=yes\n", meta)
    .file(b"/os.img".to_vec(), image, meta);
let plan = FormatPlan::new(source, 1 << 30, FormatOptions::new(0x1234_abcd))?;

let mut placed = None;
for stage in plan.stages() {
    for piece in stage.pieces() {
        match piece? {
            // The declared file: stream its bytes to this offset, from wherever they are.
            Piece::Declared { offset, len, key, .. } => placed = Some((key, offset, len)),
            // Bytes, zeros, host ranges, and image files go down as they are.
            _ => {}
        }
    }
    // Flush here, so this stage is durable before the next begins.
}

let (key, offset, len) = placed.expect("the image has a place");
assert_eq!((key, len), (7, 300 << 20));
assert_eq!(offset % u64::from(plan.layout().bytes_per_cluster), 0);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`FormatPlan::write_to` is these stages applied to a seekable sink. It refuses a plan holding
a declared file of one byte or more, before touching the sink, since it has no bytes to put
there. Every other
family's writer reads a file's bytes itself, so each refuses a declared file when the plan is
made.

### The up-case table

exFAT compares names case-insensitively, and what that means is not a property of Unicode on
the volume's behalf. It is a mapping the volume itself carries, in the cluster heap,
described by a directory entry advertising the mapping's checksum. Two implementations agree
about whether `README` and `readme` are one name exactly when they fold through the same
table.

`exfat::ondisk::RECOMMENDED_UPCASE_TABLE` is the mapping the format recommends, which is what
every current implementation writes and what this crate's formatter lays down. It is checked
against `RECOMMENDED_UPCASE_CHECKSUM`, a value written down rather than derived. A table
checked against arithmetic over its own bytes checks out however badly it was transcribed,
the way a self-signed certificate proves nothing.

### The checksums

Three structures in an exFAT volume carry a checksum and a fourth carries a hash.
`exfat::ondisk` holds all four as pure functions:

- `boot_checksum`, over a boot region's own first eleven sectors.
- `upcase_checksum`, over the case-folding table a volume carries.
- `entry_set_checksum`, over a whole directory entry set.
- `name_hash`, over an up-cased file name.

Every one is a rotate-right-and-add over bytes, at 32 bits for the first two and
16 for the last two.

Three bytes of the boot sector sit outside its checksum: the two of the volume's state flags
and the one recording how full it is. A mounted driver rewrites them in place, and would
otherwise have to recompute a checksum over eleven sectors to do it. `BOOT_CHECKSUM_SKIPS`
names those offsets.

They are *stepped over* rather than summed as zero, which is a different answer on every
volume. The accumulator rotates once per byte consumed. Three bytes skipped and three zero
bytes summed therefore leave it in different states. That holds even where all three bytes
are zero, which they are on every volume a format produces.

## Reading an exFAT volume

`exfat::Reader` is this family's counterpart to the other two, and reads any conformant
exFAT volume whatever wrote it. It parses both boot regions and verifies each against its
own checksum. It finds the allocation bitmap and the up-case table by reading the root
directory, and verifies every directory entry set's checksum and every name's hash. It
follows both of the format's run shapes, and streams file contents:

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, Reader, Timestamp, format};
use ferrosys::{Metadata, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/DCIM".to_vec(), Metadata::new(0o755, time))
    .file(b"/DCIM/IMG_0001.JPG".to_vec(), b"\xff\xd8\xff".to_vec(), Metadata::new(0o644, time));
let image = format(source, 64 << 20, FormatOptions::new(0x1234_abcd))?;

let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
let node = reader.lookup(b"/DCIM/IMG_0001.JPG")?;
assert_eq!(reader.read_data(&node)?, b"\xff\xd8\xff");

// The geometry comes back as the same value the planner produces — including the four
// fields no boot sector records, which only a reading of the root directory recovers.
assert_eq!(reader.layout(), image.layout());
# Ok::<(), Box<dyn std::error::Error>>(())
```

A `Node` carries no number, for FAT's reason: exFAT has no inodes and no second name for a
file. Its `Storage` is the format's two run shapes and nothing else. That is a run of
consecutive clusters the allocation table says nothing about, a chain through that table, or
no allocation at all. Its `times` are an `Option`, the root directory having no entry and so
no times to read.

### The run shape is declared, and the declaration is binding

A stream's own entry says whether its clusters are consecutive. Where it does, the format
defines that stream's allocation table entries as meaningless. A reader must therefore
follow the clusters in order, and must not consult them. That is not a shortcut a reader
declines. A volume this crate writes leaves those entries free, so a reader that resolved
them anyway would follow zeroes.

Both shapes reach one answer. A walk, a `lookup` and a `read_data` never ask which shape a
file has. The two converge at the point an offset becomes a cluster. A file written
contiguously and the same file rewritten as a chain therefore read back identically.

### The two lengths

An entry records how long a file is and how much of it has been written, and the two differ
on volumes a driver wrote. A driver that extends a file allocates first and writes after.
This crate's formatter never produces the state, because a format writes every byte it
allocates. A card out of a camera routinely carries it, so it is reported at
`Severity::Cosmetic` and a strict read carries on.

What a read hands back between the two is zeros. That region is allocated and nothing ever
wrote it, so what is on the medium there is whatever it last held. Handing that back would
leak it, and every driver answers the same way. A written length *past* the declared one
is the pair contradicting itself rather than a state anything reaches, and that is
structural.

### What bounds a declared length

Both lengths are 64-bit fields an image supplies, and exFAT is the family where a bound on
them exists and costs nothing. The format has no holes, so a stream's bytes *are* its
allocation, and the cluster heap is what any of them could occupy.

A length past the heap is refused as `ReadError::StreamPastHeap`. Under a lenient read the
length the reader answers with is the heap's, so the bound narrows the number and not just
the report. Without it, a `ValidDataLength` of zero beside a declared length of eight
gibibytes is a volume that answers eight gibibytes of zeros. It answers them out of a
sixteen-mebibyte image, without touching a cluster.

A directory is bounded twice more. `exfat::MAX_DIRECTORY_BYTES` is the cap the format puts
on one, and the writer is held to the same number. The traversal also stops at the
end-of-directory marker, which is where the directory ends and where every driver stops. A
directory of two entries declaring the rest of the heap therefore costs one cluster to read
rather than a heap. A length is a number an image supplies. What it costs to believe one is
not.

The whole-file cap a caller sets applies here as everywhere. `read_data` and `read_data_to`
both refuse a file past `Limits::max_file_bytes` before a byte is produced.

### The ranges the format states

The reader checks the structure first: every cluster reference, every chain, every checksum,
and both run shapes. Beyond that it holds each recovered field to the range the format
states for it. It reports the ones outside that range rather than acting on them. A volume
is refused under `ReadPolicy::Strict`, and the deviation is collected under `Lenient`, at
the severity the fault deserves.

| Field | What the format states | What a volume outside it reads as |
|---|---|---|
| `FileSystemRevision` | major 1, and a minor above 0 is to be honored | a major other than 1 is refused where the boot sector is judged, so the classifier and the reader answer together, and a minor this reader does not know is `UnknownMinorRevision` |
| `DataLength` | at most the cluster heap, and for a directory at most `MAX_DIRECTORY_BYTES` and whole clusters | `StreamPastHeap`, `DirectoryTooLong`, `DirectoryLengthNotClusters` |
| `FirstCluster` with a `DataLength` | a first cluster of zero means a length of zero, and the reverse | `StreamWithoutAllocation`, `AllocationWithoutLength`, and for a directory `DirectoryWithoutAllocation` |
| `FileAttributes` | five bits defined, eleven reserved and zero | `ReservedAttributes` |
| `AllocationPossible` | set on every stream extension | `AllocationNotPossible` |
| The three times | a date the calendar has, and hundredths of 0 to 199 | `MalformedTimestamp`, naming which of the three |
| `CharacterCount` | 0 to 11, and a label carries no `U+0000` | `LabelTooLong` past 11, and `LabelNulUnit` for a label holding a NUL, for which `volume_label` answers `None` rather than a name that is not one |
| The label's characters | only those a name holds | `LabelForbiddenCharacter`, and the label is still handed back |
| `NameLength` | the set carries exactly the name entries it needs, and the name ends where it says | `IncompleteEntrySet` short of them, `ExcessNameEntries` past them, and `NameRunsOn` where the unit after the name is not zero |
| The root's own entries | one bitmap, one up-case table, one label | `DuplicateRootEntry` inside the root, `MisplacedRootEntry` outside it |
| `ActiveFat` | set only on a volume with two allocation tables | `ActiveTableAbsent` |
| `PercentInUse` | 0 to 100, or 255 for "not known" | a value between the two is its own remark, distinct from a percentage that is merely stale |
| The extended boot signature | `0xAA550000` ending each of the eight sectors | `BadExtendedBootSignature`, once per region |
| A table entry in a chain | never the bad-cluster mark | `BadClusterInChain`, named as that rather than as a cluster number that is too high |

### Names, and whose idea of case decides them

A name is up to 255 UTF-16 code units, carried fifteen at a time in the entries behind a
file's stream extension, and reassembled whole.

**Every name the reader hands back is one a directory can hold**. A `.`, a `..`, or an empty
name is `ReadError::HostileName` rather than an entry in the list. So is a path separator or
a NUL. Each is refused at the one place an entry's bytes become a name. Nothing about the
field rules any of them out. An exFAT name is UTF-16 and can spell anything, so a crafted volume
can spell `..` in a perfectly well-formed set.

Beside the name, the entry records a **hash of its up-cased form**. A driver compares that
hash to skip a set without reassembling the name in it. The reader recomputes it.

A wrong hash costs no data, and makes the file invisible to every driver that trusts the
field. That is worse than corruption for being silent. It is a failure no checksum covers,
since the set's own checksum is satisfied by a hash and a name that disagree.

The folding both of those go through is **the volume's own**. `Reader::open` reads the
up-case table out of the cluster heap and verifies it against the checksum its describing
entry advertises. It decodes the table's run compression, and folds every comparison and
every hash through it.

A reader that folded through a table of its own would resolve names a driver does not, and
miss names a driver finds. The difference is real rather than theoretical. A volume is free
to fold every character past the first 128 its own way. The format fixes those 128, so a
table folding ASCII otherwise is `UpcaseMandatoryMapping`, which a strict read refuses.

A lookup reads a directory only as far as an exact match, as FAT's does, so
`Limits::max_walk_entries` does not limit it. A name matched through the table reads on to
the directory's end, since an exact match further on is the one returned.

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, Reader, format};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .file(b"/README.TXT".to_vec(), b"hello\n".to_vec(), Metadata::new(0o644, time));
let image = format(source, 64 << 20, FormatOptions::new(1))?;
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;

// Found through the volume's table, which is the same rule that made `README.TXT` and
// `readme.txt` a pair no directory could have held.
assert!(reader.lookup(b"/readme.txt").is_ok());
assert!(reader.upcase().folded_units() > 0);
# Ok::<(), Box<dyn std::error::Error>>(())
```

### What a volume must carry, and what is refused outright

The allocation bitmap and the up-case table are found by reading the root directory and
nowhere else. A volume without one is a volume nothing can allocate in, or one whose names fold
in a way nothing says. A strict open refuses it by name, as `ReadError::MissingResident`.

A lenient open reads the tree, which needs neither. Without the table, or with one whose
clusters cannot be followed, names fold in the 128 characters whose mapping the format fixes.
Without the bitmap, `usage` is an error, since what is free is the bitmap's to say.

A volume recording **two allocation tables** is the transaction-safe variant, and is refused
by name too. Which of the two is live is a flag rather than a convention. Treating such a
volume as an ordinary one is therefore a coin toss dressed as an answer.

### Checking an exFAT volume

`scan` reads the whole volume under `ReadPolicy::Lenient` and collects every deviation
rather than stopping at the first. What it checks is this:

- Both boot regions against their checksums, and the backup against the main one.
- The allocation table's two reserved entries.
- Every entry set's checksum, and every name's hash.
- The up-case table and the allocation bitmap themselves, where they sit in the heap.
- A cluster two streams both occupy.
- Every cluster the tree occupies, held against the allocation bitmap **in both
  directions**.

That last one is a cluster in use and reached by nothing, and a cluster a stream occupies
that the bitmap calls free. The second of those is worth stating, because no checker reaches
it. `fsck.exfat` objects only when a cluster a file *chains through* is marked free, and a
stream declaring consecutive clusters chains through nothing. A bitmap and a tree that
disagreed about an ordinary file would therefore pass a check on most of a volume.

```rust
# extern crate ferrosys;
use ferrosys::exfat::{FormatOptions, OpenOptions, Reader, format};
use ferrosys::{ReadPolicy, TreeBuilder};

let image = format(TreeBuilder::new(), 64 << 20, FormatOptions::new(1))?;
let mut reader = Reader::open_with(
    std::io::Cursor::new(image.as_bytes()),
    &OpenOptions::new().policy(ReadPolicy::Lenient),
)?;
let report = reader.scan();
assert!(report.is_clean());
assert!(!report.has_fatal(ReadPolicy::Strict));
# Ok::<(), Box<dyn std::error::Error>>(())
```

Two states a driver leaves behind are reported and are not faults. They are a volume it had
open and did not put down, and a medium error it recorded. Both are the format correctly
recording something that happened. The volume is well-formed, and every field is what a
driver is supposed to have written. A strict read of a card somebody pulled out of a reader
therefore still succeeds.

Each message says what the bit means rather than which field held it. "The filesystem was
not cleanly unmounted" sends a caller somewhere useful, and "`VolumeFlags` is `0x0002`" does
not. It is the same sentence every family uses for the same state.

## Reading a btrfs

Behind the `btrfs` feature, `ferrosys::btrfs` reads the btrfs family. It is a different shape
of module from the three above, because btrfs is a different shape of format. The others
address storage directly, where **every address in a btrfs is logical** and something has to
translate it.

So this family has **two public entry points**, and they are the two layers the format has.
`Volume` is the address space and the trees on it: which trees are there, what the chunk map
says, and whether every block verifies. `Reader` is the filesystem view built on it: what is
at this path, what it holds, and whether it is what was written.

A caller extracting files wants the second. A caller looking at a damaged image wants the
first, and folding them into one would hide a layer the on-disk format actually draws.

```rust,ignore
# extern crate ferrosys;
use ferrosys::btrfs::{Volume, ondisk::objectid};

let mut volume = Volume::open(std::fs::File::open("root.img")?)?;
let sb = volume.superblock();
println!("{} bytes, {} KiB blocks", sb.total_bytes, sb.nodesize / 1024);

// Every tree the filesystem has, and how many records each holds.
for root in volume.tree_roots()? {
    let name = objectid::name(root.objectid).unwrap_or("subvolume");
    println!("{name}: {} items", volume.tree(root).count_items()?);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

### The bootstrap, and why there is one path and not two

Finding the chunk tree needs the map that reading the chunk tree would build. The format
breaks the circle in the superblock. The chunk items covering the chunk tree's own address
are copied into it, as an array of key-and-chunk pairs. So opening a volume loads that
array, translates the chunk root through it, reads the chunk tree, and has the whole map.
That map is what `ChunkMap` holds, and what every read above it goes through.

There is exactly one translation, and the reason is worth stating because the shortcut is
tempting. On a filesystem a formatter has just written, a chunk's logical start and its
physical start are often close. They are close enough that arithmetic would appear to work.
On a filesystem that has been balanced they are unrelated numbers.

A shortcut would be right on every image this crate could produce, and wrong on half the
images it is pointed at. The failure is not an error. It is a successful read of the wrong
bytes.

A chunk whose stripes are *pieces* rather than whole copies is read from every place a piece
is at. One striped over several is therefore refused by name. So is a profile word the format
does not define, because nothing says what its stripes are. Neither is treated as though the
first stripe were the chunk.

A chunk of one stripe is the whole run in order, and is read as that. The command
`mkfs.btrfs -d raid0` writes one on a single device.

### The copies of the superblock

The format defines **three** locations, which are 64 KiB, 64 MiB, and 256 GiB. It writes a
copy at each one the device holds *all* of. `Volume::mirrors` says what was found at each.
Opening a volume chooses the copy at the highest generation, which is the filesystem's own
rule for which is live. Where the primary verifies, only copies of its own filesystem inside
its device compete.

Every copy is judged whether or not it is the one used, and the states are not one state:

| What was found | What it means |
|---|---|
| `OutsideDevice` | the device is not long enough to hold this copy, so the format wrote none |
| `Truncated` | the device's own recorded length reaches it and the image in hand does not |
| `Absent` | the bytes are readable and are not a superblock |
| `Damaged` | a superblock whose checksum does not cover it |
| `Misplaced` | a superblock recording a different location as its own |
| `Present` | a superblock, at the transaction it records |
| `Diverged` | a superblock at the live transaction that is not a copy of the live one |
| `Foreign` | a superblock of another filesystem, as one written over a used device leaves |

`Misplaced` is the one worth dwelling on. A superblock records where it lives, and that field
is *inside* what its checksum covers. A copy written somewhere other than where it belongs
therefore verifies perfectly, and still says the wrong thing about itself. That is what an
image carved out of a disk at the wrong offset looks like, and no checksum can catch it.

Copies of one transaction hold the same bytes but for their checksum and the location each
records, and one that differs anywhere else is `Diverged`. The log tree is the one exception. A
Linux driver synchronizing a file between two transactions records the log in the first copy
alone. A later copy that names no log is therefore `Present` beside a first that names one.

Under `ReadPolicy::Strict` a copy the device has room for that is anything but `Present` at
the live generation is a refusal. Under `ReadPolicy::Lenient` the volume opens through the
surviving copy and every state is reported. That is the reading a forensic look at a damaged
filesystem wants.

### Walking a tree

Every tree in a btrfs has the same shape, so there is one engine and every tree is read
through it. That shape is internal nodes of key-and-address pairs over leaves of key-and-data
items. They are sorted by a 17-byte key of an object id, a one-byte type, and an offset the
type decides the meaning of. A search goes straight to a key rather than scanning, which is
what makes "the entries of this directory" one descent:

```rust,ignore
# extern crate ferrosys;
use ferrosys::btrfs::{Volume, ondisk::{DiskKey, ItemType, objectid}};

let mut volume = Volume::open(std::fs::File::open("root.img")?)?;
let root = volume.root_tree();

// Every record of one tree, in key order, with the item's own bytes.
volume.tree(root).for_each_item(|key, data| {
    println!("{:?} {} bytes", key.kind.name(), data.len());
    true
})?;

// Or straight to one: the first record at or after a key.
let found = volume.tree(root).find_first(DiskKey::first_of(objectid::FS_TREE, ItemType::ROOT_ITEM))?;
# let _ = found;
# Ok::<(), Box<dyn std::error::Error>>(())
```

An item type the format has grown since this release keeps its byte and answers `None` to
`name`. That is deliberate, and it is the *opposite* of what an unknown feature bit gets. A
feature bit is the format telling a reader in advance that it will not understand what
follows. An unrecognized item is a record this reader has no opinion about, sitting beside
records it does. A reader that refused what it could not name would refuse every filesystem
that has been used.

### What bounds a walk

An image that was crafted rather than formatted can describe a tree that is not one. Each
way of doing so has its own guard:

- **A count larger than the block holds** — checked against the room the block has, in the
  units its own level says it holds.
- **An item whose data escapes its leaf** — a leaf fills from both ends, so the data must
  begin past the array describing it and end within the block. The arithmetic is 64-bit
  whatever the target's pointer width is. A crafted offset therefore behaves the same on a
  32-bit machine as on the one this was developed on.
- **A leaf whose data is not packed** — every item's data abuts its neighbor's. Bounding each
  item separately does not imply this, and the difference is a defect class. Data moved
  within a leaf, with the offsets moved to match, leaves every item inside the block. It
  also leaves every item pointing at bytes that are not its own.
- **A block reached twice** — every address a descent visits is remembered.
- **A child at the wrong height** — a child is exactly one level below its parent, and no
  block sits above level 7, the highest the format defines. A descent therefore has a
  decreasing measure independent of the visited set, and terminates whatever the addresses
  say.
- **Keys out of order** — a tree that is not sorted is not a tree, and a search over one
  silently misses items rather than failing.
- **A tree larger than the caller will hold** — `Limits::max_walk_entries` caps what one walk
  visits.

Beside those, every block carries a checksum over itself. This crate recomputes each one from
the bytes that came off the device, rather than from a value re-serialized through its own
types. A structure whose coverage of a format is partial cannot reproduce a foreign tool's
bytes. A verifier built on one would report every filesystem it did not write as damaged.

A block also records its own logical address, the filesystem it belongs to, and the
transaction that wrote it. All three are held against what the reader believed when it went
to fetch it, the transaction against the one its parent's pointer records. Those are checks
no checksum can make, for the same reason `Misplaced` is: the fields are inside what the
checksum covers.

A tree block in a mirrored block group has a copy in each stripe. A strict read refuses a
block whose first copy fails those checks. A lenient read takes the next copy, failing only
where every copy fails, and `scan` names the block and which copy served it. File data in a
mirrored block group is read the same way, the checksum recorded for each sector deciding
which copy of it holds.

Every place a lenient read goes on and a strict one stops is kept. `passed_deviations`, on
the reader and on the volume beneath it, says what they were.

### What it refuses to read at all

Some filesystems are entirely well-formed and beyond this reader. Each is refused by a
name saying what it would take, rather than by an unexpected value:

- An `incompat` feature bit outside `SUPPORTED_INCOMPAT`, named. One the format grew after
  this release is given as its bit position instead.
- A checksum algorithm outside the four the format defines, named by its number. Comparing
  bytes against a digest this reader cannot produce would report every block of a healthy
  filesystem as damaged.
- A filesystem spanning more than one device. The image in hand is then a part of it rather
  than the whole.
- A chunk profile whose stripes are not copies, but for `raid0` over one stripe.
- A file whose bytes are stored in an encoding this build has no decoder for. The refusal
  names the algorithm and the Cargo feature that compiles its decoder.

### Compressed extents

The format stores a file's bytes as DEFLATE, LZO1X, or Zstandard where a mount or
`mkfs.btrfs --compress` asks for it.
Each is a Cargo feature: `zlib`, `lzo`, `zstd`. What a build carries decides two different
things, and the difference is the format's rather than this crate's:

- **A file** stored with an algorithm this build cannot decode is refused by name
  (`ReadError::UnsupportedCompression`), and every other file on the filesystem reads.
- **A filesystem** advertising LZO or Zstandard in its `incompat` word cannot be opened at all
  without that decoder. The word is the format saying in advance that a reader without it will
  misread what follows. DEFLATE sets no such bit, because every reader of this format has
  always understood it, so a filesystem using it opens either way.

Verification needs none of them, and the reason is worth knowing. The checksums cover the
bytes **on the volume**, so `verify_data` checks a compressed extent without expanding it.

A record's declared expansion is a number the image supplied, and it is the size of a buffer.
It is held to what the format compresses in, which is 128 KiB, before a byte is allocated for
it. A record claiming more is refused. An inline record's stream is undone into a whole sector's
room, as a kernel compresses one, and the file is its first `ram_bytes`. A regular extent's
stream needs to reach only the file's end, which is where `mkfs.btrfs --compress` stops one.
A stream that stops before a byte the file reads is refused.

### The filesystem view

`Reader` is the layer that reads those items as files. Opening one reads the volume and then
the root tree. The root tree is what says how many subvolumes there are, and where each one's
tree begins:

```rust,ignore
# extern crate ferrosys;
use ferrosys::btrfs::Reader;

let mut reader = Reader::open(std::fs::File::open("root.img")?)?;
for sub in reader.subvolumes() {
    println!("{}: {}", sub.id, String::from_utf8_lossy(&sub.name));
}

let node = reader.lookup(b"/etc/hostname")?;
println!("{} bytes, mode {:o}", node.item.size, node.item.mode & 0o7777);
print!("{}", String::from_utf8_lossy(&reader.read_data(&node)?));

// Held against the checksums the filesystem recorded for it.
reader.verify_data(&node)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

An inode is **a subvolume and a number together**, which is what `Node` carries. Inode 256,
a subvolume's root directory, exists in every subvolume, and they are different directories.
A reader keyed on the number alone would therefore hand back one for the other.

A directory holds every entry twice on purpose. One is a `DIR_ITEM` keyed by the hash of the
name, which is what `lookup` descends to. The other is a `DIR_INDEX` keyed by the entry's
sequence number, which is the order `read_dir` lists in. Each is used for what it is keyed
for. There is no `.` or `..` entry to filter out, because btrfs stores neither.

A directory entry whose location names a `ROOT_ITEM` rather than an inode, and which the
subvolume's backref names, is **where a subvolume is mounted**. Stepping through it
continues in another tree entirely. A walk crosses those seams, so what it yields is every
name in the filesystem rather than every name in one tree. Any other entry naming a
subvolume is the one a snapshot keeps for a nested subvolume. It reads as an empty directory
whose `Node::stub` is true.

The backref is therefore the one way to a subvolume's files. It can lead to no entry naming the
subvolume. Every entry that does then reads as empty, and the files are gone from the read with
nothing said. So opening a filesystem holds each subvolume to it. A strict open refuses the
filesystem, and a lenient one enters the subvolume at the entry that names it. The same goes
for a subvolume whose tree holds no root directory, which a lenient read shows as empty.

The two copies of an entry say the same thing. A strict `read_dir` or walk refuses an entry only
one of them holds, or whose copies name two different things. The refusal is
`ReadError::EntryCopies`. A strict `lookup` refuses in the same way one it finds that the
directory does not list the same. A name with no `DIR_ITEM` is one `lookup` does not find.

A lenient read records the disagreement, lists what the `DIR_INDEX` says, and looks up what the
`DIR_ITEM` says. `scan` reports it with the name.

An entry also records what type of file it names. A strict read refuses one that disagrees
with the inode. A lenient read takes the inode's word, and passes over a name that leads to
no inode at all.

A run of a file that was never written reads back as zeros, and the format spells that two
ways. With `no-holes` there is no extent record at all, and a reader has to notice the
absence. Without it there is a record whose extent address is zero, and a run no record
covers is damage. An inode also counts the bytes its extents hold, which is how a missing
record shows on a filesystem with `no-holes`. A strict read refuses a file whose records
cover less or more than that count, as `ReadError::ExtentBytes`. A lenient one records it and
reads the run as zeros, and `scan` reports it.

A preallocated extent reads back as zeros too, because handing back what is on the volume
there would be handing back another file's deleted bytes.

### What data checksums buy

btrfs keeps a checksum per sector of every data extent in a tree of its own.
`Reader::verify_data` is what holds a file's bytes against them. The algorithm is the one
the filesystem was formatted with: crc32c, xxhash64, SHA-256, or BLAKE2b. The reader
computes all four, for its metadata and its data alike.

**No other family in this crate can make this check**. ext4 checksums its metadata and not
its data, and neither FAT nor exFAT checksums anything. A file whose bytes decayed on the
medium sits under trees that are entirely well-formed, and verifies perfectly at every level
but this one.

Four kinds of run are skipped, each for a reason the format states. An inline record's bytes
sit in a leaf, whose own checksum covers them. A hole and a preallocated extent hold nothing
to check, and a file whose inode carries `NODATASUM` has no
checksums recorded at all.

A run with no checksum recorded is reported rather than passed. Treating a missing record as a
pass would make the whole check vacuous on the one image it most matters for. A checksum
recorded under a preallocated extent is the reverse. The run was written, and the zeros it
reads as are not what the file holds. That too is a refusal.

### Scanning a whole filesystem

`Reader::scan` walks every tree and reports rather than stopping, which is what a caller asking
"is anything wrong with this image" wants. Four of what it reports are described here.

**A live log tree**. A filesystem that was not cleanly unmounted has a nonzero `log_root`, and
the committed trees are stale with respect to it. The btrfs reader never replays a log tree,
so what it reads is the last committed transaction. The finding says so, after the sentence
every family uses for a filesystem left mounted.

Its grade is conformance, the one a strict open refuses at. Every byte read is trustworthy, and the filesystem holds writes this reader
does not hand back. The message says what is *missing* rather than which field held an
unexpected value.

**A tree block read through a later copy**. Its first copy failed its checks, so a lenient
read took the next one. The finding names the block and the copy that served it, at the
integrity severity, since one copy of the filesystem's own metadata is damaged.

**An item type this reader has no opinion about**. Skipped, counted, and named, one finding per
type with the count. A used filesystem carries thousands of records of a handful of types
nothing here interprets. A report with one entry per record is a report nobody reads.

**A name recorded on one side alone**. A directory lists the inode an entry names, and the inode
records the directory, the place and the name. An entry whose inode does not record it is named,
and so is a record no entry answers. An inode that records no name at all is named as well,
unless the filesystem lists it as being deleted. A file unlinked while open leaves one of those
until the last handle on it closes.

A finding from this family carries no byte offset, and that is deliberate. Every address it
reports is logical, and the byte one sits at is on the far side of the chunk map. A finding
with no offset is honest. One carrying a logical address multiplied by something would name a
byte that is nothing in particular.

### Planning a layout

`ferrosys::btrfs::plan_layout` answers, as a pure function, where every chunk of a btrfs of a
given shape sits. It takes a volume length, a sector and node size, and how each kind of
block group is replicated. It also takes the feature words, the checksum algorithm, and how
much content the filesystem will be given.

It returns every chunk in ascending logical order with the device offset of each copy. It
returns which superblock locations the device has room for, and a bound on the metadata the
whole of it spends.

```rust
# extern crate ferrosys;
use ferrosys::btrfs::{PlanRequest, Profile, plan_layout, minimum_volume_bytes};
use ferrosys::btrfs::ondisk::BlockGroupFlags;

let layout = plan_layout(&PlanRequest::new(1 << 30))?;

// Two address spaces, advancing at different rates: a chunk covers its length of logical
// space and its length times its copy count of the device.
for chunk in &layout.chunks {
    println!(
        "{:#x}..{:#x} in {} cop{}",
        chunk.logical,
        chunk.logical_end(),
        chunk.copies.len(),
        if chunk.copies.len() == 1 { "y" } else { "ies" },
    );
}

// Metadata is replicated by default, so the device gives up twice the logical space for it.
let metadata: u64 = layout.chunks_of(BlockGroupFlags::METADATA).map(|c| c.length).sum();
assert!(layout.device_bytes_used() > metadata);

// Whether a device can hold a btrfs at all is a question with an answer before any of this.
assert!(minimum_volume_bytes(Profile::Dup, Profile::Single) > (100 << 20));
# Ok::<(), Box<dyn std::error::Error>>(())
```

Two things it does that are worth knowing about.

**It refuses a feature whose prerequisites were not asked for**. Recording block groups in a
tree of their own is defined only for a filesystem that meets two conditions. That
filesystem also keeps free space in a tree, and records holes by their absence. Asking for
the first without the other two is a
`GeometryError::FeatureIncoherent` naming what is missing. It is not a layout quietly built
without the feature its caller named. A filesystem built without a feature it was described
as having is a filesystem other than the one that was asked for.

**The first mebibyte holds no chunk, and on a filesystem with replicated metadata neither does
the span after it**. The first is the format, since a superblock lives at 64 KiB. The second
is unallocated space a driver allocates from later. It allocates from it exactly as it
allocates from the space past the last chunk. The layout carries it so that a planned
filesystem and one the format's own tooling produces put the same chunk at the same
address.

### Writing one

`ferrosys::btrfs::format` turns a source tree and a plan into bytes. What comes out is a
complete btrfs:

- Ten trees, and one more per subvolume. The ten are the chunk, device, extent, root,
  filesystem, checksum, UUID, free-space, block-group, and data-relocation trees. A request
  that clears `free-space-tree` or `block-group-tree` leaves that tree out.
- Every block checksummed.
- Every allocated block recorded in the extent tree, with the tree that owns it.
- A checksum beside every sector of file data, in the algorithm the plan names.
- Every superblock copy the device has room for, written last.

```rust
# extern crate ferrosys;
use ferrosys::{Metadata, Timestamp, TreeBuilder};
use ferrosys::btrfs::{FormatOptions, GENERATION, Reader, Volume, format};

let time = Timestamp::from_secs(1_700_000_000);

// The five values a formatter would conventionally invent are inputs, so two formats of the
// same tree at the same parameters are the same bytes.
let options = FormatOptions::new([0x11; 16], time)
    .chunk_tree_uuid([0x22; 16])
    .device_uuid([0x33; 16])
    .subvolume_uuid([0x44; 16]);

let source = TreeBuilder::new()
    .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
    .file(b"/etc/hostname".to_vec(), "ferrosys\n", Metadata::new(0o644, time));

let image = format(source.clone(), 1 << 30, options.clone())?;
assert_eq!(image.as_bytes(), format(source, 1 << 30, options)?.as_bytes());

// btrfs has a field for every property a source states, so nothing was lost on the way in.
assert!(image.fidelity().is_faithful());

// Read it back. Ten trees: the eight a root item names, and the root tree and chunk tree the
// superblock points at directly.
let mut volume = Volume::open(std::io::Cursor::new(image.as_bytes()))?;
assert_eq!(volume.superblock().generation, GENERATION);
assert_eq!(volume.tree_roots()?.len(), 10);

// And as a filesystem.
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
let node = reader.lookup(b"/etc/hostname")?;
assert_eq!(reader.read_data(&node)?, b"ferrosys\n");
// Every byte of it against the checksum written beside it.
reader.verify_data(&node)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

An empty filesystem is `TreeBuilder::new()`, which is a source with no entries in it.

What the geometry must be is `FormatOptions::plan`, and a feature word has a method of its
own. The smallest volume depends on how metadata is replicated. It is 109 MiB where
metadata is kept twice, which is the default, and 45 MiB where it is kept once:

```rust
# extern crate ferrosys;
use ferrosys::btrfs::ondisk::{ChecksumType, CompatRoFlags};
use ferrosys::btrfs::{
    DEFAULT_COMPAT_RO, DEFAULT_INCOMPAT, FormatOptions, PlanRequest, Profile, Reader, format,
    minimum_volume_bytes,
};
use ferrosys::{Timestamp, TreeBuilder};

let smallest = minimum_volume_bytes(Profile::Single, Profile::Single);
assert_eq!(smallest, 45 << 20);

let options = FormatOptions::new([0x11; 16], Timestamp::from_secs(1_700_000_000))
    .plan(
        PlanRequest::new(smallest)
            .metadata_profile(Profile::Single)
            // Every checksum on the volume, of the metadata and of the file data.
            .checksum(ChecksumType::Sha256),
    )
    // A filesystem a kernel older than 6.1 mounts.
    .features(
        DEFAULT_INCOMPAT,
        DEFAULT_COMPAT_RO.without(CompatRoFlags::BLOCK_GROUP_TREE),
    );
let image = format(TreeBuilder::new(), smallest, options)?;

let reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
assert_eq!(reader.volume().checksum_type(), ChecksumType::Sha256);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`format_to` streams the same bytes into any `Write + Seek` destination instead of collecting
them. Only the blocks the filesystem occupies are written and nothing is read back, so a file
destination stays sparse. An empty btrfs is a few hundred kibibytes of metadata whatever the
volume's length. What a format costs beyond the file data therefore does not grow with the
volume at all.

`FormatPlan::fit` sizes a filesystem to hold a source instead, never below its
profiles' minimum. Its `Slack` is room for file data. That is the space left in the data
chunks, and the device space no chunk claims shared out between the data profile's copies.

A source holding what `btrfs check` refuses is refused before the destination opens. That is
a link target that is empty, holds a NUL, or is a sector or longer. A target of 4096 bytes
or more is refused at any sector size, being longer than a path. It is also a name
holding a NUL, or an attribute name past 255 bytes. So is a device number wider than its
field, and more names sharing a hash than one record joins.

**One transaction, and nothing is ever rewritten**. A filesystem written here is at
`btrfs::GENERATION` and stops, which is what makes the whole of it decidable before the first
byte is placed. Two consequences are visible in the result, and are properties rather than
accidents. Every block group is filled from its start, and left with a single run of free
space. Every tree's leaves are packed full in key order.

### Subvolumes

A subvolume is a filesystem tree of its own inside the same address space. It is the layout
every distribution that defaults to btrfs expects. A caller names which of the source's
directories become one, by path:

```rust
# extern crate ferrosys;
use ferrosys::{Metadata, Timestamp, TreeBuilder};
use ferrosys::btrfs::{FormatOptions, Reader, SubvolumeRequest, format};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory(b"/@".to_vec(), Metadata::new(0o755, time))
    .file(b"/@/hostname".to_vec(), "ferrosys\n", Metadata::new(0o644, time))
    .directory(b"/@home".to_vec(), Metadata::new(0o755, time));

let image = format(
    source,
    1 << 30,
    FormatOptions::new([0x11; 16], time)
        .subvolume(SubvolumeRequest::new(b"/@".to_vec(), [0x55; 16]))
        .subvolume(SubvolumeRequest::new(b"/@home".to_vec(), [0x66; 16]))
        // Where a mount that names no subvolume lands.
        .default_subvolume(b"/@".to_vec()),
)?;

let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
// Three: the one every btrfs has, and the two that were asked for.
assert_eq!(reader.subvolumes().len(), 3);
assert_eq!(reader.default_subvolume(), reader.subvolumes()[1].id);

// A walk crosses the seam rather than stopping at it, so what it yields is the filesystem.
let node = reader.lookup(b"/@/hostname")?;
assert_eq!(reader.read_data(&node)?, b"ferrosys\n");
# Ok::<(), Box<dyn std::error::Error>>(())
```

A subvolume root is still a directory. The source declares it as one, and the request says
which of those directories becomes the root of a tree of its own. A hard link cannot span two
of them, and no btrfs holds one. A source that names one is therefore refused rather than
written as a copy.

## Reading an APFS container

Behind the `apfs` feature, which the default build leaves out, `ferrosys::apfs` reads APFS.
An APFS partition holds one container, and the container lists up to a hundred volumes.
Each volume is a filesystem of its own, with its own tree of files and its own inode
numbers, and none is inside another. So the family has two entry points. `Container` is the
pool of blocks: its newest whole checkpoint, its object map, and every volume it lists.
`Reader` is one volume read as files.

```rust,no_run
# extern crate ferrosys;
use ferrosys::apfs::{Container, OpenOptions, Reader, VolumeSelector};

let container = Container::open(std::fs::File::open("disk.img")?)?;
for volume in container.volumes() {
    // A volume this crate does not read says why, before anything is opened.
    let state = volume.refusal().map_or("read".to_string(), |why| why.to_string());
    println!("{} {}: {state}", volume.slot, String::from_utf8_lossy(volume.name()));
}

// One volume, by name. Without a selection, the volume in the container's first slot.
let options = OpenOptions::new().volume(VolumeSelector::Name(b"Data".to_vec()));
let mut reader = Reader::open_with(std::fs::File::open("disk.img")?, &options)?;
for entry in reader.walk()? {
    println!("{} bytes  {}", entry.node.size(), String::from_utf8_lossy(&entry.path));
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Every object the read reaches is verified by its checksum. It is held to the reference that
reached it: its type, the identifier it records as its own, and the transaction that wrote
it. A tree node's first key is held to its parent's key for it. An incompatible feature this
crate does not read is refused, a sealed volume and a Fusion container among them. So are an
encrypted volume, one whose encryption is changing, a pending revert, and names keyed without
a hash. Each refusal names what it would take to read it.

A container keeps its last few checkpoints, and `Container` opens at the one macOS mounts. That is
the newest whose objects all verify: the space manager, the reaper, the free queues, the object
map and the volume superblocks.
`Container::passed_over` names each newer one and why it is not the live one, and a scan reports
it. Where every checkpoint reaches damage, the newest is the one that is read.

A path component finds the entry whose stored name is exactly it, or else the one the volume
takes to be the same name. Two names are the same where their canonical decompositions are,
case-folded on a volume whose names fold case.

A file's content is its data stream's extents. A hole is an extent at block zero and reads as
zeros, and a window no extent covers is refused.

A file macOS compressed keeps its content after its compression header or in its resource fork
instead, and is read through that. The header is followed by one chunk, or the fork by a chunk
table and then each 64 KiB chunk. Each chunk is a zlib, LZVN, LZFSE or LZBITMAP stream, read
under that algorithm's feature. Or it is the content itself after the marker byte `0xCC`, which
every build reads.

A compression type this build does not decode is refused by its number rather than read as the
file's empty data stream. Where a feature compiles its decoder, the refusal names that feature. A
chunk holding an LZFSE block of a kind the decoder does not read is refused the same way, as
`ReadError::UnsupportedChunk`.

A volume's snapshots are views of it. `snapshots` lists them, and a volume opened at one
reads as that snapshot keeps it:

```rust,no_run
# extern crate ferrosys;
use ferrosys::apfs::{OpenOptions, Reader};

let mut reader = Reader::open(std::fs::File::open("disk.img")?)?;
for snapshot in reader.snapshots()? {
    println!("{} at transaction {}", String::from_utf8_lossy(&snapshot.name), snapshot.xid);
}

let options = OpenOptions::new().snapshot(b"before-upgrade".to_vec());
let mut past = Reader::open_with(std::fs::File::open("disk.img")?, &options)?;
let node = past.lookup(b"/notes.txt")?;
let then = past.read_data(&node)?;
# let _ = then;
# Ok::<(), Box<dyn std::error::Error>>(())
```

`scan` holds a volume to its own account of itself. It verifies every node of its tree, and
checks the counts its superblock keeps against the records the volume holds. It checks each
directory's child count, each link count, each entry's type and hash, and each data stream's
reference count the same way. A file no name reaches is a finding too. Every inode a name
reaches is read as a read of it would be, short of decoding its content. So an extent, an
attribute, a chunk table, or a link target a read refuses is a finding.

## Formatting an APFS container

`ferrosys::apfs::format` writes a container, its first volume populated from a source and
each other volume from the contents its request gives it. What comes out is this:

- Two transactions, both kept. The first commits the container alone, and the second adds
  the volumes, everything they hold, and frees what it supersedes.
- Every object checksummed, and block zero a copy of the newest checkpoint's superblock.
- Empty, one volume is block for block what `newfs_apfs` writes into a file of that size and
  block size, on the profile's release. Only five things differ: the
  identifiers, the times, the program name, the counters and the newest mounted version. The
  first two are inputs.

```rust
# extern crate ferrosys;
use ferrosys::apfs::{
    Container, FormatOptions, NameKind, ReleaseProfile, Reader, VolumeName, VolumeRequest, format,
};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

// Every value a formatter would conventionally invent is an input: the container's identifier,
// each volume's, and the one instant the container records.
let time = Timestamp::from_secs(1_700_000_000);
let volume = VolumeRequest::new(VolumeName::new("Data")?, [0x22; 16])
    .names(NameKind::CaseKeeping);
let options = FormatOptions::new([0x11; 16], time, volume).profile(ReleaseProfile::Macos26);
let source = TreeBuilder::new()
    .root(Metadata::new(0o755, time).owned_by(501, 20))
    .directory("/etc", Metadata::new(0o755, time))
    .file("/etc/hostname", "ferrosys\n", Metadata::new(0o644, time));

let image = format(source.clone(), 64 << 20, options.clone())?;
assert_eq!(image.as_bytes(), format(source, 64 << 20, options)?.as_bytes());

// Read it back with this crate's reader, and hold it to its own account of itself.
let container = Container::open(std::io::Cursor::new(image.as_bytes()))?;
assert_eq!(container.volumes()[0].name(), b"Data");
let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
let node = reader.lookup(b"/etc/hostname")?;
assert_eq!(reader.read_data(&node)?, b"ferrosys\n");
assert!(reader.scan().anomalies().is_empty());
# Ok::<(), Box<dyn std::error::Error>>(())
```

A volume holds every property a source states. That is owners, modes, four times to the
nanosecond, hard links, device nodes, pipes, sockets and extended attributes.

An attribute of up to 3,800 bytes is held in its record, and a larger one in a stream of its
own. A name is at most 127 bytes, the longest `setxattr` sets on macOS (`MAX_XATTR_NAME`).
The writer refuses a longer one, which macOS lists and refuses to read. An entry naming one
attribute twice is refused. Attributes of every namespace are stored as given, `security.*`
and the POSIX ACLs of `system.posix_acl_*` among them, which macOS keeps and does not
interpret.

A name is held to what macOS creates under the profile's Unicode version. It is UTF-8, at most
255 UTF-16 code units, and every code point in it is one the version assigns. Two names a
directory compares as one are refused, naming both.

An entry's `Darwin` part is held too: its BSD flags, and a compressed file's stored form. The
header and resource fork are written as given, under the flags macOS gives a compressed file,
and a read decodes them. The part's `UF_COMPRESSED` follows the form: it is set where a form
is given and cleared where none is. A form whose header contradicts the file is refused as
`ModelError::CompressedForm`, naming the `CompressedFault`.

Identifiers are taken in a depth-first walk of the tree. Each directory's entries are taken in
the order its records sort. That is how `hdiutil create -srcfolder` numbers a tree on a volume
of the same kind.

`NameKind::CaseFolding`, the default, compares names with case folded, as a Mac formats a
volume unless told otherwise. `NameKind::CaseKeeping` keeps case, as `newfs_apfs -e` does.
Both compare a name by its canonical decomposition, so two spellings of one accented letter
are one name on either.

The release profile fixes the two words of a volume superblock that differ between releases.
It also fixes the Unicode version names are held to, and it is macOS 26 by default.
`format_to` writes to a seekable destination instead, touching only the blocks the container
occupies and reading a file's bytes a window at a time. A 16 TiB container is a sparse file
of a few megabytes of writes and what its volume holds. A second volume and more take the
next places and identifiers, each holding what `VolumeRequest::contents` gives it, or
nothing.

A `VolumeGroup` joins a System volume and a Data volume as macOS joins the two it boots from.
Each records its role, and both record the Data volume's identifier as the group's. The System
volume numbers its files from `0x0FFF_FFFF_0000_0010` on. No inode of it shares a number with
one of the Data volume's. Every object is where it is in the same
container without the group. A root snapshot of the System volume carries the group as one
taken after the volume joined it would.

`VolumeRequest::firmlinks` gives the System volume `Firmlinks`, the directories macOS joins to a
path in the Data volume. Each listed directory it holds gets the flag `FIRMLINK_FLAG` beside its
own, as macOS 27 marks its own. It also gets the attribute `com.apple.fs.firmlink`, holding its
target and a NUL, at most `MAX_FIRMLINK_TARGET` bytes before it.
`FormatPlan::firmlinked` counts the directories marked, since a line naming one the volume does
not hold marks nothing.

```rust
# extern crate ferrosys;
use ferrosys::apfs::{
    Firmlinks, FormatOptions, FormatPlan, VolumeGroup, VolumeName, VolumeRequest,
};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let dir = Metadata::new(0o755, time);
let system = TreeBuilder::new()
    .directory("/etc", dir)
    .directory("/shared", dir);
let data = TreeBuilder::new().directory("/shared", dir);
let links = Firmlinks::parse(b"/shared\tshared\n")?;

let options = FormatOptions::new(
    [0x11; 16],
    time,
    VolumeRequest::new(VolumeName::new("System")?, [0x22; 16]).firmlinks(links),
)
.volume(VolumeRequest::new(VolumeName::new("Data")?, [0x33; 16]).contents(data))
.volume_group(VolumeGroup::new(0, 1));
let plan = FormatPlan::new(system, 1 << 30, options)?;
assert_eq!(plan.firmlinked(), 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`FormatPlan::fit` sizes a container to its contents instead, with room left in it, as ext's
does. It plans candidate sizes and places every volume's content into each. The size it
returns is a whole number of blocks that places, and the block below it does not.

The room is what macOS lets any user write, `ApfsLayout::writable_blocks`. It is the free
blocks the newest space manager records, less what macOS keeps free before a write. A change
is refused where fewer blocks are free than it asks for, what its transaction holds, and a
margin. A write of up to a mebibyte asks for its data's blocks and up to 172 more. For a
process that is not root, the margin is a hundredth of the blocks counted twice. The first
count is held to 100 to 4,000, the second to 25 to 4,096.

A file that grows is given room ahead of it, as much as 4,095 blocks in one change once it is
large. That change asks for 256 blocks beside them, and a transaction held at most 143 at any
refusal. The writable count leaves all of it out, so no write of the room misses.

Each file's records take room beside its data, about a block for every sixteen files.
`Slack::None` asks for no room. It gives a container macOS mounts and
refuses a new file in.

```rust
# extern crate ferrosys;
use ferrosys::apfs::{FormatOptions, FormatPlan, NameKind, VolumeName, VolumeRequest};
use ferrosys::{Metadata, Slack, Timestamp, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let volume = VolumeRequest::new(VolumeName::new("ramdisk")?, [0x22; 16])
    .names(NameKind::CaseKeeping);
let options = FormatOptions::new([0x11; 16], time, volume);
let source = TreeBuilder::new().file("/hello", "hello\n", Metadata::new(0o644, time));

// A container sized to the source with a mebibyte of it still free.
let plan = FormatPlan::fit(source, options, Slack::Bytes(1 << 20))?;
assert!(plan.layout().free_blocks() >= 256);
assert_eq!(plan.container_bytes() % 4096, 0);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Opening an image without knowing what it is

`open` classifies a source and hands back the reader for whichever family claimed it,
already open over the same bytes at the same offset. The result is an enum of concrete
family readers rather than a common trait, because the readers are genuinely not
interchangeable. Three of them have inodes, link counts, owners, modes, symbolic links, and
extended attributes. The other two have none of the six:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{FsReader, open};

match open(file)? {
    FsReader::Ext(mut reader) => { let _ = reader.superblock(); }
    FsReader::Fat(mut reader) => { let _ = reader.layout(); }
    FsReader::ExFat(mut reader) => { let _ = reader.upcase(); }
    FsReader::Btrfs(mut reader) => { let _ = reader.subvolumes(); }
    // The enum is `#[non_exhaustive]`: a build compiles in the variants of the families it
    // compiles in, so a match carries a wildcard arm.
    _ => {}
}
```

What every variant does share is `FsTree`, which walks a directory, stats an entry, streams
a file's bytes, and resolves a link. An extraction therefore needs no `match` at all.
`ArchiveSink` and `DirectorySink` are written once against it, and drain whichever family
answered.

`FsTree` also answers one request at a time, which is what a server holding a volume open
needs. `find` resolves a path to the node it names, following symbolic links. `list` gives a
directory's names in byte order, each with its kind and its node, held to the same rule as a
walk. `usage` reports the filesystem's room as an allocation unit, a total, and a count free,
by the format's own account. A missing path is `TreeError::NotFound`.

```rust
# extern crate ferrosys;
use ferrosys::{FsTree, TreeError};

fn names_in<T: FsTree>(tree: &mut T, path: &[u8]) -> Result<Vec<Vec<u8>>, TreeError> {
    let dir = tree.find(path)?;
    Ok(tree.list(&dir.node)?.into_iter().map(|child| child.name).collect())
}
```

`open_with` takes the crate's own `OpenOptions`, which carries the inputs every family takes.
Those are where the filesystem begins and ends, how strictly it is read, and what one read
allocates. A list of the source's bytes that are not the medium's own is one more.

A knob only one family has is on that family's own open, reached by opening its reader
directly. A checksum seed to verify against is one such knob, and a code page to read short
names under is another.

The ext, FAT, exFAT and APFS readers each take an `OpenOptions` of their own, which holds this
value in its `common` field. The btrfs reader takes this value as it is. An input added here
therefore reaches every family.

## Saying what an image is

`detect` reads a source and reports the `Filesystem` family it holds, in the crate root's
own vocabulary. Each variant names one family and carries that family's own
sub-classification. `Filesystem::Ext` carries the `Profile` its feature words classify to,
and `Filesystem::Fat` carries the `FatType` its cluster count derives to.

`Filesystem::ExFat` carries nothing, because that family has nothing to sub-classify. The
format has one revision, and every volume records it. `detect_with` does the same at an
offset within the source, for a partition inside a whole-disk image or a region a carver
located:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{DetectOptions, Filesystem, detect_with};
use ferrosys::ext::Profile;

let what = detect_with(disk, &DetectOptions::new().base(1 << 20))?;
assert!(matches!(what, Filesystem::Ext(Profile::Ext4)));
```

A build answers with the families it compiles in, so the enum is `#[non_exhaustive]` and a
`match` over it carries a wildcard arm. An image nothing claims is
`DetectError::Unrecognized`, whose message names the feature that compiles each family the
build leaves out.

A partition table is asked over the same region, in every build, and a table that reads is a
claim beside the families'. A whole disk, which a table claims and no family does, is
`DetectError::Partitioned`, carrying the table `partition::locate` reads. Each partition's
`offset` and `len` are the `base` and `len` to detect its filesystem with:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{DetectError, DetectOptions, detect, detect_with};

if let Err(DetectError::Partitioned { table, .. }) = detect(&disk) {
    for p in &table.partitions {
        let region = DetectOptions::new().base(p.offset).len(p.len);
        println!("{}: {:?}", p.number, detect_with(&disk, &region));
    }
}
```

`DetectOptions::block_size` names the logical block a GPT or an MBR counts in, as a
`partition::LogicalBlock` of 512, 1024, 2048 or 4096 bytes. An image records none, so by default a
GPT is looked for under each, and an MBR counts in 512-byte sectors. Named, both are read in that
block alone, as a device of that block is read. An Apple partition map records its own block.

A `Table` displays as the messages write it: its scheme, its block, and each partition's number
and region. An `Anomaly` displays as a `Finding` does, its kind named by `AnomalyKind::as_str`.

An anomaly's `partitions` are regions another reading of the disk names. They are how a caller
reaches what the table does not list. One is a partition only a GPT's backup holds, and another is
one whose entry was marked unused and not cleared. Each carries its `offset` and `len` as a listed one does.

A table and a family both claiming one region, or two tables, is `DetectError::Ambiguous`,
which lists the tables beside the families. A filesystem made over a whole partitioned disk can
leave the GPT's backup header in its last sector. A GPT with no MBR in front of it gives way to
a family that claims the region. Such an image detects as its filesystem.

Every family is asked, so what decides an answer is what each one takes as evidence. The
families are of two kinds. One writes a distinctive multi-byte magic at a fixed offset. Two
such magics do not collide, so at most one of those families claims what one formatter wrote.

The other has a marker weak enough to collide, or none. It is classified only by checking a
whole header for internal consistency. FAT is the second kind. Its only fixed marker is the
boot signature at the end of sector 0, which is on every bootable sector ever written. That
includes the master boot record of a disk whose partitions hold something else entirely. So a
FAT volume is recognized by its whole BIOS parameter block agreeing with itself, and never by
that signature.

exFAT is the first kind, with a condition the rule has to name. `EXFAT   ` sits at offset 3
of sector 0. That is exactly where a FAT boot sector keeps eight bytes of arbitrary OEM
text. No FAT driver reads those bytes, and no formatter is constrained in them. A FAT
volume can therefore spell that magic exactly. Claimed on the magic alone, such a volume would
be two families' at once.

An exFAT volume is therefore recognized by the magic **and** by the 53 bytes at offset 11
that the format requires to be zero. A FAT parameter block uses those bytes for its sector
size, its cluster size, and its media descriptor, and cannot leave them empty. Both, or the
claim is not made.

Generally, a family joins the first kind on a magic no other family could write at that
offset. Where the offset is shared, its condition is the magic plus whatever the format
requires that the collision cannot satisfy.

`detect` answers with one family, and refuses an image two claim as `DetectError::Ambiguous`.
`detect_all` answers with every claim. Each asks what an image *is*, not whether it is sound, and
classifies leniently. So an image with a quirk a strict read would refuse still answers here.
`Reader` and `scan` are what say whether a filesystem is well-formed.

Recognizing a filesystem and reading one are separate capabilities, and a build carries
both for every family it compiles in. `open` reaches a reader for whatever `detect` names.
