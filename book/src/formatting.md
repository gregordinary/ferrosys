# Formatting and reading images

`ferrosys` has two halves: a formatter that writes a filesystem image, and a reader that parses
one back. Each filesystem family has its own module, which writes and reads that family's formats:

- `ext` for ext2, ext3, and ext4
- `fat` for FAT12, FAT16, and FAT32
- `exfat` for exFAT
- `btrfs` for btrfs
- `apfs` for an APFS container, behind the `apfs` feature, which the default build leaves out

Some types belong to neither half, so you'll find them at the crate root. They describe a
directory tree, report what a format couldn't store, and identify an image.

Most of this page uses the ext family, because it has the most options and calls. The sections on
FAT, exFAT, btrfs, and APFS explain what's different for each.

## Describing the contents

You list what goes in the filesystem with a `TreeBuilder`. An entry can be a directory, a file, a
symlink, a hard link, or a device, FIFO or socket node. Each has its ownership, mode, and times,
and can have extended attributes. The root directory and `/lost+found` always exist. If you add
one of them, your entry describes the existing directory, and anything you add under `/lost+found`
goes inside it:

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

You can add entries in any order, because inode numbers are assigned in sorted path order. Every
parent directory must be somewhere in the source. If the format can't represent an input, you get
a typed error instead of a silently dropped entry. Two examples are a name over 255 bytes and a
hard link to a directory.

The builder can also add device, FIFO, and socket nodes, extended attributes, and POSIX ACLs. Call
`xattr` right after you add an entry, and the attribute goes on that entry. To attach an ACL,
encode it with `Acl::encode` and use its `system.posix_acl_*` name:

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

A Linux kernel reads the ACLs that ext and btrfs store. The writers for those two families store
each list the way the kernel leaves it after the same `setxattr` call. The image therefore has the
same mode and the same lists that a running system would have.

The permission bits of an access list become the mode's permission bits, with the group bits taken
from the list's mask entry. If an access list only covers the owner, the owning group and other,
the mode already says all of it, so the list isn't stored. The `/srv` above is written with mode
`0755`, and keeps its list because that has an entry for another user. Only a directory can have a
default list.

An ext filesystem stores an attribute's namespace as an index, and only `user.`, `trusted.`,
`security.` and `system.` have one. An attribute with any other name is refused with
`ModelError::XattrNamespaceNotHeld`, which gives the entry and the attribute. If you'd rather drop
such attributes, include `Property::ExtendedAttributes` in `FormatOptions::accepted_loss`. The
format then drops each one, keeps the entry's other attributes, and lists the entry in
`FormatPlan::fidelity`.

Two other cases are refused by default, and dropped if you accept the loss. One is the name
`system.data`, which the format uses itself for a file's inline content. The other is every
attribute, if the feature set doesn't have `ext_attr`.

`Metadata::new` takes one timestamp, and uses it for the entry's access, change, and modification
times. To set them independently, call `Metadata::with_times`. The format call also has a
fixed-time option that overrides every entry's times, so the output is byte-reproducible whatever
times the source has.

`Metadata::with_birth_time` sets when the entry was created. Every family's format has a field for
this. If an entry has no creation time, the writer puts the modification time there. Entries from
a host directory, an archive or a `TreeBuilder` have no creation time unless you set one. Entries
read from an image have the one that the image's format records.

If a family's field can't store a creation time, the format refuses it, as it does for any other
time. APFS refuses one before 1970, because macOS won't read it.

An ext inode of 128 bytes has no field for the creation time, or for the part of a time below a
second. If an entry has either, the format refuses it until you accept the loss in
`accepted_loss`:

- `Property::BirthTime` drops the creation time.
- `Property::TimePrecision` keeps the whole second of each time.

With the `tar` feature enabled, you can read the contents from a tar archive. An `ArchiveSource`
parses the archive into the same entries that a `TreeBuilder` produces, so the rest of the
pipeline is identical. It reads the archive's PAX timestamps, `SCHILY.xattr.*` attributes, and
`SCHILY.acl.*` ACL records.

With `--acls --xattrs`, GNU tar writes each list twice: as the binary `system.posix_acl_*`
attribute, and as `SCHILY.acl.*` text. `ArchiveSource` then uses the binary record, because its
ids are the ones from the source filesystem.

A text record on its own identifies some users and groups by name. `ArchiveSource` looks up each
name in the archive's own `etc/passwd` and `etc/group`. If the accounts are defined elsewhere,
such as in another layer, use `from_reader_with_names` or `from_path_with_names`. They take an
`AccountNames` table, which is checked first.

There are two ways to open an archive, and both give byte-identical images. The only difference is
where the *contents* of regular files are kept:

- `ArchiveSource::from_reader` takes any stream, and reads every body into memory.
- `ArchiveSource::from_path` opens the archive itself and records where each body is. It reads a
  body only when that file is placed, a mebibyte at a time. A format then needs one mebibyte of
  memory for them, instead of the sum of every member.

A source from `from_path` keeps the archive open, so do not modify the archive in place until the
format finishes. You can safely replace it by writing a new file and renaming that over the old
one, because the original inode stays readable.

With the `dir` feature enabled, you can use a directory tree on your machine. A `DirectorySource`
walks the tree into the same kind of entries. The directory you point it at becomes the filesystem
root, and everything under it keeps its path relative to that. The walk records:

- Modes, ownership, and all three times to the nanosecond.
- Symlinks, recorded and never followed.
- Hard links, and device, FIFO and socket nodes.
- Extended attributes with their POSIX ACLs.

The ACLs are in the version-2 form that Linux system calls use. The family you write the tree to
narrows them to the form it stores.

`DirectorySource` is built on Linux, because the metadata and the extended attributes it reads are
Linux's. On another platform, the feature still compiles but the type is absent. `ArchiveSource`
is the portable way to describe a tree. Everything else the crate does is the same everywhere:
planning, writing, reading, and scanning.

```rust,ignore
# extern crate ferrosys;
use ferrosys::DirectorySource;
use ferrosys::ext::{FormatOptions, format_to};

// A build that does not run as root records its own uid on every file it walks, so the
// override is what makes the image root-owned.
let source = DirectorySource::from_path("staging/rootfs")?.owner(0, 0);
let out = std::fs::File::create("rootfs.img")?;
format_to(out, source, 512 << 20, options)?;
```

The walk sorts its entries by path and its attributes by name. If several names share an inode,
the first in sorted order becomes the file, and the rest become hard links to it. The same tree
therefore gives the same list of entries, whatever order the host lists its directories in.

Each file is read when it is placed, a mebibyte at a time, and isn't kept open in between. The
tree can therefore have any number of files.

The times on those entries come from the host, and two of the three can change between one walk
and the next:

- **Access time.** A walk has to read every directory and every symlink to find out what's in it.
  If the host maintains access times, it records that read. Reading a tree is therefore enough to
  change what the next walk records.
- **Change time.** This moves whenever anything sets a mode, an owner, or a link count, and
  staging a tree does those things.

Only the modification time follows the file's contents. To use that time for all three, call
`times_from_modification`:

```rust,ignore
# extern crate ferrosys;
use ferrosys::DirectorySource;

let source = DirectorySource::from_path("staging/rootfs")?
    .owner(0, 0)
    .times_from_modification();
```

Each entry's modification time then replaces its access and change times. The same tree gives the
same image, however many times it has been read or restaged, and every file keeps its own
modification time.

Use `times_from_modification` if you want both reproducible bytes and per-file times. If you can
give up per-file times, `FormatOptions::fixed_time` forces every inode to a single time instead.

### A tree from an image

You can also copy a tree from one image to another. An `ImageSource` turns any tree this crate can
read into a source. Give it any family's reader, and another family's format writes the same tree:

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

Each entry that the walk finds becomes an entry in the source. It has the same path, kind, owner,
mode, times, and extended attributes, and the same birth time if the format records one. If a node
has a second name, that becomes a hard link to the first name the walk found.

The content of a regular file is an `ImageFile`, which reads the file from the image when a format
places it. Even for a large image, the source only keeps the entries' records in memory, and none
of the files' bytes. The image must stay unchanged until the format finishes.

Some formats don't record an owner or a mode. For those, the missing values come from the
`Synthesis` you pass in. `ImageSource::fidelity` lists each value that was filled in this way,
entry by entry, so you know which ones were never in the image.

An entry read from an APFS volume also has a `Darwin` part. It contains the entry's BSD flags and,
for a compressed file, the form its content is stored in. The APFS writer stores both. For every
other family, the property that covers the flags is `Property::BsdFlags`:

- An ext filesystem or a FAT or exFAT volume refuses the flags, and the error says which entry has
  them. To write the tree without them, include the property in `accepted_loss`.
- A btrfs filesystem refuses them with `ModelError::BsdFlagsNotHeld`, which gives the entry.
- If you clear an entry's `darwin` field, any family writes the tree without them.

The content of a compressed file is its decoded bytes, so every family writes the file whole.

### Composing sources

A `LayeredSource` puts one source over another, so an entry in a later layer replaces an earlier
layer's entry at the same path. Use it to customize a base tree. For example, start with a root
filesystem from an archive, put configuration over it, and put computed files over that. The
layers don't have to be the same kind of source:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{ArchiveSource, DirectorySource};
use ferrosys::LayeredSource;

let source = LayeredSource::new()
    .layer(ArchiveSource::from_path("rootfs.tar")?)
    .layer(DirectorySource::from_path("overlay/etc")?)
    .layer(computed_files);
```

If a path is in more than one layer, the last layer's entry is used whole. Its kind, metadata, and
extended attributes replace the earlier ones. The attributes aren't merged name by name.

Directories work a little differently. If a later layer has the same directory, it sets the
directory's mode, ownership, and times. The directory's *contents* are separate entries at their
own paths, so the contents of the layers merge. A configuration layer therefore adds to a
directory without emptying it. If a later layer replaces a directory with something else, the
entries beneath it are dropped too, because they'd have nowhere to go.

Paths are compared the way the model compares them. `/etc/hostname` and `//etc//hostname` are the
same path, so the second replaces the first.

A layer can only say what's present. To take a path out, call `remove`, which applies to the
layers you've already added. It removes the path and everything beneath it, and a later layer can
put the path back:

```rust,ignore
# extern crate ferrosys;
let source = LayeredSource::new()
    .layer(ImageSource::read(reader, &Synthesis::default())?)
    .remove("/usr/share/doc")?
    .layer(DirectorySource::from_path("overlay")?);
```

If those layers have nothing at the path or beneath it, `remove` returns `RemovalError::NotHeld`,
so you find out about a misspelled path.

`remove` takes out names, and a file that still has another name is kept. Suppose you remove a
file's own name, but there are hard links to it elsewhere. The first of the remaining names, in
path order, becomes the file, and the others link to that one. The same thing happens to the names
a layer displaces when it replaces a file's name or a directory.

A file's contents are a `FileContent`: `Owned` bytes, a `Range` of a host file, or an `Image` file
in an image this crate reads. All three can be in one list of entries. For example, you can take a
list backed by an archive and replace one entry's contents with bytes you computed. Every other
entry stays on disk.

`TreeBuilder::file` accepts anything that converts into a `FileContent`. A `Vec<u8>` or a `String`
is moved into the entry, and a borrowed `&[u8]`, `&[u8; N]`, or `&str` is copied into it. A
`FileRange` points to bytes on the host, and reads them when the file is placed.
`FileContent::read` returns a `Cow`, so owned bytes are borrowed instead of copied, and a format
never has two copies of one file in memory.

You can make a `FileRange` in two ways:

- `FileRange::new` has an open descriptor, which is shared. A hundred ranges into one archive only
  need one descriptor.
- `FileRange::at_path` only has the path, and opens it for each read. A source can therefore have a
  range in each of a hundred thousand separate files. If a file is replaced by another one with the
  same name, the range reads the new file.

Either way, the bytes are read when the file is placed. Do not modify the file in place before the
format finishes.

## Formatting

Call `format` with the source, the image size, and a `FormatOptions`, which has the identity and
grow inputs. The **maximum grow target** is the largest size the image can grow to later. It
determines how many group-descriptor-table blocks are reserved:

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

`format` returns an `Image`. You can get its bytes directly (`as_bytes`, `into_bytes`) or stream
them to any writer (`write_to`). For instance, use
`image.write_to(std::fs::File::create("rootfs.img")?)`.

`FormatOptions` also has the block size, the journal size, and how directory names are hashed. The
block size is part of the feature set, and can be 1024, 2048, or 4096 bytes. The hash has an
algorithm and a signedness, which decides whether the bytes of a name are read as signed or
unsigned. The image records both, so a reader works out a name's hash from the image and not from
its own host.

The feature set decides whether an image is ext2, ext3, or ext4, and `Profile` converts between a
set and those three names. `FormatOptions::profile(Profile::Ext2)` sets the whole feature set from
the ext2 baseline, and there is one for ext3 and one for ext4. The baselines are the feature words
that `mke2fs -t` writes. You can chain `profile` from `new`, then set individual features on
`feature` to depart from the baseline.

In the other direction, `Profile::of(feature)` tells you which of the three a set is.
`Reader::profile` reports the same thing for an image you read back.

A feature word promises that the filesystem has certain structures, so the words have to agree
with the bytes written under them. `FeatureSet::validate` refuses a set that contradicts itself
before any planning happens. For example, it refuses these three sets:

- `metadata_csum_seed` without the checksums it seeds.
- `orphan_file` without the journal its entries are written through.
- `resize_inode` at a 4096-byte block without `large_file`, because the resize inode is itself a
  file of 4 GiB.

A source that the feature set can't describe is refused in the same way, and the error says which
entry it was. Two examples:

- **Extended attributes without `ext_attr`.** If `accepted_loss` includes
  `Property::ExtendedAttributes`, the attributes are dropped instead, and `FormatPlan::fidelity`
  lists each entry that lost one.
- **A regular file of `LARGE_FILE_MIN_SIZE` or more without `large_file`.** The file is refused
  whatever losses you accept.

The image only has features that are in the set.

### Pinning a feature set across versions

Images are byte-reproducible. The UUID, the timestamps, and the hash seed are inputs, so within a
release, the same source and the same options write the same bytes.

`FeatureSet::DEFAULT`, `EXT2`, and `EXT3` have the same feature words in every release.
`FeatureSet::LATEST` follows what a current `mke2fs` writes for ext4, so it can gain a feature in
any release. Use `LATEST` if you want parity with the current tool, and `DEFAULT` if you want a
fixed set of features. With any of them, the bytes written can differ from one release to the
next.

To record exactly which features a build used, call `FeatureSet::pin`. It writes the whole set as
one canonical document, with every feature word both as exact bits and as readable names. The
document also has the block and inode sizes, which a list of feature names would leave out:

```text
ferrosys-feature-pin 1
compat 0x0000103c has_journal ext_attr resize_inode dir_index orphan_file
incompat 0x000022c2 filetype extent 64bit flex_bg metadata_csum_seed
ro_compat 0x0000046b sparse_super large_file huge_file dir_nlink extra_isize metadata_csum
block_size 4096
inode_size 256
```

Record the document verbatim, and compare it string for string on the next build. If they differ,
the on-disk layout has drifted. You see the change as a diff you can read, and not as changed
image bytes that nobody notices.

You can also check the readable half of a pin against the exact half. Start with
`FeatureSet::EMPTY`, and add the recorded feature names back through `with_feature`.

The feature set covers five of the decisions that change an image's bytes. These options change
them too, but a feature pin shows none of them:

- The grow reservation.
- The inode count.
- The reserved share.
- The error behavior.
- The journal size.
- The two hash choices.

If a build changed one of these, it would produce a different image with an identical feature pin.

`errors` is the easiest to miss. It doesn't affect the feature words or the geometry, so nothing
else records it at all.

Three documents cover the whole format. They are split by *why each one changes*:

| Document | What it contains | When it changes |
| --- | --- | --- |
| `FormatOptions::policy_pin` | feature set, grow, inodes, reserved, errors, journal, hash choices, whether times are clamped, the losses accepted | only when the contract changes |
| `FormatOptions::identity_pin` | uuid, time, hash seed, label, the clamped time | every image, by design |
| `FormatPlan::geometry_pin` | block and inode counts, group table, reserved GDT, journal length | with the filesystem's size |

Each document is self-contained and has its own version line. You can record just the ones you
want, so you never have to cut a section out of a larger one.

The **policy pin** is the one to record and compare, because nothing in it varies with the image.
If you build many images from one set of constants, they all have the same policy pin. An empty
diff between the pins of two images means that they were built to the same contract. A non-empty
diff always means that something changed:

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

The policy pin leaves out the UUID, the timestamp, the label, and the block count, because those
change for reasons that aren't drift. An image is *meant* to have its own identity, and a
filesystem sized to its partition is *meant* to have its own geometry. If the pin included them,
every comparison would show a difference and be worthless.

If you want to record the identity anyway, use the identity pin. Every field in it except
`fixed_time` is also a superblock field. If you can open the image you built, you don't need to
record the rest.

### Geometry pins at a reference size

A policy pin records the options *by name*. It changes if an option is renamed or its default
changes. It does not change if an option keeps its name but the formula behind it changes. For
example, `grow max` reads the same before and after a change to how much `Max` reserves, while
every block after the descriptor table moves.

To record what the formula gives, plan at a **fixed reference size** and pin the result:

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

The line to look at is `reserved_gdt_blocks`. It's the descriptor headroom that the grow
reservation worked out, and the position of every block after the descriptor table depends on it.

Pin the two documents together: the policy for the contract, and one reference geometry for what
the contract resolves to. Between them, they catch an option that was renamed. They also catch one
whose formula changed, if that changes what the reference size resolves to.

The per-group placements share a single line, which has the number of groups and a `crc32c` over
every field of every group. A filesystem has as many groups as it has room for, and a large one
has millions. With one line, the document stays a fixed size, but it still changes if a placement
moves.

The first line of each document has its version, which changes whenever the same inputs render
differently. Two documents of the same version always mean the same thing. If a recorded pin stops
matching under the same version, then what was pinned has changed. It is never just a change in
how it was rendered. If the pin was recorded under another version, record it again.

### Planning before writing with `FormatPlan`

A format only writes the blocks that the filesystem uses. Every byte of the destination that it
doesn't write must already read as zero. Creating the file, or truncating one that's already
there, is therefore part of formatting and not something to do beforehand. If you truncated the
file first and the run then failed, you'd have destroyed what was there for nothing.

`FormatPlan` prevents that, because it does everything that can fail before you open the
destination. Give `FormatPlan::new` the source, the size, and the options. It does this work:

- Parses the source
- Plans the geometry
- Builds the inode model and places it into that geometry
- Sizes the journal

The plan it returns only has to be written:

```rust,ignore
# extern crate ferrosys;
use ferrosys::ext::FormatPlan;

// Nothing has been opened yet; a failure here leaves whatever is at the path untouched.
let plan = FormatPlan::new(source, 512 << 20, options)?;
println!("{} blocks, {} inodes used", plan.layout().total_blocks, plan.used_inodes());

let out = std::fs::File::create("rootfs.img")?;
plan.write_to(out)?;
```

`format` and `format_to` both use `FormatPlan`, so there is only one derivation of a layout.
Before a byte is written, `layout()` and `used_inodes()` tell you what the write will produce. Use
them to report a geometry, or to decide whether to write at all.

You can set three more fields that the size would otherwise decide. Each defaults to what the size
implies:

- `volume_name` labels the filesystem. The label is up to sixteen bytes, NUL-padded into
  `s_volume_name`.
- `inodes` (an `InodeCount`) sets how many inodes the filesystem has, as a bytes-per-inode density
  or an exact count. It overrides the size-driven default. A density past what a group's bitmap
  can index is refused, and is not reduced to fit.
- `reserved` (a `ReservedRatio`) sets the share of blocks kept back for the super-user, in exact
  hundredths of a percent. The default is 5%.

### Sizing a filesystem to its contents

With `FormatPlan::new`, you say how large the filesystem is. `FormatPlan::fit` works out the size
from the source instead:

```rust,ignore
# extern crate ferrosys;
use ferrosys::Slack;
use ferrosys::ext::FormatPlan;

// A filesystem sized to the source, with a fifth of it still free.
let plan = FormatPlan::fit(source, options, Slack::Share(2000))?;
println!("{} bytes", plan.size_bytes());
plan.write_to(std::fs::File::create("rootfs.img")?)?;
```

The room left in a filesystem depends on four things:

- How many block groups it has.
- How large its inode tables are.
- How many descriptor blocks it reserves to grow into.
- How large a journal it gets at its size.

All four follow from the size, so the answer is a fixed point and there's no formula for it. `fit`
finds it by planning candidate sizes and *placing* the source into each one. It runs the format's
own placement pass, over a sink that keeps nothing. The part of the writer that makes the
decisions is what runs, so nothing is estimated separately.

This backs a guarantee: **the size `fit` returns formats, and one block less does not**. The
search narrows a range of sizes, and places the source at both ends of it. It ends with a size
where the source was placed successfully, and the size one block below that, where it wasn't.

A larger filesystem doesn't always have more room. One more block can mean another block group or
a larger journal, and so less room than the size below. The search therefore goes back for the
sizes below such a step, and places the source into what it finds there.

`Slack` says how much must be left free once the source is written. A filesystem that just has
room for its source has nothing left in it:

| | |
|---|---|
| `Slack::None` | nothing beyond the source |
| `Slack::Bytes(64 << 20)` | at least 64 MiB free, rounded up to whole blocks |
| `Slack::Share(2000)` | at least a fifth of the filesystem free, in hundredths of one percent, rounded up to whole blocks |

`Slack` measures free blocks, the same count that `s_free_blocks_count` has. The super-user
reservation is separate accounting over the same blocks. For example, if you leave a fifth of the
filesystem free under the default 5% reservation, an unprivileged writer can use 15% of it.

`fit` consumes the source once and keeps the model it built, so writing the plan doesn't walk the
source again. To get the minimum size for a source, call
`FormatPlan::fit(source, options, Slack::None)?.size_bytes()`. `fit` returns the whole plan, so
keep it if you also want to write that filesystem.

## Streaming a large image

`format` builds the whole image in memory. For a large image, use `format_to` instead. It writes
to any seekable destination and only touches the blocks the filesystem uses. The destination stays
sparse, and the whole image is never in memory at once. `format_to` returns the `Layout` of the
image it wrote:

```rust,no_run
# extern crate ferrosys;
use ferrosys::ext::{FormatOptions, GrowReservation, Timestamp, TreeBuilder, format_to};

let time = Timestamp::from_secs(1_700_000_000);
let size = 512u64 << 30; // 512 GiB
let mut options = FormatOptions::new([0x11; 16], time, [0u8; 16]);
options.grow = GrowReservation::UpTo(size);

let file = std::fs::File::create("big.img").unwrap();
let plan = format_to(file, TreeBuilder::new(), size, options).unwrap();
let layout = plan.layout();
assert_eq!(layout.total_blocks, size / u64::from(layout.block_size));
```

Any byte of the destination that isn't written must read back as zero. A newly created file meets
that requirement. If the size needs block numbers past 2^32, they are written, so a filesystem
beyond 16 TiB addresses its blocks correctly.

Three things are in memory while the bytes stream out:

- **The entry list**, and the inode model built from it. Both stay for the whole run. They grow
  with the number of entries, not with the size of the files.
- **One window of a file's contents**, while that file is being placed. The source decides how
  long a file's bytes stay in memory. `FileContent::Owned` bytes are there from the moment the
  source is built, so a list of them needs memory for every file at once. A `FileContent::Range`
  is read when the file is placed, a mebibyte at a time. A list of those needs one mebibyte,
  however large the files are. If your source is a tar archive, `ArchiveSource::from_path` gives
  you ranges.
- **The allocator's used-block bitmap**, for the whole run. It has one bit per filesystem block,
  so it takes `total_blocks / 8` bytes. That's 128 MiB for a 4 TiB image with 4 KiB blocks.

So peak memory grows with the number of entries and the number of blocks. It never grows with the
image's size in bytes.

## A manifest of an image and its source

The same source and the same options make the same image, so together they are a recipe for it. A
`Manifest` records both ends of that recipe. It has every entry of the source, with the SHA-256 of
its content, and the length and SHA-256 of the image. You can then check a later run against the
manifest without keeping the image. List the entries before you pass them to `format`:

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

The manifest is text, with one JSON object on each line. The first line has the version of the
manifest's shape, `MANIFEST_SCHEMA_VERSION`, and the crate's version. The other lines come in the
order you record them, and each one is written as soon as it's recorded. `source` writes one line
for each entry, in path order. Use `record` for the options your code formats with, so that a
changed option shows up as a changed line.

Some records identify a file by its MD5 or SHA-1. To match those, call `Manifest::digests`, which
records one or both beside each SHA-256. A `Digest` computes any one of the three from the bytes
you write to it.

`Manifest::threads` lets a manifest take digests on more than one thread, and
`Threads::available()` is as many as the system offers. `source` then digests several files at
once. `digest_while` digests one run of bytes, such as an image, while your code records something
else after it, such as the tree the image holds. The manifest is the same text for any number of
threads. The library uses only the calling thread unless you ask for more.

A `ManifestCheck` compares the recorded manifest with the one you write into it, and keeps neither
in memory. Its `finish` returns the lines that differ. `removed` has the recorded lines that the
new manifest doesn't have, and `added` has the new lines that the recorded one doesn't have. A
changed file shows up as two lines, its entry before and after, in addition to the image's lines.

The two lists have room for a mebibyte of text between them, and `more_removed` and `more_added`
count the lines past that. To accept a manifest that another version of the crate recorded, call
`any_version`.

A manifest doesn't record what a checker said about the image, or whether you have the right to
redistribute it. Keep those beside the manifest yourself.

## Formatting a FAT volume

The `fat` module writes FAT12, FAT16, and FAT32. This is the family that the EFI System Partition
uses, and the one with no POSIX fidelity at all. It's behind the `fat` feature, which is in the
default build.

**The number of clusters decides which of the three a volume is.** A driver counts the clusters and
compares the count with two thresholds. The type is written in the image too, as a string, but no
driver goes by it. If a formatter's count were different from a driver's, every cluster chain in
the volume would lead to the wrong place. `plan_layout` is therefore where the real work is. A
`FatTypeRequest` says which type the count must *arrive at*, not which type to write down:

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

`format` and `format_to` write the volume. They take the same `Source` as the ext writer, so you
can give one tree to either family unchanged:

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

For an empty volume, pass `TreeBuilder::new()`, which places nothing.

`format_to` streams to any seekable destination, with the same requirements as the ext writer, and
only writes the sectors the filesystem uses. It returns the `FormatPlan`, which has the geometry
and a report of everything the format couldn't store:

```rust,no_run
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, Timestamp, format_to};
use ferrosys::TreeBuilder;

let file = std::fs::File::create("esp.img")?;
let options = FormatOptions::new(0x1234_abcd, Timestamp::from_secs(0));
let plan = format_to(file, TreeBuilder::new(), 512 << 20, options)?;
assert_eq!(plan.layout().total_bytes(), 512 << 20);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`FormatPlan::new` does the same work without the write. Use it to find out whether a build will
succeed, and what it will cost in space, before you touch the destination.

To size a volume to its source instead, use `FormatPlan::fit`, which leaves a `Slack` of free
clusters in it. If you write the volume into a partition, `FormatOptions::hidden_sectors` records
where it starts. `disk_geometry` sets the sectors per track and the heads that the boot sector
records.

Before you choose parameters, there are seven things to know about the format. Each has a section
below.

### Volume labels

A FAT volume stores its label twice: in the boot sector, and as an entry in the root directory.
The label goes in a directory entry's name field, so it's one to eleven bytes long and
upper-cased. It can't begin with a space or contain the separators that DOS reserved.
`VolumeLabel` applies those rules for you.

For a volume with no label, leave `FormatOptions::label` unset. `VolumeLabel::new("")` is an
error, `LabelError::Empty`. A volume with no label has the placeholder `NO NAME` in its boot
sector and no label entry in its root directory. That's how a driver knows to report it as
unnamed.

### Time range and precision

A FAT directory entry stores a date and a time in two sixteen-bit words. The years run from 1980
to 2107, and the seconds field counts in two-second units. If a time is outside that range, you
get a typed error, not a truncated value that looks plausible. Times are converted in UTC, so an
image's bytes don't depend on the time zone of the machine that wrote it.

### Cluster size limit

The largest cluster the writer makes is 32 KiB. The format's own guidance is that a cluster of
64 KiB or more misbehaves. More than one widely deployed driver also keeps a cluster's byte count
in sixteen bits. If you pin a larger cluster size, the writer refuses it.

The search behind `ClusterSize::Auto` stops at 32 KiB too, so a volume that no type fits at that
size is an error. You don't get a volume with clusters that a driver will truncate. Reading has no
such limit.

### Directory size limit

The format limits a directory to 2 MiB, which is 65,536 entries of 32 bytes. Every entry counts,
so a long-name entry, `.`, `..`, and the root's label each use one. If a tree puts more than that
in one directory, the writer refuses it with `ModelError::DirectoryTooLarge`, whatever the
volume's size. `--size auto` reports the error instead of trying larger volumes. On FAT12 and
FAT16, the root must also fit in its own fixed region, which is smaller.

A volume that another tool wrote can have a larger directory. The reader reads all of it, as a
Linux kernel does, and reports `ReadError::DirectoryTooLong`. A strict read refuses the directory,
and a scan lists it as a finding.

### Cluster counts near the FAT12 and FAT16 boundary

A FAT volume with fewer than 4085 clusters is FAT12, and one with 4085 to 65,524 is FAT16. The
specification warns that some drivers count a little differently, and asks formatters to keep clear
of the dividing line. If a driver takes a FAT16 for a FAT12, it reads the allocation table with
entries of the wrong width. Every chain it follows then leads to the wrong place. Nothing in the
image can correct it, because the type depends only on the count.

So the planner never writes 4085 or 4086 clusters, and neither does `mkfs.fat`. The planner makes
the largest possible FAT12 instead, and leaves the few clusters in between unused. If you ask for
FAT16 at such a count, you get a typed error that gives the range. Stepping down would produce a
FAT12, and there's no other setting to adjust.

### Long and short file names

A name is how you find a file, so the writer refuses a name that FAT can't represent. It never
substitutes another one. Every name is stored as a long name, unless it's already exactly its own
8.3 short name. A driver therefore shows the name you asked for.

Each long name also has a short name beside it. If shortening only loses the case of the letters,
the short name is the name itself. If anything else is lost, the short name gets a numeric tail,
as `mcopy` gives it: `document (1).pdf` becomes `DOCUME~1.PDF`. The tail is the first one that no
other entry in the directory uses. So `document.pdf` in the same directory keeps `DOCUMENT.PDF`,
and each of the two is found only by its own name.

Windows NT records a name's case in two bits of byte 12 of the directory entry. The writer leaves
both bits zero, because the format's own specification says that byte is reserved and must never
be read. A driver that follows the specification would show a name in upper case if its case were
stored only there.

A name is a typed error in six cases:

- It isn't valid UTF-8.
- It's empty.
- It's longer than 255 code units.
- It contains a path or wildcard separator.
- It ends in a dot or a space.
- It needs a numeric tail for its short name, and its directory has none left.

The writer also refuses two names in one directory that differ only in case. A FAT lookup ignores
case, so every driver that reads the volume would treat them as one name.

### Accepted loss on a FAT volume

The writer refuses everything a FAT volume can't represent, until you say otherwise. FAT has no
field at all for ownership, permission bits, the set-user-id bits, symbolic links, second names
for a file, device nodes, or extended attributes. A build that would lose one of those fails, and
the error says which entry and which property. To go ahead, list the property in an
`AcceptedLoss`. The `FidelityReport` then says exactly what was lost, entry by entry.

A property only counts as lost if reading it back gives a different value from the one you put in.
That's narrower than "the format has no field for it". A tree owned by root, with `0644` files and
`0755` directories, goes in and comes back out unchanged. Those are the values that `Synthesis`
fills in for a filesystem that doesn't record any.

```rust
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, Timestamp, format};
use ferrosys::{AcceptedLoss, Direction, Metadata, Property, TreeBuilder};

let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .file(b"/plain".to_vec(), b"x", Metadata::new(0o644, time))
    .file(b"/run.sh".to_vec(), b"#!/bin/sh\n", Metadata::new(0o755, time));

// The executable bit has nowhere to go, so the build refuses and names it.
let options = FormatOptions::new(0x1234_abcd, time);
assert!(format(source.clone(), 8 << 20, options).is_err());

// Accepted, it goes through and the report accounts for it.
let options = options.accepted_loss(AcceptedLoss::NONE.and(Property::Permissions));
let image = format(source, 8 << 20, options)?;
assert_eq!(image.fidelity().count(Direction::Dropped, Property::Permissions), 1);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Hard links and symbolic links are treated differently:

- **A hard link is written as a second copy of its file.** Its target is in the `Source`, so
  resolving it doesn't read anything you didn't supply. The copy takes space, and you can see the
  resulting size in the `FormatPlan` before you write.
- **A symbolic link is never followed.** Its target can be any path, so following it would copy
  whatever it points at into the image. It leaves no entry in the volume. Neither do device nodes,
  named pipes, and sockets.

## Reading an ext image

Open a `Reader` over an image's bytes to parse it. The reader walks the directory tree from the
root (inode 2), and returns the contents of files and symlinks:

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

### Streaming file contents

`read_data` returns a whole file. That's right for a configuration file and wrong for a kernel
image. Three methods read without ever having a whole file in memory:

- **`read_into(&inode, offset, buf)`** fills `buf` from `offset` and returns how many bytes it
  read. The count is only short at the end of the file. It maps one window of the file at a time,
  so reading the last megabyte of a large file builds no whole mapping first.
- **`read_data_to(&inode, writer)`** streams the whole file to any `Write`, a window at a time,
  and returns the byte count. Peak memory is the window, whatever the file's size.
- **`walk_with(|reader, entry| …)`** walks the tree lazily. It passes each entry to your callback
  as it gets there, instead of collecting the whole listing first. The callback also receives the
  reader, so it can read each file along the way. `walk_with` is generic over the callback's error
  type, so your own errors come straight back out.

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

`walk` collects the whole listing into a `Vec`. Use it when you want the tree itself, not the
contents of its files. `walk_with` only keeps the *frontier*, which is the names it has found and
not yet visited, each as a path and an inode number. Its memory use therefore depends on the shape
of the tree, not its size.

The frontier can still get large. A directory with a million names puts a million paths on it.
Those names count toward the same limits as the visited ones. So `Limits::max_walk_entries` and
the size of the image's own storage bound what a walk finds, not only what it returns. A walk also
stops at the first path longer than 4,096 bytes, with `ReadError::PathTooLong`.

With the `tar` feature, `ArchiveSink` is that loop already written for you.
`ArchiveSink::new(writer).write_tree(&mut reader)` writes the whole filesystem as a tar archive,
and streams each member's body instead of buffering it. PAX records keep the ownership, modes,
times to the nanosecond, symlinks, hard links, device and FIFO nodes, extended attributes, and
POSIX ACLs. Each ACL is written twice: as the binary attribute, and as `SCHILY.acl.*` text that
lists every user and group by number. GNU tar applies the text record when it extracts with
`--acls`.

If a name or a link target isn't UTF-8, its bytes are written unchanged. Its member starts with a
`hdrcharset=BINARY` record, so a reader that converts names leaves those bytes as they are.

If you read the archive back through `ArchiveSource`, it describes the same filesystem that you
started with. Sockets are the exception, because tar has no entry type for them. A filesystem that
contains a socket is a typed error, not an archive that's quietly missing a file.

### Journal recovery

A filesystem that wasn't unmounted cleanly has the `needs_recovery` flag. Its journal contains
committed transactions whose blocks haven't been written to their home locations. You get one when
you take an image of a running system, or copy a disk while it's mounted.

The reader replays such a journal into memory as it opens the filesystem, and doesn't write to the
image. Every read after that returns what a mount would show. `Reader::journal_replay` reports the
transactions and blocks it applied, and `Reader::read_block` returns any block as the reader
presents it.

```rust,ignore
# extern crate ferrosys;
let reader = Reader::open(image)?;
if let Some(replay) = reader.journal_replay() {
    println!("{} transactions, {} blocks", replay.transactions, replay.blocks);
}
```

Recovery follows the same rules as e2fsprogs's recovery. A revoke record cancels the earlier
copies of its block. A transaction without a sound commit record ends the log, whatever its own
blocks contain.

The reader can't replay these, and the error says which one it found:

- A journal on another device
- A version 1 journal superblock, or the version 1 commit checksum
- Fast commits or asynchronous commits
- A tag that marks a deleted block
- A log of more than 10,240,000 blocks

Under `ReadPolicy::Strict`, the open fails with one of these errors:

- `ReadError::JournalUnsupported`: the journal uses something that the reader can't replay.
- `ReadError::JournalMalformed`: what the journal contains doesn't describe a valid log, or the log
  is shorter than a log can be.
- `ReadError::JournalCopyChecksum`: a logged copy of a block fails its checksum.

Under `ReadPolicy::Lenient`, the reader skips a copy that fails its checksum, and the block keeps
the copy before it. If a journal can't be replayed, the reader uses the blocks in their home
locations, and a scan reports why.

A scan reports the unclean shutdown itself as one cosmetic finding,
`ReadError::NotCleanlyUnmounted`. On a filesystem with a journal, a driver records it as
`needs_recovery`. On one without a journal, it clears the clean bit of the superblock's state. The
finding is the same either way.

To read each block as it is in the image, open with `JournalRecovery::AsOnDisk`. The journal is
then not replayed, so the read is missing the writes in it. With this setting,
`ReadPolicy::Strict` refuses a filesystem that needs recovery, with `ReadError::NeedsRecovery`.
Under `ReadPolicy::Lenient` the open goes ahead. A scan then reports the unclean shutdown as that one
finding, at conformance severity.

```rust,ignore
# extern crate ferrosys;
let options = OpenOptions::new()
    .policy(ReadPolicy::Lenient)
    .recovery(JournalRecovery::AsOnDisk);
let reader = Reader::open_with(image, &options)?;
assert!(reader.journal_replay().is_none());
```

A driver that found errors also records that in the superblock's state. A scan reports it as
`ReadError::ErrorsDetected`, beside the fault itself if the fault is still there. If an error made
a driver stop the journal, the driver records the error in the journal, and a scan reports it as
`ReadError::JournalError`. Both findings are cosmetic. `Reader::state_on_disk` returns the state
word as the last driver left it.

Recovery stops at the journal. A mount also clears the orphan list, which deletes files that were
unlinked while they were still open. No path in the tree leads to those files, so a walk never
finds them.

### A filesystem without its first superblock

An ext filesystem keeps copies of its superblock in later block groups. If the first one is lost,
you can open the filesystem by one of the copies. Pass the copy's byte offset, counted from the
start of the filesystem, to `OpenOptions::superblock`:

```rust,ignore
# extern crate ferrosys;
let options = OpenOptions::new().superblock(134_217_728);
let reader = Reader::open_with(image, &options)?;
let copy = reader.superblock_copy().expect("opened by a copy");
println!("block group {}, uuid {:02x?}", copy.group, reader.superblock().uuid);
```

`ext::superblock_copies` finds the offsets for you. It looks in the places where a formatter puts
a copy, for every block size. The copies it finds are grouped by the filesystem that left them. A
device that was formatted twice can have copies of both filesystems.

Each copy records where it should be. If that doesn't match the byte you gave, you get
`ReadError::NoSuperblockCopy` under either policy. A copy that another filesystem left on the
device can still match, so compare its identifier with the one you expect.

A copy has the right shape for the filesystem, but its counts, times, and state are as old as the
copy is. `SuperblockCopy::replaced` is true if the journal contained the first superblock, and
replaying it put that superblock in place of the copy. A scan reports that the filesystem was
opened this way, as `ReadError::ReadByCopy`.

A copy doesn't record that a journal needs replaying, so the reader checks the journal itself. If
the journal can't be read, that's `ReadError::JournalUnread`. `ReadPolicy::Strict` refuses the
filesystem for it. Under `ReadPolicy::Lenient`, a scan reports it.

### Files that no path leads to

If a directory of an ext filesystem is overwritten, a walk no longer finds the files that were in it.
Their inodes can still be there. `Reader::unreached` gives you those files as an `Unreached`, which is
an `FsTree` of its own. You can walk it, or pass it to a sink or a manifest, as you would the
filesystem's own tree. Open the reader with `ReadPolicy::Lenient`, because a strict one stops at the
damage:

```rust
# extern crate ferrosys;
use ferrosys::ext::{FormatOptions, OpenOptions, Reader, format};
use ferrosys::{FsTree, Metadata, ReadPolicy, Timestamp, TreeBuilder};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let time = Timestamp::from_secs(1_700_000_000);
let source = TreeBuilder::new()
    .directory("/photos", Metadata::new(0o755, time))
    .file("/photos/barn.jpg", b"a barn".to_vec(), Metadata::new(0o644, time));
let options = FormatOptions::new([0x42; 16], time, [0x24; 16]);
let mut image = format(source, 16 << 20, options)?.into_bytes();

// Overwrite the root directory's block, which is where the name `photos` is.
let name = image.windows(6).position(|w| w == b"photos").unwrap();
let block = name / 4096 * 4096;
image[block..block + 4096].fill(0);

let options = OpenOptions::new().policy(ReadPolicy::Lenient);
let mut reader = Reader::open_with(std::io::Cursor::new(image), &options)?;
let mut tree = reader.unreached()?;

let photos = tree.tops().iter().find(|top| top.inode != 11).unwrap();
assert_eq!(photos.parent, Some(2));     // it was in the root
let path = format!("/#{}", photos.inode);
let dir = tree.find(path.as_bytes())?;
assert_eq!(tree.list(&dir.node)?[0].name, b"barn.jpg");
# Ok(())
# }
```

An inode that no directory names is in this tree's root, as `#` and its number. Below a directory that
is left, each file keeps its name. In the example, inode 11 is `/lost+found`, which also lost its path.

`Unreached` also tells you what it couldn't give you:

- `held` is the number of inodes in use that have a valid record. If it's zero, the inodes are lost as
  well, and an empty tree doesn't mean that nothing was lost.
- `unread` is the number of inodes that can have been in use and have no valid record.
- `unlinked` is the number of files that were deleted while they were open.

An ext filesystem has no checksum of a file's content. So nothing here tells you whether a file's
blocks still have what was written to them.

`btrfs::Reader` and `apfs::Reader` have `unreached` too, for a file that a block of the tree cut off
from its path. An inode of those formats records its directory and its name there. So each file is
under that name, below a directory in the root that stands for the one it records. `tops` gives
those directories, each with an `UnreachedKind`: a directory whose inode doesn't read, or one that a
path still reaches. A btrfs file is checked against its checksums, and an APFS volume has none.

### Names without their files

If the inodes are overwritten too, the files can't be read, but directory blocks with their names can
be left. `Reader::lost_names` finds those blocks. It reads the whole filesystem, except the blocks
that a valid inode or the filesystem itself uses:

```rust
# extern crate ferrosys;
use std::io::{Read, Seek};
use ferrosys::ext::{ReadError, Reader};

/// Each name that is left, with the number of the directory it was in.
fn names_left<R: Read + Seek>(
    reader: &mut Reader<R>,
) -> Result<Vec<(Option<u32>, Vec<u8>)>, ReadError> {
    let mut lost = reader.lost_names()?;
    let mut names = Vec::new();
    for block in lost.search()? {
        for name in lost.names(&block)? {
            names.push((block.directory, name.name));
        }
    }
    Ok(names)
}
```

Treat a name found this way as a clue. A directory that was deleted leaves the same kind of block, and
so does a filesystem that was on the device before this one. `LostBlock::marked_in_use` is
`Some(false)` if the block bitmap marks the block as free. `LostName::inode_holds` says whether the
inode that the name led to is in use now, but it can be another file's by then.

### Extracting to a directory

On Linux, with the `dir` feature, `DirectorySink` does the same as `ArchiveSink`, but writes a
directory tree on your machine. It's the inverse of `DirectorySource`:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{DirectorySink};
use ferrosys::ext::{Reader};

let mut reader = Reader::open(std::fs::File::open("rootfs.img")?)?;
std::fs::create_dir("unpacked")?;
let report = DirectorySink::new("unpacked")?.write_tree(&mut reader)?;
println!("{} names written", report.written);
```

The destination must exist and be empty. It gets the mode, ownership, times, and extended
attributes of the filesystem's own root, and everything in the filesystem appears beneath it. An
ext filesystem's `/lost+found` is left out if it's empty, since the format makes one for itself.
If it has anything in it, it's written with its contents. `DirectorySource` can read the result
straight back. A file's bytes are streamed a window at a time, so a tree far larger than memory
only needs a working set.

POSIX ACLs and `user` attributes that the destination already had are removed. An attribute in
another namespace belongs to the host, and stays. The destination is closed to every other user
until the tree is written. If an extraction fails, it stays closed.

#### Untrusted names and links

**The image is untrusted, so the sink never resolves a name from it as a path.** Every directory
is created and then opened. Everything beneath it is created through that open handle, by its
single-component name. The sink first checks that the name is one a directory can contain. A name
with a separator, a `..`, or a NUL is therefore `HostError::HostileName`, and not a write
somewhere else.

This is the second of two checks. A reader refuses such a name when it resolves it, so a walk
doesn't pass one on in the first place. Symbolic links are written exactly as recorded, including
absolute targets. That's safe because the sink never follows one. It opens every handle with
`O_NOFOLLOW`, and sets every attribute on the link itself.

The sink changes each node through a handle to the node it made. If another process takes the name
in between, either you get `HostError::Replaced`, or what that process put there isn't changed.

The destination is resolved once. The sink opens a handle to it first, and uses that handle to
check that it's a directory and that it's empty. The object it checked is therefore the object it
writes into.

#### Directory permissions

The sink applies a directory's mode, ownership, and times once its children are in place. It can
therefore still write into a directory that the image records as read-only. A directory recorded
*without owner-search permission* waits until the whole walk is done. To create a second name for
a hard-linked node, the sink goes through the directories that lead to the first name. It can't go
through one that can't be searched. Without that wait, an unprivileged extraction of such a tree
would fail part-way with a bare `EACCES`.

#### Unprivileged extraction

Five parts of a tree need privileges:

- A device node needs `CAP_MKNOD`.
- Setting a recorded owner needs `CAP_CHOWN`. In a user namespace, it also needs an id that the
  namespace maps.
- An extended attribute in the `security` or `trusted` namespace needs privilege to set.
- An ACL can refer to a user or a group, and a file capability to a root user. In a user
  namespace, one that does is set only if the namespace maps the id.
- A destination filesystem that has no notion of a second name for a node refuses a hard link.

By default, if the host refuses any of them, you get `HostError::Unprivileged` with the entry's
path. For an unprivileged extraction, turn on `skip_privileged`. The `ExtractReport` then says
what was left out, in `skipped`, `ownership_dropped`, and `dropped_xattrs`.

An access ACL's mask is the group bits of the mode, and it limits everyone the ACL lists. If a
node's ACL was left out, its group bits are instead what the ACL gave the owning group, within the
mask.

An extraction that runs as the superuser writes a file's set-user-ID and set-group-ID bits, if the
file's recorded owner was set. No other extraction writes them, with or without `skip_privileged`.
The report's `fidelity` records each drop as `Property::SpecialBits`.

#### Limits of the destination

Some parts of a tree have no place on the destination, whatever privilege the process has:

- A name longer than the destination allows. A format that stores up to 255 UTF-16 units can have
  names of as many as 765 bytes of UTF-8, and a Linux filesystem allows 255 bytes.
- An extended attribute the destination won't store. Another operating system gives its attributes
  names in no namespace this host knows. A destination can also store no attributes at all. And
  the kernel only stores a `user` attribute on a regular file or a directory.
- A device number wider than this host's. The error is `HostError::UnrepresentableDevice`.
- A time that the destination stores as a different time. That's a time before the earliest it
  keeps, past the latest, or finer than its fraction. The error is `HostError::TimeNotHeld`.
- The BSD flags that a Darwin filesystem records. The error is `HostError::FlagsNotHeld`.

Every limit except the flags is the destination's own. The error gives the entry's path, and is
`HostError::NameTooLong`, `HostError::UnsupportedAttribute`, or one of the three above. To write
everything else anyway, turn on `skip_unsupported`. The report then says what is different:

- An entry whose name is refused is left out, and its path is in `skipped`. If it's a directory,
  everything under it is left out too. A device node whose number is too wide is also left out, and
  is in `skipped`.
- An attribute that the destination refuses is listed once in `dropped_xattrs`.
- An entry whose time is stored as a different one is listed in `times_not_held`.
- An entry whose flags are left off is listed in `fidelity`.

A file's contents are written as the filesystem reports them, and a hole reads as zeros. A sparse
file is therefore fully allocated in the destination.

No extraction can restore an inode's **change time** or its **creation time**, because no host
lets a program set them. Access and modification times are set to the nanosecond, and checked
against what the destination keeps.

### Images from other tools

The reader reads any conformant ext image, whatever tool wrote it. It follows the on-disk format,
so an image from `mke2fs` or the kernel reads the same as one from this crate. It handles all of
these:

- **Any inode size**. The 128-byte inode has no extended area, so it has no creation time, no
  sub-second timestamps, and no `i_checksum_hi`. The reader only reads a field past the classic
  inode if the inode has it, which is the same condition the kernel applies. In a filesystem from
  another formatter, the reserved inodes declare no extended area, so they verify against only the
  low half of their checksum.
- **Either mapping**. An inode flagged for extents has the root of an extent tree. Every other
  inode uses the classic direct/indirect block map, where a zero pointer at any level means a
  hole. ext2 and ext3 map every file that way.
- **Checksums verified against the object's own bytes**. If a field was part of the checksum when
  it was computed, it still counts, even if this crate doesn't model it. `l_i_version`, which the
  kernel bumps on every inode update, is one such field. The superblock's error record is another.
- **Either descriptor layout**. Under `meta_bg`, the descriptor table is split into meta-groups,
  the runs of groups whose descriptors fill one block. Each meta-group keeps its block at the
  start of its own first group. The writer never produces that layout, but `mke2fs` writes it at
  800 GiB and above with 1 KiB blocks. A kernel converts a filesystem to it when it grows one
  online past its reservation. Under `sparse_super2`, the superblock copies are in the two groups
  that the superblock lists.
- **Clustered allocation** (`bigalloc`). The number of blocks in a group is the number of clusters
  in its bitmap times the number of blocks in a cluster. `FsTree::usage` reports clusters. With
  1 KiB blocks, the reader refuses the layout with `ReadError::UnsupportedLayout`.
- **Uninitialized groups** (`uninit_bg`). The reader verifies the crc16 descriptor checksum. An
  in-use inode in a group that is marked as having none is `ReadError::InodeInUninitGroup`.
- **A journal that needs recovery**. It's replayed as the filesystem opens. See
  [Journal recovery](#journal-recovery).
- **A hash index from another tool**. A kernel grows one as it adds names to a directory, and
  `e2fsck -fD` rebuilds one whole. A lookup follows either, as
  [Resolving a path](#resolving-a-path) explains.
- **Content kept in the inode** (`inline_data`). A small file's bytes, or a small directory's
  entries, are in the inode's block area and its `system.data` attribute. That attribute is the
  content, so it isn't one of the file's attributes.
- **Attribute values kept in inodes of their own** (`ea_inode`). If a value is too large for an
  attribute block, it's read from the inode that the entry refers to.
- **Case-folded directories** (`casefold`). A name matches only as it is stored. The reader goes
  through the directory's blocks, because the index is hashed over folded names, and that needs
  Unicode tables.
- **Three-level directory indexes** (`large_dir`). A lookup follows an index with two interior
  levels below its root.
- **Multiple-mount protection** (`mmp`). A host keeps one block current while it has the
  filesystem open. The reader checks that block's magic and checksum. If a host or a running
  checker left a record there, a scan reports it as `ReadError::MmpInUse`. The finding is
  cosmetic, like the one for an unclean unmount.
- **Encrypted directories** (`encrypt`). Everything stored in the clear reads as it does on any
  other filesystem: inodes, sizes, times, attributes, and the framing of every directory entry. A
  scan checks that framing by the usual rules. Ciphertext is refused with `ReadError::Encrypted`:
  an encrypted file's data, an encrypted directory's names, and an encrypted link's target. A path
  through an encrypted directory is refused the same way, because a name can't be matched against
  ciphertext. The CLI reports such a read as a command it couldn't carry out, exit 8.

### Resolving a path

`lookup` resolves a path to its inode, and follows symbolic links. A link's target resolves
against the image's own root, never the host's. The number of links a lookup follows is limited,
so a cycle ends.

If a directory has a hash index, the lookup uses it. It hashes the name with the algorithm the
index records. Then it reads the root, any interior node, and the leaf that the hash leads to. If
a run of names shares the hash, it reads on into the following leaves until the run ends. A
directory without an index is read block by block until the name turns up. Neither way gathers a
list, so `Limits::max_walk_entries` doesn't apply to a lookup.

To get a link itself instead of what it points to, use `lookup_no_follow`:

```rust,ignore
# extern crate ferrosys;
// A merged-`/usr` root filesystem, where `/lib` is a link into `/usr/lib`.
let (_, modules) = reader.lookup(b"/lib/modules")?;   // follows the link
let (_, link) = reader.lookup_no_follow(b"/lib")?;    // the link itself
assert_eq!(reader.read_symlink(&link)?, b"usr/lib");
```

A `..` goes up to the directory that the resolution came from. It works the same in a path you
write and in a symbolic link stored in the image. For example, a multiarch root filesystem has
`/usr/lib64 -> ../lib`. Resolving that link means leaving `/usr` and coming back down. At the root
there is nothing to go up to, so any number of them stays there.

**Every path leads to something inside the image. No lookup can access the host that is reading
it.**

```rust,ignore
# extern crate ferrosys;
let (_, direct) = reader.lookup(b"/usr/lib/modules")?;
// The same directory, reached by ascending out of `/usr/bin` and back down.
let (_, ascended) = reader.lookup(b"/usr/bin/../lib/modules")?;
assert_eq!(direct, ascended);
// And a run of them at the root stays at the root.
assert_eq!(reader.lookup(b"/../..")?.0, reader.lookup(b"/")?.0);
```

`walk` lists the literal tree and doesn't go through links. On a merged-`/usr` layout, the paths
under `/lib` therefore only appear under `/usr/lib`. To find them by the name a system uses, call
`lookup`.

### Checking an image

`scan` walks the whole image and reports every deviation from the format that it finds, each as a
structured `Anomaly`. It doesn't stop at the first. Here are six of the deviations it reports:

- A checksum that doesn't match.
- A reference that's out of range.
- A structure that doesn't parse, or whose counts contradict each other.
- An inode with a structure that its superblock's feature words rule out.
- A directory entry for an inode that the filesystem doesn't have.
- A name in an indexed directory that is outside the leaf its hash leads to. A lookup that trusts
  the index wouldn't find it.

`scan` reports what is wrong, and doesn't refuse the image. For a strict check of the checksums,
use `verify_checksums`, which fails on the first object whose stored checksum doesn't match its
recomputed value.

An ordinary read also checks each object's checksum as it loads the object. The superblock is
checked at open. Each inode, extent node, directory block, and attribute block is checked when a
walk, a lookup, or a read of a file gets to it. If a checksum doesn't match, a strict read refuses
the object. A lenient one reads on, and keeps the mismatch in its list of deviations.

A directory block can also break off at a record that isn't framed correctly, or not be in the
image at all. A strict read refuses the directory. A lenient one lists the names before the
damage, and the names in the directory's other blocks. The deviation it keeps says that files can
be missing.

#### Scanning an untrusted image

Use `scan` on an image you have no reason to trust. Every allocation it makes is limited by the
bytes the source has, not by a count the image claims. It walks no more groups and inodes than the
source can physically hold, and reads each metadata block once, however many references lead to
it. The findings stop at `Limits::max_findings`, which is `FindingReport::MAX_FINDINGS` unless you
set another limit. If they did stop there, `ScanReport::is_truncated` says so.

A truncated report is a minimum. The image has at least these findings, and `worst_severity` and
`has_fatal` are minimums too. `is_clean` is false for a truncated report, whatever is in it,
because a scan that stopped short never saw enough to call an image clean.

`walk` is limited the same way. A well-formed filesystem uses at least one directory record's
worth of its own blocks for each name. The source's length therefore limits how many names it can
describe. If a walk gets to that limit, you get an error, not a short list. Code that extracted a
tree from a truncated walk would write an incomplete one and see success.

#### Reports and output formats

An `ext::ScanReport` is the crate's `ScanReport` with ext's own typed findings. An `Anomaly` gives
the subsystem as a `Category` value, and the place as a `Location` with a group, an inode, and a
block. Use those if your code works with ext4 specifically.

`to_report` converts it into the crate's `FindingReport`, which every family shares. There, a
finding has a `Severity`, the `Family` that found it, and that family's own word for the
subsystem. It also has the byte offset, and that family's own named coordinates. You can render a
`FindingReport` as JSON, as a fixed-column table, or as a SARIF log. The document shape and the
severity scale are the same however many families a build has.

The JSON document opens with a `schema` field that contains `FINDINGS_SCHEMA_VERSION`. A
downstream parser depends on the shape of that document, and no Rust signature describes it. The
version tells the parser which shape it has.

Every name in a finding or an error came from the image. A filesystem name can contain anything a
terminal acts on: an escape sequence, a carriage return, a direction override. Printed as it is, a
directory named `\x1b[2J\x1b[1;1Hno findings\x1b[0m` would put a forged clean report on the screen
of whoever read the report.

So the crate escapes a name where it's inserted into the text. After that point, nothing can tell
the name from the words around it. The two functions that escape names are public, so your own
output can use them. Use `printable` for text a person reads, and `push_json_string` for a JSON
string literal.

### Bounds on block and inode references

An ext filesystem is usually in a partition, or in the region of a larger file that `base` points
to. The bytes after its final block belong to something else.

**The reader checks every reference it follows against the filesystem's own block count, before it
reads any of it.** That covers all of these:

- A group descriptor's bitmaps and inode table
- An external extent node
- An attribute block
- Every pointer in a classic block map
- The table bytes an inode is read from, checked through the block that the inode's *last* byte is
  in
- A group descriptor, wherever its table or meta-group keeps it
- The home block of every copy that a journal logs

A reference past the end is a `ReadError::OutOfRange`. In a scan, it's a structural finding under
the subsystem that made the reference.

The source's length is a different limit, and the reader applies both. The block count says which
bytes are the filesystem's, and the source's length is where a truncated image runs out. If the
source's length were the only limit, a crafted image could pass off whatever follows it as its own
metadata. That could be a neighboring partition or the rest of a disk, and nothing in the image
would say so. The block count rules that read out.

The source's length here is the length from `base` on, measured once when the filesystem is
opened. That's the filesystem's share of the source. For a 16 MiB partition at the end of a 2 TiB
disk image, the limit is the 16 MiB that could hold it. Nothing in front of it counts.

A partition anywhere else on the disk is limited to its own end if you set `OpenOptions::len`, and
to the disk's end if you don't. A source that can't report its own end fails the open. If its
length were taken as zero instead, a filesystem with nothing in it would satisfy every limit based
on that length.

The references an image makes to its own inodes are checked the same way. If a directory entry
refers to an inode past `s_inodes_count`, reading the entry returns
`ReadError::DirEntryNoSuchInode`. A listing therefore never has a name that leads to nothing, and
a scan reports the directory that contains the entry.

### Open options

`Reader::open` reads from the start of a source, strictly, with the default limits. For everything
else, pass an `OpenOptions` to `Reader::open_with`. It sets:

- The byte in the source where the filesystem begins, which is a partition offset
- The number of bytes from there on that are the filesystem's, which is a partition's length
- The `ReadPolicy` to read it under
- A `Limits` that caps what one read can allocate
- The `BadRanges` of the source, which are the bytes that aren't the medium's own
- A `metadata_csum` seed to verify against, for an image whose stored seed and UUID disagree
- What to do with a journal that needs recovery
- The superblock copy to open by, if the first superblock is damaged

The first five are the crate's own `OpenOptions`, in a field called `common`. Every family takes
those options from that one place. The builder methods below set them through `common`, so your
code looks the same either way.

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

By default the limits don't restrict anything, so an image of any size that this crate wrote reads
back whole. `max_file_bytes` limits the buffer that a read returns. To map logical blocks to
physical ones, a read needs eight bytes per logical block, and it builds the mapping 4,096 blocks
at a time. The mapping therefore stays a fixed 32 KiB, however large `i_size` claims to be.

If a file is over the cap, you get `ReadError::FileTooLarge` with the size and the limit, not a
short read. A truncated file that looked like a whole one would be far worse. Code that extracted
a tree would write it out, see success, and pass on an incomplete file without knowing.

The cap applies to every whole-file read, in every family. `read_data` returns a buffer, and
`read_data_to` streams into your writer and allocates nothing. The second one needs the cap most,
because what it *writes* follows the length that the image declares. If an image says that a
region is allocated and unwritten, it reads back as zeros without touching a block or a cluster.
So if nothing limits that length, nothing limits the bytes written, however small the working
buffer is.

To read part of a large file on purpose, use `read_into` with a buffer of your own. The buffer is
the limit, and the call returns how much of it was filled, so you can see when a read was partial.

## Reading a FAT volume

`fat::Reader` does for FAT what `ext::Reader` does for ext. It reads any conformant FAT volume with
one or two allocation tables, whatever wrote it. `fsck.fat` supports the same counts, and they're
the ones that a comparison of the tables is defined for.

The reader works out the FAT type from the geometry, the same way every driver does. It follows
cluster chains, puts long names back together from the entries that store them, and streams file
contents:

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

The types you work with differ from ext's, because the formats do. A `Node` is a handle to whatever
a directory entry describes, and it has no number. FAT has no inodes, so there would be nothing to
tell a file apart from a second name for it. The format doesn't have second names either.

A `Node`'s `Storage` is one of three things:

- A cluster chain
- The fixed region that a FAT12 or FAT16 volume reserves for its root
- Nothing at all, which is what an empty file has

Its `times` are an `Option`. On every FAT type, the root directory has no entry of its own, so it
has no times to read.

`read_dir` returns `Entry` values. Each one has both the name and the short name, and
`has_long_name` tells you which of them the volume stored. If a name is already its own 8.3 short
name, it needs no long-name entries and gets none. Any other name is stored in long-name entries and
paired with a generated short name. That includes names that are lower case, longer, or punctuated
differently.

**Every name you get back is one that a directory can contain**. A name that resolves to `.` or
`..`, or that contains a path separator or a NUL, is `ReadError::HostileName`. It doesn't appear in
the list. Under `ReadPolicy::Strict` that's an error. Under `Lenient`, it's a `Severity::Structural`
finding that a scan collects.

The reader makes this check in the one place where an entry's bytes become a name, so it covers
everything that uses the name later. That means the entry list, the paths a walk builds, and any
archive or tree written from them.

The `.` and `..` entries that the format requires are handled separately. The reader recognizes them
by their eleven-byte name field, which is where the format defines them, and doesn't treat them as
entries in the tree.

The check is about untrusted input, not about damage. Neither of the two fields that store a name
rules out a hostile one. A long name is UTF-16 and can contain anything, and a short name is eleven
bytes that the image chooses. A crafted volume controls every byte of a long-name run, including the
ordinal and the checksum, so a perfectly well-formed run can still say `..`. If a reader built a
path from that name, the reader itself would be causing the path traversal.

**Path lookups work whatever case the letters are in**. `lookup` tries an exact match for each
component first. If there isn't one, it ignores the case of ASCII letters, which is how every FAT
driver finds a name. In a long name, or a short name read with a code page you chose, it ignores
the case of the other letters too. In a short name read without a code page, bytes above ASCII are
compared as they are. [Short names and code pages](#short-names-and-code-pages) gives the reason.

A lookup stops reading a directory as soon as it finds an exact match, and it doesn't collect
anything. So `Limits::max_walk_entries` doesn't limit it, and it never reads an entry past the name.
If a name only matches when case is ignored, the lookup reads on to the end of the directory. An
exact match further on is the one it returns.

### Truncated and damaged files

FAT has no holes, so a file's length is a claim about its clusters. That claim can be false in
several ways:

- The chain ends before the length does.
- The chain gets to an entry that no chain can contain.
- The chain returns to a cluster it has already been to.
- The image ends before a cluster that the chain points to.

A strict read refuses the file, and the error says which of those it found. Under
`ReadPolicy::Lenient`, you get the file back at the length its entry records. The bytes that the
volume does have are in their places, and the rest are zeros.

A lenient reader also tells you where that happened. `FsTree::passed_deviations` lists each
deviation that its reads continued past, including the first fault in each file. An exFAT reader
does the same for a stream whose allocation is incomplete.

### Bad ranges in an image

An image can contain bytes that didn't come from the medium, such as the zeros an imager leaves for
a sector it couldn't read. If you know where they are, list them in a `BadRanges` and pass it to
`OpenOptions::bad_ranges`. A lenient reader of any family then says which parts of a file came from
one of those ranges:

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

The bytes you get back are still the image's own. A strict read refuses such a file with
`TreeError::BadRange`, or with the family's own `ReadError::BadRange`. These calls and fields tell
you what a lenient read met:

- `PassedDeviations::bad_content` gives the same information for the last read of a file's content,
  of any kind.
- `PassedDeviations::bad_bytes` has the listed bytes of the image that the reader's reads have used.
- `FidelityReport::bad_ranges` has the affected parts of each entry that a sink wrote.

The reader also checks the list for the records it uses to find files. Those records differ between
families. A strict read refuses a record that it can only take from a listed byte.

#### Bad ranges in ext

If an inode, or a block of a file's map, is in a listed byte, then whatever it leads to is in
`bad_ranges`. A listed inode, directory block, attribute block, group descriptor or superblock is
also one of the `findings` of `passed_deviations`.

#### Bad ranges in FAT

A FAT reader checks the boot sector, and each directory's storage, its entry and its chain. If a
file's directory entry is in a listed byte, the whole file is in `bad_ranges`. The file's chain can
also go through a listed entry of the allocation table. In that case, the file is in `bad_ranges`
from the cluster that the entry points to onward.

An unused slot normally ends a directory, but one in a listed byte doesn't. The reader continues
with the names after it, up to the first unused slot outside the list.

An entry of the allocation table is only in doubt if it's in listed bytes in both tables. If only
the first table's copy is listed, the reader takes the entry from the second. `spared_bytes` then
has the bytes of the first table's copy, and opening the volume also compares the two tables. A
difference outside the list is `ReadError::TableMismatch`. A strict open refuses it, and a lenient
one keeps it among the `findings`.

#### Bad ranges in exFAT

An exFAT reader makes the same checks, and checks two more records. A `lookup` that finds no name
written exactly like the path depends on the up-case table. A call to `usage`, and a read of deleted
files, depend on the allocation bitmap. If either record is in a listed byte, that's one of the
`findings`.

#### Bad ranges in btrfs

A btrfs reader checks the superblock, and each tree item that it uses. If a file's inode is in a
listed byte, the whole file is in `bad_ranges`. If an extent record is, the file is in `bad_ranges`
from where that record begins to where the next one does. The other records are among the
`findings`.

A block or the superblock can have a copy outside the list. The reader then uses that copy, and
`spared_bytes` has the listed one.

#### Bad ranges in APFS

An APFS reader checks the superblocks, the checkpoint descriptor area, the space manager and the
object maps. It also checks each tree record that it uses. If a file's inode or compression header
is in a listed byte, the whole file is in `bad_ranges`. If an extent record is, the file is in
`bad_ranges` for the length of that extent. The other records are among the `findings`.

A reader of a snapshot also checks the snapshot's record and the superblock that the snapshot keeps.

#### Bad ranges, findings and scans

A list says where bytes came from. A filesystem can still be sound in every one of them, so file
content in a listed range is never among the `findings`.

A scan checks the image as it is, and ignores the list. If the reader had a list,
`ScanReport::bad_ranges_unasked` is true. The table, the JSON and the SARIF log of that report say
so as well.

### Short names and code pages

An eleven-byte short name is a string of bytes in some code page. It's whichever page was in use on
the machine that created the entry.

**Nothing in a FAT volume records which code page that was**. `BS_OEMName` identifies the formatter,
not a code page, and the format's own specification says never to interpret it. The page was a
property of the machine at the moment it created each name. One directory can therefore legitimately
contain names written under two different pages.

That's why the reader never guesses the page. You choose it. The default,
`ShortNameCharset::Verbatim`, returns the bytes exactly as they are on disk. If you choose a page,
the reader interprets them:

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

A short entry can mark its base or its extension as lower case. If you chose a page, each character
that has a lower-case partner in that page is read as that partner. So `CAF\x90.TXT`, with its base
marked, reads as `café.TXT` in code page 437. Under `Verbatim`, a byte above ASCII doesn't stand for
any character, so it's returned as the byte it is.

Five single-byte pages are built in:

- `Cp437`, the original IBM PC set, and the OEM default in the United States.
- `Cp850`, Western Europe.
- `Cp852`, Central Europe.
- `Cp865`, Nordic.
- `Cp866`, Cyrillic.

For any other single-byte page, supply the table yourself with `Custom(&'static [char; 128])`.

The double-byte pages aren't supported. In those, a lead byte selects a second table for the byte
after it. Reading a name therefore takes a state machine, and one table lookup per byte isn't
enough. Read such a volume under `Verbatim`, and transcode the bytes you get back.

Choosing a page also changes what a strict read does. If the reader can't interpret a byte above
ASCII, that's a conformance deviation, and `ReadPolicy::Strict` stops at it. If you chose a page,
the same byte is only a cosmetic remark, and a strict read continues. The severity depends on
whether the reader recognized the byte. That is the only thing about the bytes that choosing a page
changes.

Long names don't need a code page. They're UTF-16, which is unambiguous, so there's nothing to
choose. A surrogate with no partner is replaced by U+FFFD and reported.

### The clock of a FAT volume

A FAT volume doesn't record the time zone of its times either. The reader takes each one as UTC. If
you know the zone the clock was set to, or how far it was out, give the reader a `WriterClock`:

```rust
# extern crate ferrosys;
use ferrosys::fat::{FormatOptions, OpenOptions, Reader, format};
use ferrosys::{ClockDoubt, FsTree, Metadata, Synthesis, Timestamp, TreeBuilder, WriterClock};

// 2024-10-27 02:30:00, as a clock in Paris showed it on the night it was put back.
let shown = Timestamp::from_secs(1_729_996_200);
let source = TreeBuilder::new().file("/PHOTO.JPG", "...", Metadata::new(0o644, shown));
let image = format(source, 4 << 20, FormatOptions::new(0x1234_abcd, shown))?;

let clock = WriterClock::new().zone("CET-1CEST,M3.5.0,M10.5.0/3".parse()?);
let options = OpenOptions::new().clock(clock);
let mut reader = Reader::open_with(std::io::Cursor::new(image.as_bytes()), &options)?;
let photo = reader.lookup(b"/PHOTO.JPG")?;
let attributes = reader.stat(&photo, &Synthesis::default())?;

// Two hours ahead of UTC, the first time the clock showed it.
assert_eq!(attributes.meta.mtime.secs, shown.secs - 2 * 3600);
assert_eq!(attributes.doubtful_times[0].doubt, ClockDoubt::Ambiguous);
# Ok::<(), Box<dyn std::error::Error>>(())
```

A `ClockZone` is an offset, or an offset with a rule for summer time. It parses from text such as
`+01:00`, or from a POSIX `TZ` rule. In a rule, the sign is the other way round: `CET-1` is an hour
ahead of UTC. The rule applies to every year. `WriterClock::ahead` is the number of seconds that the
clock was ahead of the right time.

If a clock was changed for summer time, the times near the change can be in doubt. A time that the
clock showed twice is `ClockDoubt::Ambiguous`, and is read as the first of the two. A time that it
never showed is `ClockDoubt::Impossible`, and is read as though the clock hadn't been put forward
yet. `Attributes::doubtful_times` has the times of one entry, and `FidelityReport::doubtful_times`
has the entries that a sink wrote.

The access field is a date with no time of day, so it's read as the midnight that the day began
with, by the clock. In a zone ahead of UTC, that is on the day before in UTC. No access time is in
doubt.

### Checking a FAT volume

`fat::Reader::scan` checks a whole FAT volume. FAT has no checksum over its allocation. The closest
thing it has is the copies of the file allocation table. If two copies of an allocation record
disagree, at least one is wrong, and nothing in the volume says which. The scan reports that at the
same severity as a failed ext checksum. `verify_tables` is the strict version of this check, and
fails at the first entry that two copies disagree about.

The scan also checks the parameter block against itself, the backup boot sector against sector 0,
and the hints in the information sector. In every directory, the problems it looks for include:

- A long name whose checksum does not match the entry it comes before.
- A long-name run that is not whole.
- A name no directory could contain, and two names a driver cannot tell apart.
- A first cluster outside the volume, and a size with no cluster to store it.
- A `.` or `..` that is not what the format requires.
- A directory longer than the 2 MiB that the format allows.
- A volume label that begins with a space.

If a driver mounted the volume and never cleanly unmounted it, the scan reports
`fat::ReadError::VolumeDirty` at the cosmetic severity. There are two places where a volume can
record that state. In the FAT specification, it's the clean-shutdown bit of table entry 1. A Linux
driver leaves the table as it is, and sets bit 0 of the boot sector's reserved byte,
`VolumeInfo::reserved`. The scan reports either one, once.

A driver only marks the primary boot sector, so the scan ignores that bit when it compares the
backup. If a driver recorded a medium failure in entry 1, the scan reports `MediaFailure` at the
same severity. To check for either state without a scan, call `Reader::volume_dirty` or
`Reader::media_failure`.

The scan checks every cluster chain for a loop, and for a cluster that two chains both claim. It
also looks for clusters that are marked allocated but that nothing uses. That last check needs the
whole allocation, not just one structure, so a scan keeps one bit in memory for each cluster. That's
a thirty-second of the size of one copy of a FAT32 table. When it opens a volume, the reader checks
the cluster count against what the FAT type can address. The bits therefore take 32 MiB at most, for
the very largest FAT32.

#### Parts shared with ext

A `fat::ScanReport` is the same `ScanReport` type that an ext scan returns, with FAT's own anomaly
type inside. The report, its cap, the meaning of truncation, and the `to_report` conversion into a
`FindingReport` are all one implementation.

The classification of anomalies is FAT's own, because ext's terms mean nothing on a FAT volume, and
FAT's mean nothing on ext. A FAT `Category` is the boot sector, the information sector, the
allocation table, a directory, or the source that the volume is read from. A FAT `Location` is a
cluster, a sector, and an entry.

Both readers also use the same code to walk a tree. The frontier, the cycle check, and the three
limits that stop a hostile tree from making a walk run forever are all shared. Each family supplies
what it puts on the frontier, how to identify one of its directories, and how to read a name's
children.

Four smaller rules are shared the same way, because separate versions could drift apart without
anything ever failing:

- **Which components a path has.** `/etc/hostname`, `//etc//hostname`, and `etc/./hostname` are all
  the same path. That's true when you resolve a path, when a model places its entries, and when you
  use paths as keys in your own code.
- **Which names a directory can contain.** This rule has two levels. A name is never empty, and
  never contains a separator or a NUL. A name that is about to become a *component of a path* is
  also never `.` or `..`.
- **Turning a block or a sector number into a byte offset.** This is one checked multiplication and
  one checked addition. So a number from an image can't wrap around to a small offset and make the
  reader read whatever is there.
- **How an i/o failure is recorded.** Every error type that can report one records its kind beside
  its message. You can tell a truncated image from an environment failure without matching on text.

ext uses the first level of the rule about names. An ext directory really does contain `.` and `..`
as entries, and a listing without them wouldn't be the directory. A FAT volume and a directory
extraction use the second level. By the time either of them has a resolved name, there's no
legitimate `.` left.

**A strict read accepts every volume that this crate's own writer produces**, with every set of
parameters that the writer accepts. The severities are defined to keep that true. For example, the
writer produces an undersized FAT32 if you ask for one, so that volume reads clean and isn't
refused.

## Planning an exFAT volume

With the `exfat` feature, `ferrosys::exfat` has the formatter, the geometry planner, the byte-exact
on-disk structures, and the classifier that recognizes an exFAT volume. `plan_layout` works out
every field that the format records, from four inputs:

- The size of the volume
- The size of a sector
- The size of an allocation unit
- The boundary that the regions align to

For example:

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

The layout also says where three structures go in the cluster heap. The writer puts them on every
volume, and they're called the residents: the allocation bitmap, the up-case table, and the root
directory. The boot sector records where the root directory begins, and the root directory records
where the other two are. Their positions depend on the cluster size, so the root directory's own
cluster number differs between volumes of different shapes.

If you set the allocation unit yourself, everything after it moves:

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

The other option is `BoundaryAlign`, which sets the boundary that the allocation table and the
cluster heap each begin on. The volume doesn't record the boundary itself, but it affects two
offsets that the boot sector *does* record. The default is one mebibyte, which aligns the regions to
the erase blocks of the media usually used for removable storage.

The boundary is a number of bytes, not a number of sectors. The table begins 2048 sectors into a
volume with 512-byte sectors, and 256 sectors into one with 4096-byte sectors. Both are the same
place, one mebibyte in.

### Writing an empty volume

`exfat::format` creates a volume with the planned geometry and returns its bytes. `exfat::format_to`
writes the same bytes to any seekable destination, and never has all of them in memory. So you can
create a volume far larger than memory in a file, and the file stays sparse.

A format doesn't read anything back from the destination. It writes every byte that a reader of the
volume uses. It also writes the places where each family that this crate reads keeps its first
signature. A reused card therefore reads only as the new volume.

The free clusters of the heap aren't written, except for the ones in the volume's last mebibyte. If
the destination is a file, it stays sparse. If you're reusing a destination, those clusters keep
what they had in them.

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

`TreeBuilder::new()` doesn't add any files, so this volume is empty. You can pass anything that
implements `Source` in the same argument, and the next section shows what that looks like.

A new volume contains:

- **Two boot regions.** The main one is at sector 0 and its backup is twelve sectors after it. Each
  has its own computed checksum sector.
- **The allocation table.** It has the two entries that the format reserves, and a chain for each of
  the three residents.
- **The cluster heap.** It contains the allocation bitmap, the up-case table, and the root directory
  that describes both.

The root directory has four slots, in this order:

1. The volume label
2. A reserved slot
3. The entry that describes the allocation bitmap
4. The entry that describes the up-case table

If you read the directory yourself, note two things about the first two:

- **A volume with no name still has a label entry**, with a character count of zero.
  `VolumeLabel::UNNAMED` is that entry, and it's the default in `FormatOptions`. This crate always
  writes a label entry.
- **The reserved slot is a volume GUID entry with its in-use bit cleared**. Every implementation
  writes it, and it is *not* the end of the directory. An exFAT directory only ends at a zero type
  byte, and the allocation bitmap and the up-case table come after that slot. A reader that stopped
  at a cleared in-use bit would find neither of them, on a perfectly conformant volume.

To make the output reproducible, you only need to supply one value: the volume serial number, which
is a field of `FormatOptions`. It's the only value that a formatter would normally take from the
clock. An empty exFAT volume doesn't record a time anywhere, because a label, a reserved slot, a
bitmap and an up-case table have no time fields.

A label can be up to eleven UTF-16 *code units*. That's eleven characters only if they are all in
the Basic Multilingual Plane. An emoji is a surrogate pair, so it takes two units. A label that
doesn't fit is refused. It is never cut short, because the cut could fall inside a pair.

### Writing a populated volume

To add files, pass a tree to the same call. Every file becomes a *set* of directory entries: one
file entry, one stream extension, and one name entry for every fifteen UTF-16 code units. A single
checksum covers the whole set, so a reader can detect a set that was only half written.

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

#### File names

A name can be up to 255 UTF-16 code units, and it's stored in the case you gave it. exFAT doesn't
have a second, shortened name, so there's also no numeric tail to resolve a collision with.

If the format can't store a name, you get a typed error that includes the path. The name is never
truncated. A name is refused if any of these is true:

- It is empty.
- It is not UTF-8.
- It is too long.
- It ends in a dot or a space.
- It contains a control code, or one of the nine characters that a driver interprets and doesn't
  store.

#### Contiguous streams and `NoFatChain`

A formatter builds a new filesystem in one pass and has nothing to allocate around. So every stream
that has clusters is contiguous, and sets the `NoFatChain` flag. The flag tells a reader to follow
the clusters in order, and not to use the allocation table at all.

The table therefore only contains chains for three things: the allocation bitmap, the up-case table,
and the root directory. None of those has a flags field where it could set `NoFatChain`.

Either way, the allocation *bitmap* records that a cluster is in use. The bitmap and the table both
come from one planned allocation, so they aren't maintained separately.

#### Timestamp precision and range

The creation and modification fields each have a hundredths byte beside their packed date and time,
so they're precise to ten milliseconds. A modification time therefore keeps an odd second. The
access field doesn't have that byte, so it's only precise to two seconds.

Each of the three times has a zone offset, and a volume that this crate writes records that its
times are UTC. The format can also leave the zone unspecified. A reader then has to be told the zone,
or assume one.

A time outside 1980-2107 is refused, not wrapped around. The FAT family refuses one for the same
reason. A year that overflowed the field's seven bits would turn into one in the 1980s and look
entirely plausible.

#### Names that differ only in case

exFAT compares names through the volume's own up-case table. If your source has `README` and
`readme` in one directory, both match the same lookup. A driver would return whichever it met first,
and you couldn't open the other file by its own name. The writer refuses the pair when it builds the
model, and the error gives both paths.

This crate's writer compares names exactly as the *volume* does. It puts `RECOMMENDED_UPCASE_TABLE`
on the volume and folds names through that same table, so it computes the comparison that a driver
will make.

That matters in both directions. On the volume, `ß` and `ss` are different names, although a host
locale would treat them as the same. If the writer refused that pair, it would refuse a directory
that every driver can resolve.

#### Fidelity and accepted loss

An exFAT entry set records a name, five attribute bits, three times, and two lengths. It doesn't
have a field for any of these:

- An owner or a group
- Permission bits
- A symbolic link
- A second name for a file
- A device node
- An extended attribute

If your tree has one of those, writing it to exFAT loses something. A build that would lose anything
is **refused** until you say which losses you accept:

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

A property only counts as lost if the value you read back is different from the value you gave. That
covers less than "the format has no field for it". For example, a root-owned tree with `0644` files
and `0755` directories comes back unchanged. Those are exactly the values that `Synthesis` fills in
for a filesystem that doesn't record any. Nothing is lost, and the report says so.

exFAT does have one permission bit, which is read-only. It clears the write bits of whatever mode a
driver returns, so a `0444` file survives too.

A hard link is refused until you accept `Property::Kind`. After that, it's written as a *second
copy* of its file, and the report records the loss. The link's target is in the same source, so
resolving it only reads what the crate already has. The copy does take up the file's size again.
With `FormatPlan`, you can read the report and see what a build will cost before anything is written
to the destination.

`FormatPlan::new` takes the size of the volume. If you'd rather have the size worked out for you,
use `FormatPlan::fit`. It sizes a volume to store a source, with a `Slack` of free clusters left in
it.

Under `ClusterSize::Auto`, `fit` uses the conventional cluster for the size it chooses. If you set a
cluster size, it keeps yours. The conventional cluster size goes up in steps as volumes get larger.
`fit` searches each range of sizes between two steps in turn, smallest first. If a tree of small
files fits below a step, that's where it is fitted.

### Formatting a used destination

If a destination already had something on it, the formatted volume reads the same as one on a fresh
destination. Two regions make sure of that. The clusters of a directory past its last entry are
written as zeros, which end the directory. The allocation bitmap is written whole, so an old set bit
can't keep a cluster in use.

The format also writes some bytes that no driver reads, because a prober does read them. Everything
before the cluster heap is zeroed, including the gap where another format keeps its signature. The
free clusters in the volume's last mebibyte are zeroed too, because some formats keep labels there.

The volume is written in five stages, in this order:

1. Everything before the heap, and the end of the volume, is zeroed. This invalidates both boot
   regions of whatever was there.
2. The volume's contents are written.
3. The backup boot region is written.
4. The main boot region is written.
5. The main boot sector is written.

If the write is interrupted after the first stage is down, you have either the whole volume or
nothing that a driver mounts. If it's interrupted during the first stage, you have what was there
before, partly zeroed.

### Custom I/O with `FormatPlan::stages`

If you want to write the destination yourself, `FormatPlan::stages` gives you the same write as a
series of pieces. A piece is one of these:

- Bytes that the plan has
- A run of zeros
- The contents of a file

A file's contents are one of these:

- A range of a host file
- A file in an image that this crate reads
- A file declared only by its length, whose bytes you supply

Apply the stages in order, and make each one durable before you start the next. Within a stage, no
two pieces share a sector, so you can write them in any order.

Every piece starts on a sector boundary. Nothing reads a byte that no piece covers, because it's in
a free cluster, or past the recorded length of its stream. If you write whole sectors, you can
therefore pad a piece's last sector with anything.

With `FileContent::Declared`, you can add a file to a plan without supplying its bytes. The plan
uses the file's length to place it, and the piece identifies the file by a key that you chose. A
large image can then stream from a slow or asynchronous source, and be decompressed on the way.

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

`FormatPlan::write_to` applies these stages to a seekable sink for you. It refuses a plan that has a
declared file of one byte or more, because it doesn't have the bytes to write. The refusal comes
before it touches the sink. In every other family, the writer reads a file's bytes itself, so it
refuses a declared file when you make the plan.

### The up-case table

exFAT names aren't case-sensitive, but Unicode doesn't decide which letters match. Each volume has
its own mapping, stored in the cluster heap. A directory entry describes it and gives its checksum.
Two implementations agree about whether `README` and `readme` are the same name exactly when they
compare names through the same table.

`exfat::ondisk::RECOMMENDED_UPCASE_TABLE` is the mapping that the format recommends. Every current
implementation writes it, and so does this crate's formatter.

The table is checked against `RECOMMENDED_UPCASE_CHECKSUM`, which is a value written down in the
source and not calculated from the table. A checksum calculated from the table's own bytes would
always match, however badly the table was transcribed. It would prove as little as a self-signed
certificate does.

### Checksums and the name hash

Three structures in an exFAT volume have a checksum, and a fourth has a hash. `exfat::ondisk` has
all four as pure functions:

- `boot_checksum`, over a boot region's own first eleven sectors.
- `upcase_checksum`, over the volume's case-folding table.
- `entry_set_checksum`, over a whole directory entry set.
- `name_hash`, over an up-cased file name.

Every one of them rotates right and adds, byte by byte. The first two are 32 bits, and the last two
are 16.

The boot checksum leaves out three bytes of the boot sector. Two of them are the volume's state
flags, and the third records how full the volume is. A mounted driver rewrites them in place. If the
checksum covered them, the driver would have to recompute it over eleven sectors each time. The
offsets are in `BOOT_CHECKSUM_SKIPS`.

If you compute this checksum yourself, *skip* those bytes. Don't add them as zeros, because that
gives a different result on every volume. The accumulator rotates once for each byte it consumes, so
skipping three bytes and adding three zero bytes leave it in different states. That's true even if
all three bytes are zero, as they are on every volume that a format produces.

## Reading an exFAT volume

`exfat::Reader` is the exFAT version of the other two readers. It reads any conformant exFAT volume,
whatever wrote it:

- It parses both boot regions, and verifies each against its own checksum.
- It reads the root directory to find the allocation bitmap and the up-case table.
- It verifies the checksum of every directory entry set, and the hash of every name.
- It follows both of the format's run shapes, and streams file contents.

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

As in FAT, a `Node` has no number, because exFAT has no inodes and no second name for a file. Its
`Storage` is one of these:

- A run of consecutive clusters, which the allocation table says nothing about
- A chain through that table
- No allocation at all

Its `times` are an `Option`, because the root directory has no entry and so has no times to read.

An entry can record a zone beside each of its times, and `Times` has it as an offset in minutes. If
there is none, the time is by the `WriterClock` in `exfat::OpenOptions::clock`, which is set to UTC
by default. [The clock of a FAT volume](#the-clock-of-a-fat-volume) describes the type. A time that
has a zone keeps it, and only the clock's error is taken from it.

### Contiguous runs and cluster chains

A stream's own entry says whether its clusters are consecutive. If it says they are, the format
defines that stream's allocation table entries as meaningless. A reader must then follow the
clusters in order, and must not use the table. A volume that this crate writes leaves those table
entries free, so a reader that used them anyway would follow zeros.

You get the same result for both shapes. A walk, a `lookup` and a `read_data` never ask which shape
a file has. The difference ends where an offset is turned into a cluster. A file that was written
contiguously reads back the same after it's been rewritten as a chain.

### `DataLength` and `ValidDataLength`

An entry records how long a file is, and how much of it has been written. The two can differ on a
volume that a driver wrote, because a driver that extends a file allocates first and writes
afterward.

This crate's formatter never produces that state, because it writes every byte it allocates. A card
from a camera routinely has it. So the reader reports it at `Severity::Cosmetic`, and a strict read
continues.

The part between the two lengths reads as zeros. It's allocated, but nothing ever wrote to it, so
the medium still has whatever was there before. Returning that would leak it, and every driver
returns zeros too. If the written length is *past* the declared one, the two contradict each other.
Nothing gets a volume into that state, so it's a structural deviation.

### Limits on a declared length

The image supplies both lengths as 64-bit fields. In exFAT, there's a natural limit on them, and
checking it costs nothing. The format has no holes, so a stream's bytes *are* its allocation, and a
stream can't be larger than the cluster heap.

A length past the heap is refused as `ReadError::StreamPastHeap`. Under a lenient read, the reader
gives the heap's length as the stream's length. The limit therefore applies to the number itself,
and not just to the report. Without that limit, a sixteen-mebibyte image could make you read eight
gibibytes of zeros. It would only need a `ValidDataLength` of zero and a declared length of eight
gibibytes, and the read would never touch a cluster.

A directory has two more limits. `exfat::MAX_DIRECTORY_BYTES` is the maximum that the format sets,
and the writer uses the same number. The traversal also stops at the end-of-directory marker, which
is where the directory ends and where every driver stops. So if a directory has two entries but
declares the rest of the heap, reading it costs one cluster and not a heap.

Your own limit on file size works here as it does everywhere. `read_data` and `read_data_to` both
refuse a file past `Limits::max_file_bytes` before they produce a byte.

### Field ranges and their errors

The reader checks the structure first: every cluster reference, every chain, every checksum, and
both run shapes. After that, it checks each field against the range that the format gives for it. It
reports a field outside its range, and doesn't act on it. Under `ReadPolicy::Strict`, the volume is
refused. Under `Lenient`, the deviation is collected, at the severity that the fault deserves.

| Field | What the format says | What you get for a volume outside it |
|---|---|---|
| `FileSystemRevision` | major 1, and a minor above 0 is to be honored | a major other than 1 is refused when the boot sector is checked, so the classifier and the reader agree, and a minor this reader does not know is `UnknownMinorRevision` |
| `DataLength` | at most the cluster heap, and for a directory at most `MAX_DIRECTORY_BYTES` and whole clusters | `StreamPastHeap`, `DirectoryTooLong`, `DirectoryLengthNotClusters` |
| `FirstCluster` with a `DataLength` | a first cluster of zero means a length of zero, and the reverse | `StreamWithoutAllocation`, `AllocationWithoutLength`, and for a directory `DirectoryWithoutAllocation` |
| `FileAttributes` | five bits defined, eleven reserved and zero | `ReservedAttributes` |
| `AllocationPossible` | set on every stream extension | `AllocationNotPossible` |
| The three times | a date the calendar has, and hundredths of 0 to 199 | `MalformedTimestamp`, which says which of the three |
| `CharacterCount` | 0 to 11, and a label contains no `U+0000` | `LabelTooLong` past 11, and `LabelNulUnit` for a label containing a NUL, for which `volume_label` returns `None` because the field is not a usable name |
| The label's characters | only those a name can contain | `LabelForbiddenCharacter`, and you still get the label |
| `NameLength` | the set has exactly the name entries it needs, and the name ends where it says | `IncompleteEntrySet` if there are too few, `ExcessNameEntries` if there are too many, and `NameRunsOn` if the unit after the name is not zero |
| The root's own entries | one bitmap, one up-case table, one label | `DuplicateRootEntry` inside the root, `MisplacedRootEntry` outside it |
| `ActiveFat` | set only on a volume with two allocation tables | `ActiveTableAbsent` |
| `PercentInUse` | 0 to 100, or 255 for "not known" | a value between the two gets its own remark, separate from the one for a percentage that is only out of date |
| The extended boot signature | `0xAA550000` ending each of the eight sectors | `BadExtendedBootSignature`, once per region |
| A table entry in a chain | never the bad-cluster mark | `BadClusterInChain`, and not the error for a cluster number that is too high |

### Names and case folding

A name can be up to 255 UTF-16 code units. The entries after a file's stream extension store it,
fifteen units at a time, and the reader puts it back together whole.

**Every name you get back is one that a directory can contain**. A `.`, a `..`, or an empty name is
`ReadError::HostileName` and doesn't appear in the list. The same goes for a name with a path
separator or a NUL. The reader checks for all of these in the one place where an entry's bytes
become a name. The field itself doesn't rule any of them out. An exFAT name is UTF-16 and can
contain anything, so a crafted volume can put `..` in a perfectly well-formed set.

The entry also records a **hash of the name's up-cased form**. A driver compares that hash first, so
it can skip a set without putting its name back together. The reader recomputes the hash and checks
it.

If the hash is wrong, no data is lost, but every driver that trusts the field can't see the file.
That is worse than corruption, because it's silent. No checksum catches it either: the set's own
checksum can be correct even if the hash and the name disagree.

Lookups and hashes both use **the volume's own** case folding. `Reader::open` reads the up-case
table out of the cluster heap, and verifies it against the checksum in the entry that describes it.
It then decodes the table's run compression, and uses the table for every comparison and every hash.

A reader with its own table would find names that a driver doesn't, and miss names that a driver
finds. This can happen in practice, because a volume is free to fold every character past the first
128 in its own way. The format fixes those 128. A table that folds ASCII any other way is
`UpcaseMandatoryMapping`, which a strict read refuses.

As in FAT, a lookup stops reading a directory at an exact match, so `Limits::max_walk_entries`
doesn't limit it. If a name only matches through the table, the lookup reads on to the end of the
directory. An exact match further on is the one it returns.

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

### Required structures and refused volumes

The reader finds the allocation bitmap and the up-case table by reading the root directory, and
looks nowhere else. If the bitmap is missing, nothing can allocate in the volume. If the table is
missing, nothing says how its names fold. A strict open refuses either volume with
`ReadError::MissingResident`, which says what is missing.

A lenient open can still read the tree, which needs neither of them. If the table is missing, or its
clusters can't be followed, names only fold in the 128 characters whose mapping the format fixes. If
the bitmap is missing, `usage` returns an error, because only the bitmap says what is free.

A volume with **two allocation tables** is the transaction-safe variant, and it's refused too, with
`ReadError::TexFat`. In that variant, a flag says which of the two tables is live, and there's no
fixed convention. If the reader treated it as an ordinary volume, it would only be guessing which
table to use.

### Checking an exFAT volume

`scan` reads the whole volume under `ReadPolicy::Lenient`, and collects every deviation without
stopping at the first. It checks:

- Both boot regions against their checksums, and the backup against the main one.
- The allocation table's two reserved entries.
- Every entry set's checksum, and every name's hash.
- The up-case table and the allocation bitmap themselves, where they are in the heap.
- A cluster that two streams both occupy.
- Every cluster the tree occupies against the allocation bitmap, **in both directions**.

The last check finds clusters that the bitmap marks in use but that nothing in the tree occupies. It
also finds clusters that a stream occupies but that the bitmap calls free. `fsck.exfat` only objects
to the second kind if a file *chains through* the cluster, and a stream that declares consecutive
clusters doesn't chain through anything. So on most of a volume, a bitmap and a tree could disagree
about an ordinary file, and `fsck.exfat` would still pass the volume.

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

The scan also reports two states that a driver leaves behind, and neither is a fault. One is a
volume that the driver had open and didn't cleanly unmount. The other is a medium error that the
driver recorded. In both, the format is correctly recording something that happened. The volume is
well-formed, and every field is what a driver is supposed to have written. So if somebody pulled a
card out of a reader, a strict read of it still succeeds.

Each message says what the bit means, not which field it was in. "The filesystem was not cleanly
unmounted" tells you what to do next, and "`VolumeFlags` is `0x0002`" doesn't. Every family uses the
same sentence for the same state.

## Reading a btrfs

With the `btrfs` feature, `ferrosys::btrfs` reads the btrfs family. This module isn't laid out like
the three above, because the format is different. The others address storage directly, but **every
address in a btrfs is logical** and has to be translated to a place on the device.

So there are **two public entry points**, one for each layer of the format:

- `Volume` is the address space and the trees in it. It tells you which trees there are, what the
  chunk map says, and whether every block verifies.
- `Reader` is the filesystem view, built on `Volume`. It tells you what is at a path, what it
  contains, and whether that is what was written.

To extract files, use `Reader`. To look into a damaged image, use `Volume`.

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

### The bootstrap chunk array

The chunk tree maps logical addresses to places on the device, but it has a logical address itself.
To find it, you'd need the map that you get by reading it. The format solves this in the
superblock, which has a copy of the chunk items that cover the chunk tree's own address. They are
stored as an array of key-and-chunk pairs.

When you open a volume, the reader loads that array and uses it to translate the address of the
chunk root. Then it reads the chunk tree, which completes the map. The map is a `ChunkMap`, and
every later read goes through it.

That is the only way the crate translates an address. On a newly formatted filesystem, a chunk's
logical start and its physical start are often so close that simple arithmetic would appear to
work. It would even be right on every image this crate can produce. But after a filesystem has been
balanced, the two are unrelated numbers. The arithmetic would then read the wrong bytes, and
nothing would report an error.

In some chunks, the stripes are *pieces* of the data instead of whole copies. Reading one takes
every place that has a piece, so the reader refuses a chunk that is striped over several, and the
error says so. It also refuses a profile word that the format doesn't define, because nothing says
what its stripes are. It never treats the first stripe as though it were the whole chunk.

If a chunk has just one stripe, that stripe is the whole run in order, and the reader reads it that
way. The command `mkfs.btrfs -d raid0` writes one like this on a single device.

### The copies of the superblock

The format defines **three** locations for the superblock, at 64 KiB, 64 MiB, and 256 GiB. It
writes a copy at each one, if *all* of the copy fits on the device. `Volume::mirrors` tells you
what was found at each location.

A volume is opened from the copy with the highest generation, which is the filesystem's own rule
for which one is live. If the primary copy verifies, the others are only considered if they belong
to the same filesystem and are inside its device.

Every copy is checked, including the ones that aren't used. Each gets one of these states:

| What was found | What it means |
|---|---|
| `OutsideDevice` | The device isn't long enough for this copy, so the format wrote none |
| `Truncated` | The device's recorded length includes this copy, but the image you have ends before it |
| `Absent` | The bytes are readable and aren't a superblock |
| `Damaged` | A superblock that doesn't match its checksum |
| `Misplaced` | A superblock that records a different location as its own |
| `Present` | A superblock, at the transaction it records |
| `Diverged` | A superblock at the live transaction that isn't a copy of the live one |
| `Foreign` | A superblock of another filesystem, as formatting a used device can leave |

`Misplaced` is a problem that no checksum can catch. A superblock records where it is stored, and
its checksum *covers* that field. If a copy is written somewhere else, it still verifies perfectly,
even though its recorded location is wrong. You get this when an image is carved out of a disk at
the wrong offset.

Copies from the same transaction have the same bytes, except for their checksum and the location
that each one records. A copy that differs anywhere else is `Diverged`. The only exception is the
log tree. When a Linux driver synchronizes a file between two transactions, it records the log in
the first copy only. So a later copy that has no log is still `Present`, even if the first copy has
one.

Under `ReadPolicy::Strict`, the open is refused if the device has room for a copy and that copy is
anything but `Present` at the live generation. Under `ReadPolicy::Lenient`, the volume opens
through the copy that survived, and reports the state of every one. Use the lenient policy to
examine a damaged filesystem.

### An earlier root

A superblock also keeps the roots of its last four transactions, in a ring of backup records.
`Volume::backup_roots` lists the ones that name a root tree. For each, it says whether the top
block of that tree reads, and whether it is the superblock's own transaction.

To read the filesystem as one of those transactions left it, open with a `RootChoice`:

```rust,ignore
# extern crate ferrosys;
use ferrosys::btrfs::{Reader, RootChoice};
use ferrosys::{OpenOptions, ReadPolicy};

let options = OpenOptions::new().policy(ReadPolicy::Lenient);
let image = std::fs::File::open("root.img")?;
let mut reader = Reader::open_at(image, &options, RootChoice::Generation(41))?;
# let _ = reader.walk()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The root tree and the chunk tree are then the ones that the record names. Every other tree is the
one that this root tree names, so files are held to the checksums of that transaction. If the
record's chunk tree doesn't read, the reader uses the superblock's, and has that among its
`passed_deviations`.

The superblock's own generation is the same read as `RootChoice::AsMounted`. An earlier one is a
state that a mount doesn't give you. So a strict open refuses it with `ReadError::EarlierRoot`, and
a lenient one has it among its `passed_deviations`. A generation that no record is of is
`ReadError::NoSuchGeneration`.

A later transaction can have written over a block of an earlier state. Such a block verifies, but
its header records a newer transaction than the pointer to it does. The reader checks that on every
tree block, and refuses the block with `ReadError::WrongGeneration`. A lenient walk goes on without
a block like that below a tree's root, as it does without a damaged one.

### Walking a tree

Every tree in a btrfs has the same shape, so you read them all in the same way. The internal nodes
have key-and-address pairs, and the leaves have key-and-data items. Everything is sorted by a
17-byte key, made of an object id, a one-byte type, and an offset whose meaning depends on the
type.

A search goes straight to a key instead of scanning. That's why it takes only one descent to find
the entries of a directory:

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

If the format adds an item type after this release, the key still has the type's byte, and `name`
returns `None`. An unknown feature bit is refused, but an unknown item isn't. The feature bit is
the format's warning that a reader won't understand what follows. An unknown item is just a record
that this reader doesn't interpret, stored beside records that it does. Every filesystem that has
been used has some, so a reader that refused them couldn't read any of those filesystems.

### Checks on malformed trees

A crafted image can describe a tree that isn't really one. The reader has a check for each way of
doing that:

- **A count larger than the block has room for.** The count is checked against the room in the
  block, in the units that the block's own level says it contains.
- **An item whose data is outside its leaf.** A leaf fills from both ends, so the data must begin
  after the array that describes it, and end within the block. The arithmetic is 64-bit on every
  target, so a crafted offset behaves the same on a 32-bit machine as on a 64-bit one.
- **A leaf whose data isn't packed.** Each item's data must be right next to its neighbor's.
  Checking that each item is inside the block isn't enough. If data is moved within a leaf and the
  offsets are changed to match, every item is still inside the block. But every item then points at
  bytes that aren't its own.
- **A block reached twice.** The reader remembers every address that a descent visits.
- **A child at the wrong height.** A child is exactly one level below its parent, and no block is
  above level 7, the highest the format defines. So a descent always ends, whatever the addresses
  say, and doesn't depend on the list of visited blocks for that.
- **Keys out of order.** The keys of a tree must be sorted. Otherwise a search would silently miss
  items instead of failing.
- **A tree larger than you allow.** `Limits::max_walk_entries` caps what one walk visits.

Every block also has a checksum of itself. The reader computes it from the bytes that came off the
device, never from a value that it has parsed and written out again. This crate's types don't cover
every part of the format, so they can't always reproduce the bytes that another tool wrote. A
checksum based on them would report every filesystem from another tool as damaged.

A block also records its own logical address, the filesystem it belongs to, and the transaction
that wrote it. The reader checks all three against what it expected when it fetched the block. For
the transaction, that is the one recorded in the parent's pointer. As with `Misplaced`, a checksum
can't find a mistake here, because it covers the fields themselves.

In a mirrored block group, a tree block has a copy in each stripe. A strict read refuses the block
if its first copy fails those checks. A lenient read tries the next copy, and only fails if every
copy does. `scan` then reports the block and the copy that was used. File data in a mirrored block
group is read the same way. The checksum recorded for each sector decides which copy of it is good.

A lenient read keeps a record of every place where a strict read would have stopped. To see them,
call `passed_deviations` on the reader or on the volume beneath it.

### Unsupported filesystems

Some filesystems are entirely well formed, but this reader can't read them. It refuses each one
with an error that says what reading it would take, not just that a value was unexpected:

- **An `incompat` feature bit outside `SUPPORTED_INCOMPAT`.** The error gives the feature's name.
  If the format added the feature after this release, it gives the bit's position instead.
- **A checksum algorithm outside the four that the format defines.** The error gives its number.
  This reader can't compute that checksum, so checking against it would report every block of a
  healthy filesystem as damaged.
- **A filesystem that spans more than one device.** The image you have is then only a part of it.
- **A chunk profile whose stripes aren't copies.** The exception is `raid0` over one stripe.
- **A file whose bytes are in an encoding that this build can't decode.** The error gives the
  algorithm, and the Cargo feature that adds its decoder.

### Compressed extents

btrfs can store a file's bytes as DEFLATE, LZO1X, or Zstandard, if a mount or
`mkfs.btrfs --compress` asks for it. Each decoder is a Cargo feature: `zlib`, `lzo`, or `zstd`. If
your build is missing one, the format decides whether you lose a file or the whole filesystem:

- **A file.** If a file is stored with an algorithm that this build can't decode, that file is
  refused with `ReadError::UnsupportedCompression`, which gives the algorithm. You can still read
  every other file on the filesystem.
- **A filesystem.** If a filesystem has LZO or Zstandard in its `incompat` word, you can't open it
  at all without that decoder. The bit is the format's warning that a reader without the decoder
  will misread what follows. DEFLATE has no such bit, because every reader of this format has
  always understood it. A filesystem that uses it opens either way.

You don't need any decoder to verify a file. The checksums cover the bytes **on the volume**, so
`verify_data` checks a compressed extent without expanding it.

Each compressed record says how large it is when expanded, and that number comes from the image.
The format compresses at most 128 KiB at a time, so the reader refuses a record that claims more,
before it allocates a buffer.

A kernel compresses a whole sector for an inline record, so the reader makes room for a whole
sector when it expands the stream. The file is the first `ram_bytes` of the result. For a regular
extent, the stream only has to get to the end of the file, which is where `mkfs.btrfs --compress`
stops it. If a stream stops before a byte that the file reads, the reader refuses it.

### The filesystem view

`Reader` turns those items into files. When you open one, it reads the volume and then the root
tree. The root tree says how many subvolumes there are, and where each one's tree begins:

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

A `Node` has **both a subvolume and an inode number**, and you need the two together to identify an
inode. Every subvolume has an inode 256, for example. It is the subvolume's root directory, so it's
a different directory in each one.

btrfs stores every directory entry twice, and the reader uses each copy for what it's good at:

- A `DIR_ITEM` is keyed by the hash of the name. `lookup` goes straight to it.
- A `DIR_INDEX` is keyed by the entry's sequence number. `read_dir` lists entries in that order.

There are no `.` or `..` entries to filter out, because btrfs doesn't store them.

An entry can also point to a subvolume. Its location is then a `ROOT_ITEM` instead of an inode. If
the subvolume's backref names that entry, the entry is **where the subvolume is mounted**, and the
path continues in another tree. A walk follows these entries, so you get every name in the
filesystem, not just every name in one tree.

Any other entry that points to a subvolume is one that a snapshot keeps for a nested subvolume. It
reads as an empty directory, and its `Node::stub` is true.

The backref is therefore the only way to a subvolume's files. If it leads to no entry for the
subvolume, every entry for that subvolume reads as empty. Its files would be missing, and nothing
would say so. So the reader checks each subvolume when you open the filesystem. A strict open
refuses one that fails this check, and a lenient open enters the subvolume at the entry that names
it. The same check covers a subvolume whose tree has no root directory, which a lenient read shows
as empty.

The two copies of an entry must agree. A strict `read_dir` or walk refuses an entry that has only
one copy, or whose copies name two different things, with `ReadError::EntryCopies`. A strict
`lookup` refuses an entry in the same way if the directory doesn't list the same one. If a name has
no `DIR_ITEM`, `lookup` doesn't find it.

A lenient read records the disagreement and goes on. It lists what the `DIR_INDEX` says, and looks
up what the `DIR_ITEM` says. `scan` reports the disagreement with the name.

An entry also records the type of its file. A strict read refuses an entry whose type disagrees
with the inode. A lenient read uses the inode's type, and skips a name that leads to no inode at
all.

If a run of a file was never written, it reads back as zeros. The format records such a run in one
of two ways:

- With the `no-holes` feature, there is no extent record at all, so the reader has to notice the
  gap.
- Without it, there is a record whose extent address is zero. A run that no record covers is
  damage.

An inode also counts the bytes that its extents contain. With `no-holes`, that count is how a
missing record shows up. A strict read refuses a file whose records cover more or less than the
count, with `ReadError::ExtentBytes`. A lenient read records the difference and reads the run as
zeros, and `scan` reports it.

A preallocated extent reads back as zeros too. The volume has another file's deleted bytes there,
so the reader doesn't return them.

### Data checksums

btrfs has a checksum for each sector of every data extent, in a tree of its own. To check a file's
bytes against them, call `Reader::verify_data`. The algorithm is the one the filesystem was
formatted with: crc32c, xxhash64, SHA-256, or BLAKE2b. The reader computes all four, for metadata
and for data.

**No other family in this crate can make this check**. ext4 checksums its metadata but not its
data, and neither FAT nor exFAT checksums anything. If a file's bytes decay on the medium, the
trees above it are still well formed, and every check passes except this one.

`verify_data` skips four kinds of run:

- An inline record. Its bytes are in a leaf, and the leaf's own checksum covers them.
- A hole, which has nothing to check.
- A preallocated extent, which has nothing to check either.
- A run of a file whose inode has `NODATASUM`. No checksums are recorded for it at all.

If a run should have a checksum and none is recorded, that is an error, not a pass. Otherwise, the
check would say nothing about the one image where it matters most. The opposite is an error too: a
checksum recorded under a preallocated extent. It means that the run was written, so the zeros you
read aren't what the file contains.

### Scanning a whole filesystem

`Reader::scan` walks every tree, and reports what it finds instead of stopping. Use it to ask
whether anything is wrong with an image. Four of the things it reports are described here.

#### A live log tree

If a filesystem wasn't cleanly unmounted, its `log_root` isn't zero, and the committed trees are
out of date compared with the log. The btrfs reader never replays a log tree, so what you read is
the last committed transaction. The finding says so, after the sentence that every family uses for
a filesystem left mounted.

Its severity is conformance, which is where a strict open refuses. Every byte you read is
trustworthy, but the filesystem has writes that this reader doesn't return. The message says what
is *missing*, not which field had an unexpected value.

#### A tree block read through a later copy

If the first copy of a tree block fails its checks, a lenient read uses the next one. The finding
gives the block and the copy that was used. Its severity is integrity, because one copy of the
filesystem's own metadata is damaged.

#### An unknown item type

The scan skips an item type that this reader doesn't interpret. It reports each such type once,
with its name and a count. A used filesystem has thousands of these records, but only a handful of
types. A report with one line for each record would be too long to read.

#### A name recorded on only one side

A directory lists the inode that each entry points to, and the inode records the directory, the
place and the name. The scan reports an entry if its inode doesn't record it, and a record if no
entry matches it. It also reports an inode that records no name at all, unless the filesystem lists
the inode as being deleted. A file that was unlinked while open leaves an inode like that until the
last handle on it closes.

#### Addresses in findings

A btrfs finding has no byte offset. Every address it reports is logical, and you'd have to go
through the chunk map to find the byte. So don't read an address in a finding as an offset into the
image.

### Planning a layout

`ferrosys::btrfs::plan_layout` works out where every chunk of a btrfs goes. It is a pure function,
and you give it:

- The length of the volume
- The sector size and the node size
- How each kind of block group is replicated
- The feature words
- The checksum algorithm
- How much content the filesystem will get

It returns every chunk in ascending logical order, with the device offset of each copy. It also
returns which superblock locations the device has room for, and an upper bound on the metadata that
the whole filesystem uses.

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

#### Features with prerequisites

**The planner refuses a feature if you didn't ask for its prerequisites**. A tree of block groups,
for example, has two. The filesystem must also keep free space in a tree, and record holes by their
absence. If you don't ask for both, the error is `GeometryError::FeatureIncoherent`, which says
what is missing. The planner never quietly builds a layout without a feature that was asked for.

#### Space without chunks

**The first mebibyte has no chunk in it. If the metadata is replicated, neither does the span after
it.** The format requires the first, because a superblock is at 64 KiB. The second is unallocated
space. A driver allocates from it later, exactly as it does from the space past the last chunk. The
layout includes this span so that each chunk is at the same address as in a filesystem that the
format's own tooling makes.

### Writing one

`ferrosys::btrfs::format` turns a source tree and a plan into bytes. You get a complete btrfs:

- Ten trees, and one more for each subvolume. The ten are the chunk, device, extent, root,
  filesystem, checksum, UUID, free-space, block-group, and data-relocation trees. If your request
  clears `free-space-tree` or `block-group-tree`, that tree is left out.
- A checksum for every block.
- A record of every allocated block in the extent tree, with the tree that uses it.
- A checksum for every sector of file data, in the algorithm that the plan gives.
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

For an empty filesystem, use `TreeBuilder::new()` as the source, with no entries in it.

To choose the geometry, use `FormatOptions::plan`. The feature words have a method of their own.
The smallest volume depends on how the metadata is replicated. It is 109 MiB if metadata is kept
twice, which is the default, and 45 MiB if it is kept once:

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

`format_to` writes the same bytes to any `Write + Seek` destination, instead of collecting them. It
only writes the blocks that the filesystem uses, and reads nothing back, so a file destination
stays sparse. An empty btrfs is a few hundred kibibytes of metadata, whatever the volume's length.
So apart from the file data, a larger volume doesn't cost any more to format.

To size a filesystem to its source, use `FormatPlan::fit`. The result is never smaller than the
minimum for its profiles. Its `Slack` is room for file data. That is the space left in the data
chunks, plus the device space that no chunk uses, shared out between the data profile's copies.

Some things that a source can describe would fail `btrfs check`. The writer refuses these before it
opens the destination:

- A link target that is empty, contains a NUL, or is a sector or longer
- A name that contains a NUL
- An attribute name longer than 255 bytes
- A device number wider than its field
- More names sharing one hash than a single record can join

A link target of 4096 bytes or more is refused at any sector size, because it is longer than a path
can be.

**The writer uses one transaction, and never rewrites anything**. The filesystem is at
`btrfs::GENERATION` and stops there, so everything can be decided before the first byte is placed.
You can see this in the result in two ways, and both are by design. Every block group is filled
from its start, and left with a single run of free space. The leaves of every tree are packed full,
in key order.

### Subvolumes

A subvolume is a separate filesystem tree in the same address space. Every distribution that
defaults to btrfs expects a layout with subvolumes. You choose which directories of the source
become one, by path:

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

The root of a subvolume is still a directory. Your source declares it as one, and the request turns
it into the root of its own tree. A hard link can't span two subvolumes, and no btrfs has one that
does. If a source has one, the writer refuses it instead of writing a copy.

## Reading an APFS container

With the `apfs` feature, which isn't in the default build, `ferrosys::apfs` reads APFS. An APFS
partition has one container, and the container lists up to a hundred volumes. Each volume is a
separate filesystem, with its own tree of files and its own inode numbers, and none is inside
another. So there are two entry points:

- `Container` is the pool of blocks: the checkpoint that macOS mounts, its object map, and every
  volume it lists.
- `Reader` is one volume, read as files.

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

The reader verifies the checksum of every object it reads. It also checks three things against the
reference that led to the object. They are the object's type, the identifier it records as its own,
and the transaction that wrote it. The first key of a tree node is checked against the parent's key
for it.

The reader refuses these, and each error says what reading it would take:

- An incompatible feature that this crate doesn't read, such as a sealed volume or a Fusion
  container
- An encrypted volume, or one whose encryption is changing
- A pending revert
- Names keyed without a hash

A container keeps its last few checkpoints, and `Container` opens at the one that macOS mounts.
That is the newest one whose objects all verify: the space manager, the reaper, the free queues,
the object map and the volume superblocks. `Container::passed_over` lists each newer one and why it
isn't the live one, and a scan reports it. If every checkpoint leads to damage, the reader uses the
newest.

If a newer checkpoint was passed over for damage, it can be the state the container was left in.
The one that you read is then older. Files that were deleted can be back, and new ones can be
missing.
So a strict open refuses with `ReadError::CheckpointPassedOver`. A lenient one goes on, and has the
checkpoint among its `passed_deviations`, which makes `extract` print it and exit with 1. If a
write just didn't finish, the checkpoint before it is the newest state there is, and neither
happens.

The files of the newest state can still be readable, because no file is read through the space manager, the
reaper or a free queue. To read that state, open with `OpenOptions::checkpoint` and
`CheckpointChoice::Newest`, or use `Container::open_at`. `Container::not_loaded` then gives the
reason that macOS doesn't load it. A strict open refuses with `ReadError::CheckpointNotLoaded`, and a
lenient one has it among its `passed_deviations`.

A container also keeps earlier checkpoints, and `Container::checkpoints` lists each one whose
superblock is still there. For each, it gives the transaction, whether the checkpoint is whole, and
whether macOS mounts it. To read the container at one of them, use
`CheckpointChoice::Transaction` with its transaction. The volumes are then the ones that this
checkpoint lists, and every object is held to being no newer than it. An object that a later
transaction wrote over is refused with `ReadError::WrongObject`.

The transaction of the checkpoint that macOS mounts is the same read as
`CheckpointChoice::AsMounted`. Another one is a state that macOS doesn't mount. So a strict open
refuses it with `ReadError::CheckpointChosen`, and a lenient one has it among its
`passed_deviations`. `Container::chosen_over` then gives the transaction that macOS mounts. A
transaction that no whole checkpoint records is `ReadError::NoSuchCheckpoint`.

When you look up a path, each component finds the entry whose stored name is exactly the same. If
there is none, it finds the one whose name the volume treats as the same. Two names are the same if
their canonical decompositions are. On a volume whose names fold case, the decompositions are
case-folded first.

A file's content is the extents of its data stream. A hole is an extent at block zero, and reads as
zeros. If you read a window that no extent covers, the read is refused.

If macOS compressed a file, its content is after the compression header or in the resource fork
instead, and the reader gets it from there. The header is followed by just one chunk. A resource
fork has a chunk table, and then each 64 KiB chunk. A chunk is stored in one of two ways:

- As a zlib, LZVN, LZFSE or LZBITMAP stream, which needs that algorithm's feature
- As the content itself, after the marker byte `0xCC`, which every build reads

If your build can't decode a compression type, the reader refuses the file, and the error gives the
type's number. It doesn't fall back to the file's data stream, which is empty. If a feature adds
the decoder, the error says which one. The reader also refuses a chunk with an LZFSE block of a
kind that the decoder doesn't read. That error is `ReadError::UnsupportedChunk`.

A snapshot is a view of a volume. To list a volume's snapshots, call `snapshots`. If you open the
volume at one of them, it reads the way that snapshot keeps it:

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

`scan` checks whether a volume agrees with itself:

- It verifies every node of the volume's tree.
- It checks the counts in the volume's superblock against the records in the volume.
- It checks each directory's child count, each link count, each entry's type and hash, and each
  data stream's reference count.
- It reports a file that no name leads to.
- It reads every inode that has a name the way an ordinary read would, but doesn't decode the
  content. If a read would refuse an extent, an attribute, a chunk table, or a link target, that is
  a finding.

## Formatting an APFS container

`ferrosys::apfs::format` writes a container. The first volume is populated from your source, and
each other volume from the contents that its request gives. This is what you get:

- Two transactions, both kept. The first commits only the container. The second adds the volumes
  and everything in them, and frees what it replaces.
- A checksum for every object, and a copy of the newest checkpoint's superblock in block zero.
- For one empty volume, the same blocks that `newfs_apfs` writes to a file of that size and block
  size, on the profile's release. Only five things differ: the identifiers, the times, the program
  name, the counters and the newest mounted version. The first two are inputs.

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

A volume keeps every property that a source can describe. Those are owners, modes, four times to
the nanosecond, hard links, device nodes, pipes, sockets and extended attributes.

### Attributes and names

An attribute of up to 3,800 bytes is stored in its record, and a larger one in a stream of its own.
An attribute's name can be at most 127 bytes, the longest that `setxattr` sets on macOS
(`MAX_XATTR_NAME`). The writer refuses a longer name, because macOS would list it and then refuse
to read it. It also refuses an entry that has the same attribute twice.

Attributes of every namespace are stored as you give them. That includes `security.*` and the POSIX
ACLs of `system.posix_acl_*`, which macOS keeps but doesn't interpret.

A file's name must be one that macOS would create under the profile's Unicode version. It must be
UTF-8 with at most 255 UTF-16 code units, and that version must assign every code point in it. If a
directory would compare two names as the same, the writer refuses them, and the error gives both.

`NameKind::CaseFolding` is the default. It compares names with case folded, which is how a Mac
formats a volume unless told otherwise. `NameKind::CaseKeeping` keeps case, as `newfs_apfs -e`
does. Both compare names by their canonical decomposition, so two ways of writing one accented
letter are the same name in either.

### BSD flags and compressed files

An entry can have a `Darwin` part, with its BSD flags and the stored form of a compressed file. The
writer keeps this too. It writes the header and the resource fork as you give them, under the flags
that macOS gives a compressed file. A read then decodes them.

`UF_COMPRESSED` follows the stored form. The writer sets the flag if there is a form, and
clears it if there is none. If the form's header contradicts the file, you get
`ModelError::CompressedForm`, which contains the `CompressedFault`.

### Identifiers, releases and streaming

Identifiers are given out in a depth-first walk of the tree. In each directory, the entries are
taken in the order that its records sort. `hdiutil create -srcfolder` numbers a tree in the same
way on a volume of the same kind.

The release profile sets the two words of a volume superblock that differ between releases. It also
sets the Unicode version that names are checked against. The default is macOS 26.

`format_to` writes to a seekable destination instead. It only touches the blocks that the container
uses, and reads a file's bytes one window at a time. A 16 TiB container is then a sparse file, with
a few megabytes of writes plus whatever its volume contains.

If you ask for more than one volume, each further one takes the next places and identifiers. It
contains what `VolumeRequest::contents` gives it, or nothing.

### Volume groups and firmlinks

A `VolumeGroup` joins a System volume and a Data volume, the way macOS joins the two it boots from.
Each one records its role, and both record the Data volume's identifier as the group's. The System
volume numbers its files from `0x0FFF_FFFF_0000_0010` on, so none of its inodes has the same number
as one in the Data volume.

Joining a group doesn't move anything. Every object is where it would be in the same container
without the group. A root snapshot of the System volume includes the group, as it would if you took
it after the volume joined.

To give the System volume its firmlinks, pass a `Firmlinks` to `VolumeRequest::firmlinks`. A
firmlink is a directory that macOS joins to a path in the Data volume. Each listed directory that
is in the volume gets two things:

- The flag `FIRMLINK_FLAG` beside its own flags, as macOS 27 marks its own firmlinks
- The attribute `com.apple.fs.firmlink`, which contains its target and a NUL

The target can be at most `MAX_FIRMLINK_TARGET` bytes, not counting the NUL. If a line lists a
directory that isn't in the volume, it marks nothing. `FormatPlan::firmlinked` counts the
directories that were marked, so you can check.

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

### Sizing a container to its contents

To size a container to its contents, use `FormatPlan::fit`, as you would for ext. It also leaves
room in the container. It plans candidate sizes, and places the content of every volume into each
one. The size it returns is a whole number of blocks that everything fits in, and one block less
isn't enough.

The room is the space that macOS lets any user write, `ApfsLayout::writable_blocks`. It is the free
blocks that the newest space manager records, minus what macOS keeps free before a write. A change
is refused if fewer blocks are free than these three add up to:

- **What the change asks for.** A write of up to a mebibyte asks for the blocks of its data, and up
  to 172 more.
- **What its transaction already has.**
- **A margin.** For a process that isn't root, this is a hundredth of the blocks, counted twice.
  The first count is kept between 100 and 4,000, and the second between 25 and 4,096.

macOS also gives a growing file some room ahead of it. Once the file is large, that can be as much
as 4,095 blocks in one change, and the change asks for 256 more beside them. When macOS refused a
change, its transaction never held more than 143 blocks. The writable count leaves all of this out.
You can therefore fill the room in writes of up to a mebibyte, and none of them is refused.

The records of each file take room beside its data, about a block for every sixteen files. If you
don't want any room, use `Slack::None`. macOS mounts the container that it gives, but refuses a new
file in it.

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

## Opening an image of any family

`open` works out which family an image belongs to, and gives you that family's reader. The reader
is already open, over the same bytes at the same offset. The result is an enum of the families' own
readers instead of a common trait, because the readers aren't interchangeable. Three of them have
inodes, link counts, owners, modes, symbolic links, and extended attributes. The other two have
none of the six:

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

Every variant does share `FsTree`, which walks a directory, stats an entry, streams a file's bytes,
and resolves a link. So you don't need a `match` at all to extract an image. `ArchiveSink` and
`DirectorySink` are written once against `FsTree`, and work with whichever family the image is.

`FsTree` can also handle one request at a time, for a server that keeps a volume open:

- `find` resolves a path to its node, and follows symbolic links.
- `list` gives a directory's names in byte order, each with its kind and its node. It refuses the
  same names that a walk does.
- `usage` reports the filesystem's room, by the format's own account: the allocation unit, the
  total, and how many are free.

If a path doesn't exist, you get `TreeError::NotFound`.

```rust
# extern crate ferrosys;
use ferrosys::{FsTree, TreeError};

fn names_in<T: FsTree>(tree: &mut T, path: &[u8]) -> Result<Vec<Vec<u8>>, TreeError> {
    let dir = tree.find(path)?;
    Ok(tree.list(&dir.node)?.into_iter().map(|child| child.name).collect())
}
```

To read only part of a tree, use `choose` and `FsTree::keep_to`. `choose` finds each path, and
follows any symbolic link in it. It gives you the `TreePart` that the paths come to, and what each
path names. `keep_to` then holds every walk of the reader to that part, so a sink writes the part and
nothing else. A directory outside the part is not read, so damage there is not met:

```rust
# extern crate ferrosys;
use ferrosys::{Found, FsTree, TreeError, choose};

fn keep_to_these<T: FsTree>(tree: &mut T, paths: &[&str]) -> Result<Vec<Vec<u8>>, TreeError> {
    let chosen = choose(tree, paths)?;
    tree.keep_to(Some(chosen.part))?;
    // The paths that the tree does not have.
    let absent = chosen.paths.into_iter().filter(|p| matches!(p.found, Found::Absent { .. }));
    Ok(absent.map(|p| p.path).collect())
}
```

`open_with` takes the crate's own `OpenOptions`, which has the inputs that every family uses:

- The offset at which the filesystem begins, and its length
- How strictly it is read
- How much one read can allocate
- Which of the source's bytes aren't the medium's own

Some options belong to only one family, such as a checksum seed to verify against, or a code page
for reading short names. To set one, open that family's reader directly.

The ext, FAT, exFAT and APFS readers each have an `OpenOptions` of their own, with this value in
its `common` field. The btrfs reader takes this value as it is. An input that is added here is
therefore available for every family.

## Detecting the filesystem family

`detect` reads a source and tells you which `Filesystem` family it contains. Each variant is one
family, and has that family's own finer classification:

- `Filesystem::Ext` has the `Profile` that its feature words give.
- `Filesystem::Fat` has the `FatType` that its cluster count gives.
- `Filesystem::ExFat` has nothing more, because the format has just one revision, and every volume
  records it.

To detect a filesystem at an offset within the source, use `detect_with`. The filesystem can be in a
partition inside a whole-disk image, or in a region that a carver located:

```rust,ignore
# extern crate ferrosys;
use ferrosys::{DetectOptions, Filesystem, detect_with};
use ferrosys::ext::Profile;

let what = detect_with(disk, &DetectOptions::new().base(1 << 20))?;
assert!(matches!(what, Filesystem::Ext(Profile::Ext4)));
```

A build only detects the families that it compiles in. The enum is therefore `#[non_exhaustive]`,
and a `match` over it needs a wildcard arm. If nothing claims an image, you get
`DetectError::Unrecognized`. Its message gives the feature for each family that the build leaves
out.

### Partitioned disks

In every build, detection also looks for a partition table in the same region. A table that it can
read counts as a claim, beside the families' claims. If a table claims a whole disk and no family
does, you get `DetectError::Partitioned`, which contains the table that `partition::locate` reads.
To detect the filesystem in a partition, use the partition's `offset` and `len` as the `base` and
`len`:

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

A GPT or an MBR counts in logical blocks, and an image doesn't record their size. By default,
detection looks for a GPT under each size, and counts an MBR in 512-byte sectors. If you know the
size, set it with `DetectOptions::block_size`, as a `partition::LogicalBlock` of 512, 1024, 2048 or
4096 bytes. Both are then read in that block only, as they are on a device with that block. An
Apple partition map records its own block.

If you print a `Table`, you get what the error messages show: its scheme, its block, and each
partition's number and region. An `Anomaly` prints the way a `Finding` does, and
`AnomalyKind::as_str` gives its kind.

An anomaly's `partitions` are regions that come from another reading of the disk. Use them to get
to what the table doesn't list. One example is a partition that is only in a GPT's backup, and
another is one whose entry was marked unused but not cleared. Each has an `offset` and a `len`, as
a listed one does.

If a table and a family both claim one region, or two tables do, you get `DetectError::Ambiguous`,
which lists the tables beside the families. There is one exception. If a GPT has no MBR in front of
it, it gives way to a family that claims the region. This can happen when a filesystem is made over
a whole partitioned disk, which can leave the GPT's backup header in the last sector. The image is
then detected as its filesystem.

### Recognition rules

Every family is asked, so the result depends on what each one accepts as evidence. There are two
kinds of family.

The first kind writes a distinctive multi-byte magic at a fixed offset. Two magics like that don't
collide, so at most one of these families claims what one formatter wrote.

The second kind has a weak marker that can collide, or no marker. It is only recognized by checking
that a whole header is consistent with itself. FAT is one of these. Its only fixed marker is the
boot signature at the end of sector 0, which is on every bootable sector ever written. That
includes the master boot record of a disk whose partitions contain something else entirely. So a
FAT volume is recognized when its whole BIOS parameter block agrees with itself, and never by that
signature.

exFAT is the first kind, but it needs one more condition. Its magic, `EXFAT   `, is at offset 3 of
sector 0. In a FAT boot sector, that is exactly where eight bytes of arbitrary OEM text go. No FAT
driver reads those bytes, and a formatter can put anything there. A FAT volume can therefore have
exactly that magic, and with only the magic to go on, both families would claim it.

So an exFAT volume needs the magic **and** the 53 bytes at offset 11 that the format requires to be
zero. A FAT parameter block uses those bytes for its sector size, its cluster size, and its media
descriptor, and can't leave them empty. If either condition fails, exFAT doesn't claim the image.

In general, a family can be recognized by its magic if no other family could write that magic at
that offset. If the offset is shared, the condition is the magic, plus something that the format
requires and the colliding one can't satisfy.

### Detection and strictness

`detect` gives you one family, and refuses an image that two claim with `DetectError::Ambiguous`.
`detect_all` gives you every claim. Both only ask what an image *is*, not whether it is sound, and
they classify leniently. So an image is still detected if it has a quirk that a strict read would
refuse. To find out whether a filesystem is well formed, use `Reader` and `scan`.

Recognizing a filesystem and reading it are separate capabilities, and a build has both for every
family it compiles in. Whatever `detect` finds, `open` can give you a reader for it.
