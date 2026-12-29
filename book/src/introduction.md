# ferrosys

`ferrosys` builds and reads filesystem images. It works entirely in userspace, over ordinary
byte streams, in safe Rust (`#![forbid(unsafe_code)]`), and runs anywhere Rust runs. It has
five filesystem families, each behind a Cargo feature:

- ext2, ext3, and ext4, behind the `ext` feature
- FAT12, FAT16, and FAT32, behind the `fat` feature
- exFAT, behind the `exfat` feature
- btrfs, behind the `btrfs` feature
- APFS, behind the `apfs` feature

The default build includes the first four. To read and write APFS as well, turn on the `apfs`
feature.

Every reader returns an error for bad input and never panics, whatever you give it. Every writer
is byte-reproducible, and works out the whole layout before it writes a byte.

## Properties

- **A Rust library** that you link and call from your own program.
- **Rootless.** It treats the image as ordinary data and runs unprivileged.
- **Cross-platform.** It is pure Rust, so it builds and reads images on Linux, macOS, Windows,
  and the BSDs.
- **Deterministic.** The same inputs give the same bytes. The identifiers and times that other
  tools take from the machine are inputs you supply.
  [Deterministic output](./design/determinism.md) lists them for each family.
- **Resize-safe.** You can grow the ext images it writes, in place.
- **Not limited by memory.** `format_to` streams an image to a seekable destination, and only
  writes the blocks the filesystem uses. The reader goes through a file one window at a time.

## The ext family

You describe the contents, and the formatter writes an image of them. The reader does the
opposite. The description can have directories, files, symlinks, hard links, device, FIFO and
socket nodes, extended attributes, and POSIX ACLs. Each entry has its ownership, its mode, and
its access, change, and modification times.

The contents can come from three places:

- A builder that you call from your code
- A tar archive and its PAX metadata, with the `tar` feature
- A directory tree on your machine, with the `dir` feature

The image has real superblock and descriptor backups. It also has reserved descriptor blocks, so
it can grow in place without moving its descriptor table. You can say how large it might need to
grow. If you don't, the writer reserves as much as the groups have room for, up to a sixty-fourth
of the filesystem in each copy. [Resize-safe geometry](./design/resize-safe.md) explains what
that costs.

Every metadata object has a crc32c checksum (`metadata_csum`), so a checker can detect corruption
in the filesystem's own structures. The image also has a jbd2 journal (`has_journal`), sized to
fit the filesystem, so the kernel journals from the first mount. An orphan file (`orphan_file`)
records the inodes that are waiting to be deleted.

Files map their blocks with extent trees of any depth. A directory that outgrows one block
gets a hash index (`dir_index`). The filesystem UUID, the directory-hash seed, and the
timestamps are inputs, so names hash the same way whichever machine builds the image.

## The FAT family

With the `fat` feature, `ferrosys` writes and reads FAT12, FAT16, and FAT32 volumes. This is the
family to use for an EFI System Partition.

FAT has no field for a permission bit, an owner, or a link, so it can't keep as much of your tree
as ext can. The number of clusters decides whether a volume is
FAT12, FAT16 or FAT32, and nothing else does. Choose the geometry with that in mind.

Like the ext writer, the FAT writer is byte-reproducible.

## exFAT

With the `exfat` feature, `ferrosys` writes and reads exFAT volumes. exFAT is the interchange
format for large removable media, and the one that SDXC cards specify. Every current desktop
operating system can read it without extra software.

exFAT is not a kind of FAT, so it has its own feature. It has a different boot region, a
different directory entry format, and a different name encoding. It also has an allocation bitmap,
which FAT doesn't.

To make the output byte-reproducible, you only supply the volume serial number. An empty exFAT
volume doesn't record a time at all.

exFAT names aren't case-sensitive, and each *volume* has an up-case table that says which letters
match. The reader uses the volume's own table, so a lookup finds the same file that a driver
would.

## btrfs

With the `btrfs` feature, `ferrosys` writes and reads btrfs. It is the default root filesystem on
Fedora and openSUSE, and a common choice for image-based Linux systems.

Every address in a btrfs is logical, and one map translates all of them to places on the device.
ext, FAT, and exFAT have no such layer.

You can read a btrfs at two levels. The lower level gives you the on-disk structures:

- The superblock, and every copy of it on the device
- The chunk tree that maps a logical address onto the device
- Any of the filesystem's B-trees, searched by the key tuple

The upper level is the filesystem itself. Paths resolve across subvolume boundaries, and you get
a file's bytes however its extents are stored.

ferrosys verifies the checksum of every metadata block as it reads it. A btrfs also has
checksums of the file data, and `verify_data` checks a file against them. No other family here
has data checksums.

The writer turns a source tree into a complete btrfs:

- Ten trees, and one more for each subvolume
- A checksum for every block, and one for every sector of file data, in any of the four
  algorithms the format defines
- A record of every allocated block in the extent tree, with the tree that uses it
- Every superblock copy the device has room for

You choose which directories of the source become subvolumes. You also choose which subvolume you
get from a mount that doesn't ask for one. Everything is written in a single transaction.

The btrfs writer is byte-reproducible too, and needs five inputs for it. btrfs has a field for
everything that a tar archive or a directory can describe. Nothing is lost in either direction, and
its fidelity report is always empty. The one thing it refuses is a file with the BSD flags of a
Darwin filesystem. Only a tree read from an APFS volume has those. For more, see
[Reading a btrfs](./formatting.md#reading-a-btrfs) and
[Writing one](./formatting.md#writing-one).

## APFS

With the `apfs` feature, `ferrosys` reads and writes APFS. This is the format of every Mac, of the
disk images macOS makes, and of the drives a Mac formats.

An APFS partition has one container, which is a pool of blocks under a checkpoint. The container
has a list of volumes, and each volume is a separate filesystem. You read one volume at a time:
the one in the container's first slot, or another one that you name.

The reader uses the checkpoint that macOS mounts, which is the newest one whose objects all
verify. It says so if that isn't the newest one in the container. It lists every volume with its role and its
features. In a volume, it reads paths, extended attributes, hard links, and sparse files. If macOS
compressed a file with zlib, LZVN, LZFSE or LZBITMAP, you get the file's original content. The same
goes for a file stored whole behind a compression header.

The reader verifies every object's checksum. It also checks that each object has the identifier,
type, and transaction that the reference to it gives.

You can list a volume's snapshots, each with its transaction and its identifier. Open one to read
the volume as it was at that point.

Some containers can't be read. The reader refuses an encrypted volume, a sealed one, a Fusion
container, or a feature bit that it doesn't know. The error says which it was.

The writer makes a container with a source tree for each volume. It can join two of them as a
System and Data volume group. A volume has a field for everything a source tree can describe, so
the fidelity report is empty, as it is for btrfs.

The identifiers, the one instant the container records, and how each volume compares names are
all inputs. A container with one empty volume matches what `newfs_apfs` writes to a file on macOS
14, 15, 26 and 27, block for block. For an example, see
[Formatting an APFS container](./formatting.md#formatting-an-apfs-container).

## This guide

- [Installation](./installation.md) shows how to add the crate to a project.
- [Formatting and reading images](./formatting.md) walks through the API.
- [The command line](./cli.md) covers the `ferrosys` command.
- [Recovering files from a damaged image](./recovery.md) goes through a damaged disk step by step.
- Four short chapters explain what the crate guarantees: [Safe by
  construction](./design/safety.md), [Deterministic output](./design/determinism.md),
  [Rootless and cross-platform](./design/rootless.md), and [Resize-safe
  geometry](./design/resize-safe.md).
- The [API reference](./api-reference.md) documents every public item.
