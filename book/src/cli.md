# The `ferrosys` command line

The `ferrosys-cli` crate has one binary, `ferrosys`. Use it to work with filesystem images
without writing any Rust. It writes ext2, ext3, and ext4 filesystems, FAT12, FAT16, and FAT32
volumes, exFAT volumes, btrfs filesystems, and APFS containers. It can also report on them, read
their contents back out, and change the identity of an ext filesystem.

```console
$ ferrosys format  --size SIZE --uuid HEX --time SECS [options] OUT.img
$ ferrosys inspect [options] IMAGE
$ ferrosys extract [options] IMAGE --list | --to-tar FILE | --to-dir DIR | --cat PATH | ...
$ ferrosys detect  [options] IMAGE
$ ferrosys identity [options] IMAGE
```

This binary includes every family, APFS too, so `detect` and `inspect` can identify an image
from any of them. When you write an image, `format -t` says which one you want. The library is
different: its default build leaves APFS out, and a program that only wants one family turns the
library's defaults off.

Install it from the workspace, or [download the program](./installation.md#a-program-to-download) for
64-bit x86 Linux:

```console
$ cargo install --path crates/ferrosys-cli
```

If you have a damaged disk or image, start with [Recovering files from a damaged
image](./recovery.md). It says which command to run first.

## Reproducible images: identity and time

You supply everything that an image's bytes depend on, so two runs with the same inputs write
the same image, byte for byte. Reproducibility is the only mode the tool has, and it's always
on.

That means you must give every image an identity. You must also give a `--time` for every family
whose format records an instant. The tool never makes up either one. Each family has its own
identity option:

| Family | Identity |
| ------ | -------- |
| ext | `--uuid` |
| FAT | `--volume-id` |
| exFAT | `--volume-serial` |
| btrfs | `--fsid` |
| APFS | `--container-uuid`, and each volume's own in `--volume` |

Generate the identity with another tool, such as `uuidgen`. Pass the time explicitly, or set
`SOURCE_DATE_EPOCH`:

```console
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 rootfs.img
$ SOURCE_DATE_EPOCH=1700000000 ferrosys format --size 512M --uuid "$(uuidgen)" rootfs.img
```

The directory-hash seed defaults to the UUID's bytes, so it also comes from an identity you
supplied. Use `--hash-seed` to override it.

## Streams and exit codes

Each run writes **at most one artifact** to the standard output: a report, a listing, a tar stream,
or one file's bytes. Everything else goes to the standard error, including a format's summary,
warnings, and errors. So `ferrosys extract img --to-tar - | tar -t` never gets a summary line mixed
into its input, and `ferrosys inspect --json img > report.json` never has a warning in it.

The exit codes mirror `e2fsck`'s. The difference between 4 and 8 is whether the command could
form an opinion about a filesystem at all:

| Code | Meaning                                                              |
| ---- | -------------------------------------------------------------------- |
| `0`  | The command did what you asked, and any filesystem it read is sound. |
| `1`  | The command did what you asked, but something it read is in doubt. Only `extract` uses this code. |
| `4`  | The command read a filesystem, and it is bad. Or a run wrote or read an image that is not the one `--check-manifest` records. |
| `8`  | The command could not be carried out. The host got in the way, the bytes are not a filesystem, a cap stopped a read, or the request is beyond what this build or this family can do. |
| `16` | The command line could not be understood.                            |

`extract` exits with 1 if at least one of these is true, and the standard error says which:

- It read on past something that `--strict` refuses. That includes an APFS container read at another
  checkpoint than the one macOS mounts, and a journal left unreplayed with `--no-replay`. A btrfs
  read at an earlier generation than its newest is another.
- It opened an ext filesystem by a copy of the superblock.
- It used a byte that is in the `--bad-ranges` list.
- It couldn't look for one of the paths in the `--paths-from` list, because of damage on the way to
  it.
- It read deleted files that are not all there, or whose clusters are not all known to be free.
- It read the content of files that no path reaches, or of an inode that isn't in use.

## Threads, `--threads`

`format`, `inspect` and `extract` take `--threads N`, the most threads to work on at once. Without
it, they use as many as the system offers. The number never changes what is written or reported, and
a manifest doesn't record it.

The threads share the work of taking digests, so the option matters to these runs:

- A manifest. `format` digests the source's files on all of them. `extract` digests the image on one
  thread while it reads the tree on another, and gives each digest that `--digest` adds a thread too.
- A btrfs with `--checksum sha256` or `blake2b`. The checksums of file data are taken on all of them
  when `format` writes them, and when `inspect --data` or `extract` checks them.

One digest can't be shared between threads. A manifest therefore takes at least as long as one
SHA-256 of the whole image.

`extract` then reads the image file in two places at once. From a hard disk, that can be slower than
one read after the other. Use `--threads 1` for a large image on a hard disk.

## Read-only commands

`detect`, `inspect` and `extract` only open the image for reading, so they leave it as it was. If
an ext filesystem's journal needs replaying, they replay it in memory, while a mount would write
the result back. The tool also refuses to write a manifest or an archive over the image. The
exception is `--atomic`: with it, `--to-tar` can replace the image with the archive once the whole
image is read.

The tests check this for every option of the three commands. They cover each family, and volumes
that a kernel left as they would be after a crash. After each run, the image has the same bytes,
length and times as before.

The other two commands write. `format` writes the image it makes, and `identity` rewrites fields
of the image you give it.

## `format`

```console
$ ferrosys format --size 512M --uuid f0e17055-0000-4000-8000-000000000000 \
      --time 1700000000 --from-tar rootfs.tar rootfs.img
```

The image goes out through the library's streaming writer, which only touches the blocks that
the filesystem uses. The file stays sparse, and you can write a filesystem far larger than
memory.

### Contents: `--from-tar` and `--from-dir`

Fill the filesystem from a tar archive with `--from-tar FILE`, or from a directory with
`--from-dir DIR`. Without either, an ext filesystem only has `/lost+found`, and every other
family has an empty root. Giving both is a usage error, because the tool has no rules for
merging them.

#### `--from-tar`

`--from-tar FILE` reads an uncompressed tar archive. If you name a file, it stays on disk. Each
member is read as its file is placed, a mebibyte at a time, so peak memory doesn't grow with the
archive.

`--from-tar -` reads the standard input. The tool can't seek back over that, so it keeps the whole
archive in memory. A `FILE` that is a named pipe, a socket or a character device is read the same
way. In a shell, `<(command)` gives you one.

Reading a stream is the one case where a large archive needs the memory to match, and the one with
a size cap. A stream past four gibibytes is refused. For an archive that large, name it as a file,
which also uses less memory.

If the archive is compressed, the error says so instead of calling it malformed tar. Decompress
it first:

```console
$ gunzip -c rootfs.tar.gz | ferrosys format ... --from-tar - rootfs.img
```

#### `--from-dir`

`--from-dir DIR` walks a directory tree on this machine, and `DIR` itself becomes the filesystem
root. The walk records all of these:

- Modes and ownership
- All three times
- Symlinks and hard links
- Device, FIFO and socket nodes
- Extended attributes, with their POSIX ACLs

Each file is read as it is placed, a mebibyte at a time. So a file needs one mebibyte of memory,
however large it is.

The walk records Linux inode metadata and Linux extended attributes, so it only runs on Linux.
The same goes for `--volume-from-dir` and `extract --to-dir`. On another platform, the tool
refuses each of them by name and exits 8 without opening anything. Everything else works the
same on every platform: an empty filesystem, `--from-tar`, `inspect`, the rest of `extract`,
`detect`, and every geometry option.

#### A tree on a Mac

On a Mac, put the tree in an archive and give the archive with `--from-tar`:

```sh
tar --no-mac-metadata --no-xattrs -cf staging.tar -C staging/rootfs .
ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
      --from-tar staging.tar rootfs.img
```

The `tar` of macOS is bsdtar. For a file that has an extended attribute, it adds a member of its
own to the archive, named `._` and the file's name. It also records the attribute on the file's own
member. `--no-mac-metadata` leaves the added members out, and `--no-xattrs` leaves the attributes
out. `format` writes each member of an archive as the file it is, so the first option keeps what
bsdtar adds out of the image.

An archive made without the two options has each attribute under the name it has on the Mac, such
as `com.apple.quarantine`. A btrfs or APFS image stores it under that name. An ext image has no
namespace for it, and a FAT or exFAT image stores no attributes. Those builds stop unless you accept
the loss. [Fidelity and `--accept-loss` on ext](#fidelity-and---accept-loss-on-ext) shows what the
build says.

#### `--owner`

The walk records the uid and gid of the host files. If your build doesn't run as root, those are
your own user's. Use `--owner UID:GID` to replace them. A rootless build almost always wants
`--owner 0:0`:

```console
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir staging/rootfs --owner 0:0 rootfs.img
```

#### Root filesystems from a user namespace

A root filesystem provisioned in a user namespace has files with many owners, as a
distribution's root does. On the host, those owners are your own uid and your subordinate ids.
The root's uid 0 is your uid, and its uid 1000 is something like 100999. A walk from outside the
namespace records those host ids. `--owner 0:0` doesn't fix that, because it gives every file to
root, including the ones that belong to another user.

A walk that records such owners says so on the standard error, and goes on:

```text
ferrosys: rootfs: 2 entries belong to ids of your subordinate ranges, such as 100999:100999, and the image records those ids; a tree made in a user namespace reads this way from outside it, and a walk inside the namespace records the ids the tree means
```

It takes your ranges from `/etc/subuid` and `/etc/subgid`. With `--owner`, the walk records no host
id, so it prints no such line.

A walk from outside also stops at any file you can't read, says which file it was, and exits 8.
One example is a setuid program whose own mode keeps it private, such as Alpine's `/bin/bbsuid`.

Read the tree from inside the namespace to avoid both problems. If you provisioned the root with
`fcage`, from [ferroday-cage](https://github.com/gregordinary/ferroday-cage), it can archive the
root with the owners as the root itself sees them:

```sh
fcage --export-rootfs rootfs --export-to rootfs.tar
ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-tar rootfs.tar rootfs.img
```

That archive leaves out device nodes, FIFOs and sockets. If you need them, or if another tool
provisioned the root, run the walk in a namespace that maps the same ids. `unshare` from
util-linux makes one from your subordinate range:

```sh
unshare --map-root-user --map-auto \
      ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir rootfs rootfs.img
```

To check that the ids are the root's own, run `extract --list`, which shows the owner of every
entry.

### Automatic sizing: `--size auto` and `--slack`

With `--size auto`, you don't have to work out the size. The tool finds it from what goes in the
filesystem:

```console
$ ferrosys format --size auto --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

It plans candidate sizes and places the contents into each one. The size it picks is one that
formats, and one allocation unit less does not. Nothing is written during the search, so if it
can't find a size, the destination is untouched, as with any other planning failure. To see the
size without writing anything, add `--dry-run`.

This works for every family, and each has its own unit. The search goes a block at a time for an
ext filesystem or an APFS container. It goes a sector at a time for a FAT volume, an exFAT
volume or a btrfs. For those three, the cluster or the chunk is derived from the size.

A filesystem that just fits its contents has no room left. That's right for an image you will
only read, and useless for one you will write to. Use `--slack` to say how much must stay free:

```console
$ ferrosys format --size auto --slack 20% --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
$ ferrosys format --size auto --slack 64M --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

A percentage is a share of the finished filesystem. Each family measures it in the room it
leaves free:

- **ext**: blocks.
- **FAT and exFAT**: clusters.
- **btrfs**: room for file data, as `df` reports it. That's the space left in its data chunks,
  plus the device space that no chunk claims. The unclaimed space is divided between the data
  profile's copies.
- **APFS**: the blocks that macOS lets any user write.

So `--slack 20%` is what `df` reports as 80% used. On ext, the super-user reservation
(`--reserved-percent`) is counted separately over the same blocks. With `--slack 20%` and the 5%
default reservation, an unprivileged writer therefore sees 15% of the filesystem as free.

`--slack` only goes with `--size auto`. If you give an exact size there is no room to find, so
using `--slack` with it is a usage error.

On FAT, a percentage can leave the volume the same size when an amount in bytes would not. FAT32
needs 65525 clusters whatever is in it, so a small tree already gets a volume that's almost
entirely free. To get more free space than that minimum already gives, ask for an amount, such
as `--slack 200M`.

On a small image, the journal often decides the minimum size, not the contents. A journal takes
about 4 MiB whatever goes in the filesystem. To fit a boot partition to its contents, use
`--size auto -t ext2`.

### Destination file type

The destination must be a regular file. A format only writes the blocks that the filesystem
uses, and extends the file to its full size with a single byte at the end. Every byte it doesn't
write must already read as zero. A new regular file guarantees that, and a block device does
not. Formatting a device would leave its old contents mixed in with the new filesystem, so the
tool refuses.

### Replacing an image with `--force`

If something already exists at the destination, `format` refuses before it plans anything. This
protects you from a mistyped path that turns out to be another image. To replace the file that's
there, add `--force`:

```console
ferrosys format --force --size 512M --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

The replacement is a *new* file. Its mode comes from this process's umask. Any ownership, ACLs,
or extra hard links that the old file had do not survive. If the path is a symbolic link, the
link itself is replaced, and the file it leads to stays as it is. The new file is made in the
image's directory, so the run needs permission to write there.

### Failed and interrupted runs

If a run fails at any point, the destination path is left as it was. The tool first parses the
source, plans the geometry, and checks the inode model it builds. Then it writes the image to a
temporary file beside the destination. That file takes the destination's name last, once the
whole image is on the disk and the manifest and the `--json` receipt are written. A failed run
also removes the temporary file. While `--force` replaces an image, the disk holds both the old
one and the new one.

A run stopped by a signal also leaves the path as it was, but the temporary file stays beside
it. Its name is `.ferrosys-`, sixteen hexadecimal digits, and `.tmp`. No later run removes it,
because another run can be writing a file like it. Delete it yourself once no run is writing in
that directory.

An archive you name by path, or a tree the tool walks, is read while the image is being written.
If the destination is one of those files, it's only replaced after it has been read.

To see the geometry that a command would give, use `--dry-run`, which writes nothing. It ignores
whatever is already at the path, so you can't combine it with `--force`.

### Geometry options by family

A family's layout can depend on more than its size. If a family records such a choice in its own
superblock, as part of the filesystem's identity, the command line has an option for it:

- **ext**: `--block-size` and `--inode-size`.
- **btrfs**: `--sector-size`, `--node-size`, `--checksum`, and the two replication profiles.
- **APFS**: `--block-size`.

FAT and exFAT derive their cluster size, table count, reserved sectors, and root capacity from
the volume's size. They follow the rules that their reference formatters use. The command line
has no option to override them, but the library does. In Rust, you can pin a cluster size, a
sector size, an OEM name, a boot sector, or a FAT volume's disk geometry. To do that, build a
plan request directly and format through the crate. Either way, you get the same filesystem.

### Choosing a filesystem

Use `-t` (or `--type`) to say which filesystem to write: `ext2`, `ext3`, `ext4` (the default),
`fat12`, `fat16`, `fat32`, `exfat`, `btrfs`, or `apfs`. This picks the family as well as the
variant. Each family has its own identity and its own options. If you give an option that
belongs to another family, the tool doesn't ignore it. It refuses, and the error says which
option it was.

`exfat`, `btrfs` and `apfs` have no variants to choose between:

- `exfat` has one revision, and every volume records it.
- `btrfs` filesystems differ in their feature words and their geometry, and both are options.
- `apfs` containers differ in their block size, their release profile and their volumes, and
  each is an option.

For the ext family, `-t` starts from the whole feature set of that profile. The `-O` list and
the geometry options are applied on top, exactly as they are for `mke2fs -t`:

```console
$ ferrosys format --size 256M --uuid "$(uuidgen)" --time 1700000000 -t ext2 rootfs.img
$ ferrosys format --size 256M --uuid "$(uuidgen)" --time 1700000000 -t ext3 rootfs.img
```

An image is judged by the features it has, not by the profile it started from, so you can
combine the two freely. `-t ext2 -O has_journal` writes exactly what `-t ext3` does, which is a
journal over the ext2 baseline, and `ferrosys inspect` labels either one `ext3`. The order of
`-t` and `-O` on the line doesn't matter. The profile is always the base, and `-O` always
applies on top.

### Feature words

`-O` turns features on and off, using their on-disk names. It works from left to right, starting
from the profile you selected (ext4 unless `-t` says otherwise):

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 \
      -O ^has_journal,^orphan_file,^metadata_csum_seed,^metadata_csum small.img
```

That clears the journal and the checksums, and leaves the rest of the profile intact. `extent`,
`64bit`, `flex_bg`, `huge_file`, `dir_nlink`, and `extra_isize` are all still set. The result is
an ext4 image without a journal, and `ferrosys inspect` labels it `ext4`.

`-t ext2` is not a shorthand for a list of `^` words. It selects a different base. To get to
that base by clearing words, you would have to clear every ext4-layer word, including `extent`.
Instead, pick the profile you want, and apply `-O` on top of it.

Some combinations must never reach disk, and the tool refuses them by name. For example, you
can't drop `has_journal` and keep `orphan_file`, because the orphan file's entries are
journaled. That's why the command above clears both.

A feature word also promises something about the structures in the filesystem, so the contents
of your source matter too. Here are two examples that the tool refuses, with an error that gives
the reason and the path:

- **Dropping `ext_attr` when an entry in the source has extended attributes.** Add
  `--accept-loss extended-attributes` to build it anyway. That drops every attribute, and the
  summary counts the entries that lost one.
- **Dropping `large_file` when the source has a file of 2 GiB or more.** This is refused
  whatever you accept.

At the 4096-byte block size, `^large_file` is refused on its own, before any source is read. The
resize inode that a growable filesystem has is itself a file that large.

#### btrfs feature words

`-O` works for btrfs as well, with btrfs's own feature words. These are the ones that btrfs's
tooling takes and that `ferrosys inspect` prints, and they're different from ext's:

```console
$ ferrosys format --size 1G --fsid "$(uuidgen)" --time 1700000000 -t btrfs \
      -O ^block-group-tree old-kernel.img
```

A filesystem with `block-group-tree` needs a kernel of 6.1 or newer. To write an image for an
older one, clear that word, as this command does.

The grammar is the same in both families. A bare word sets a feature, `^` clears it, and `none`
starts from nothing. The list applies from left to right. No word belongs to both families, so a
word from the other one is refused, not quietly ignored.

The tool also refuses a feature that it doesn't write, and one whose prerequisites you didn't
ask for. In both cases the error names the feature. For example, `block-group-tree` depends on
`free-space-tree` and `no-holes`. If you clear either of those, clear `block-group-tree` in the
same list.

Six btrfs words follow from something else:

- `mixed-backref` and `skinny-metadata` describe the form that every record is written in. A
  list that leaves either one cleared is refused, so a list that begins with `none` has to
  include both.
- `metadata-uuid` is set by the option `--metadata-uuid`, and the word without the option is
  refused.
- `default-subvol` is set by the option `--default-subvol`, and the word without the option is
  refused.
- `free-space-tree-valid` is set wherever `free-space-tree` is.
- `big-metadata` is set on every filesystem, and a list that clears it changes nothing.

You can clear `extref` if each file in your tree has few names in one directory. The names of
one file in one directory go in one record, and `extref` is the record for the names that don't
fit there. If a tree needs that record and the list clears the word, the tool refuses.

### ext geometry and defaults

#### `--grow`

`--grow` sizes the reserved descriptor blocks, which let the filesystem grow online without
relocating its descriptor table:

- `--grow max` is the default. It reserves as much as the format allows within 1/64 of the
  filesystem for each copy.
- `--grow 4G` reserves exactly enough to grow to 4 GiB. Use a size like this if you know the
  target.
- `--grow none` reserves nothing.

The reserved blocks belong to the `resize_inode` feature. With `-O ^resize_inode` nothing is
reserved, and a run that also asks for `max` by name is refused.

A target is refused if the reservation can't reach it from the filesystem's size. The blocks
have descriptors for a fixed number of groups beyond the existing ones. At a 1024-byte block
that is 32 GiB of growth, or 64 GiB without `64bit`. `--size auto` picks a size for the
contents, and refuses a target like that just as an exact size does.

The reservation has a copy beside the superblock and beside each of its backups. Its cost is its
size times the number of copies. At a 4096-byte block, `max` costs:

- 1.6% of a filesystem of one group, which is 128 MiB or less
- 3.1% of a filesystem of two or three groups
- 2.0% at 1 GiB
- 0.8% at 4 GiB

[Resize-safe geometry](./design/resize-safe.md) has the table.

The cost is at most 1/32 of the filesystem. `max` keeps every group that `none` keeps. If the
last group is short, `max` only reserves what that group has room for beside its own metadata.

#### `--block-size` and `--inode-size`

Every other ext number is derived from these two sizes. A block is 1024, 2048, or 4096 bytes,
and 4096 by default. An inode is a power of two from 128 up to the block size, and 256 bytes by
default. The inode size also decides which times an image can store.

A 128-byte inode stores whole seconds from 1901 to 2038, and no creation time. A time outside
that range is refused. A creation time, or a fraction of a second, is refused until you accept
its loss with `--accept-loss birth-time` or `--accept-loss time-precision`.

Times on a host have fractions. To put a `--from-dir` tree in 128-byte inodes, there are two
options. `--accept-loss time-precision` keeps each time's own second, and `--fixed-time` writes
every time as one second.

#### `--journal`

`--journal N` sizes the journal in filesystem blocks. The default is `--journal auto`, which
sizes it from the filesystem. The journal is a real file and takes its size out of the free
space. On a sixteen-mebibyte filesystem, that's four mebibytes. To use that space for contents
instead, choose `-t ext2`, which writes no journal.

`N` is from 1024 to 10240000, the bounds that `mke2fs` documents. If the filesystem has no
journal, giving a size for one is refused.

#### `--errors`

`--errors` sets what a kernel does when it detects an error in the filesystem. `continue` notes
it and carries on, `remount-ro` remounts read-only, and `panic` stops the machine. It defaults
to `continue`, which is the kernel's own default.

#### `--fixed-time`

`--fixed-time` sets every inode's times to one instant, whatever the source recorded. Use it if
your contents come from a tree whose timestamps aren't reproducible. `--time` dates the
filesystem itself, and `--fixed-time` dates everything in it.

#### `--hash` and `--hash-signedness`

These two options decide how a directory's names are hashed for its index. The hash is
`half_md4` by default, and `tea` and `legacy` are the alternatives.

The signedness decides whether a name's bytes are read as signed or unsigned. It's unsigned by
default, which makes the hash independent of the host, because a `char` is signed on one
architecture and unsigned on another. A kernel that hashes one way can't read a directory that
was hashed the other way.

An image records which signedness it uses, and `inspect` prints it. If an image records neither,
`inspect` shows `unrecorded`. Its names were hashed the way the machine that wrote them read a
byte. Every read here therefore goes through a directory in that image entry by entry, and finds
each name in it.

#### `--label`

`--label` gives the filesystem a name of up to sixteen bytes. A longer label is refused, not
truncated, so the filesystem always has the exact name you asked for:

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 --label rootfs fs.img
```

#### `--inodes` and `--bytes-per-inode`

These options set how many inodes the filesystem has, instead of the count that the tool would
choose from its size. `--inodes 20000` gives the count directly. `--bytes-per-inode 16384` gives
a density, which is one inode for every so many bytes, and the count is derived from it. They
share one setting, so if you give both, the last one wins. A density is refused if it would need
more inodes in a group than the group's one-block bitmap can index. The tool doesn't quietly
reduce it.

The count you give is a target, not a minimum. It is spread across the groups. Each group's
share is rounded up to fill whole inode-table blocks, and then down to a multiple of eight. The
rounding down makes the group's inodes end on a byte boundary in the inode bitmap. `mke2fs`
derives the same `s_inodes_per_group` for the request.

If an inode-table block has room for a multiple of eight inodes, you get at least as many as you
asked for. If it has room for fewer than eight, the total can be a few inodes short. That
happens with a 1024-byte block at the default 256-byte inode, and with a 2048-byte block once
`--inode-size 512` halves how many fit. `ferrosys inspect` reports the count that the filesystem
really has.

#### `--reserved-percent`

`--reserved-percent` sets the share of blocks that are kept back for the super-user, from 0 to
50, with up to two decimal places. `--reserved-percent 1.5` reserves 1.5%, and the default is 5.
The count is exact, `floor(blocks × percent)` in integer arithmetic, so a filesystem's
reservation is reproducible to the block.

#### Fidelity and `--accept-loss` on ext

An ext filesystem can store most of what a source has. If something has no place in ext, the
build stops. Use `--accept-loss` to say what you're willing to lose.

The first case is an extended attribute outside ext's namespaces. ext stores an attribute's
namespace as an index, and the rest of the name as text. The namespaces with an index are
`user.`, `trusted.`, `security.` and `system.`. A tree walked on a Linux host only has those,
but a tar archive made on another system can have others. If `from-a-mac.tar` has one, the build
stops and says which entry and which attribute it is:

```text
ferrosys: entry /notes.txt carries the extended attribute com.apple.quarantine, which is
outside the namespaces ext stores (user., trusted., security., system.)
```

To build anyway, use `--accept-loss extended-attributes`. The build then drops each such
attribute and keeps every other attribute of the entry. The summary counts the entries that lost
one, in the same table that a FAT build prints:

```console
DIRECTION  PROPERTY             ENTRIES
dropped    extended-attributes  1
```

ext also keeps one name inside those namespaces for itself. `system.data` is where an inode
stores a small file's content. An attribute with that name is refused and dropped in the same
way, and so is every attribute if you build with `-O ^ext_attr`.

The other cases only come up with `--inode-size 128`. An inode that small has no room for the
birth time, or for the part of a time below a second. `--accept-loss birth-time` drops the birth
time. `--accept-loss time-precision` keeps the whole second of every time and drops the rest.

A build that lost nothing says `nothing dropped or synthesized`. ext can store the other
properties of a tar archive or a host tree, so accepting their loss changes nothing here.

Two things are refused whatever you accept, because no property covers them:

- A time outside the years that the inode's fields can store
- A set of attributes too long for an inode and one block

#### `--json`

`--json` prints the resulting geometry on the standard output:

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 --json fs.img
{"schema":4,"family":"ext","variant":"ext4","uuid":"f0e17055-...","volume_name":"",
 "created":1,"features":[...],...}
```

Every JSON document that this tool writes starts with the same `"schema"` field. It is the
version of the document's shape, which is a contract separate from the command's options. The
number goes up when a field is removed or changes its meaning. A new field can appear without
that, so your parser should ignore the fields that it doesn't know. A manifest has its own
`"schema"` number, with the same rule.

The receipt lists what the build lost under `fidelity`, as every family's does. It also has
`free_blocks` and `free_inodes`, read back from the filesystem that was just written. They show
the format's overhead, which you wouldn't see otherwise, and which is most of a small image. On
a `--dry-run` there's no filesystem to read them from, so both are `null` and `"written"` is
`false`.

#### `--manifest` and `--check-manifest`

The arguments, the source and the tool's version decide the image, byte for byte. Use
`--manifest FILE` to record those inputs and what came out of them. The manifest is written once
the image is written, one JSON object a line. If FILE is `-`, it goes to the standard output:

```console
ferrosys format -t fat32 --size 64M --volume-id 1A2B-3C4D --time 1700000000 \
    --from-tar tree.tar --manifest esp.manifest esp.img
```

`esp.manifest` then reads:

```text
{"schema":1,"ferrosys":"0.12.0"}
{"arguments":["-t","fat32","--size","64M","--volume-id","1A2B-3C4D","--time","1700000000",...]}
{"entry":{"path":"/etc","type":"directory","mode":493,"uid":0,"gid":0,...}}
{"entry":{"path":"/etc/hostname","type":"file",...,"size":4,"sha256":"9d8f48db...",...}}
{"image":{"bytes":67108864,"sha256":"05037a71..."}}
{"receipt":{"schema":4,"family":"fat","variant":"fat32",...}}
```

The first line gives the version of the manifest's shape, and the tool's version. `arguments`
lists the arguments that asked for the image, as you gave them. It leaves out the destination,
`--json`, `--force`, `--threads` and the two manifest options, because none of those changes the
image. If
the time came from `SOURCE_DATE_EPOCH`, an `environment` line records it.

Each entry of the source follows in path order, with its metadata and the SHA-256 of its
content. The fields of an entry have the same names as in `extract --list --json`. If an APFS
volume after the first has a tree, that tree is listed with its slot under `source`. A firmlink
list is recorded by its SHA-256. `image` is the image's length and SHA-256, and `receipt` is
what `--json` prints.

`--digest md5,sha1` adds either or both beside each SHA-256, as separate fields. Many records
identify a file by its MD5 or SHA-1, and these let you match one. It's possible to make two
files with the same MD5 or the same SHA-1, so the SHA-256 is what ties an image to its manifest.

The manifest must be a separate file. FILE can't be the image, an archive the run reads, a file
of a tree it walks, or the firmlink list. The tool refuses all of those, whichever name you use
for them. If another file already exists at FILE, it's refused just as one at the image's path
is, and `--force` replaces both. If FILE is a link, the file it leads to is replaced, and the
link stays.

The manifest is written before the image takes its name. If the run can't write the manifest, it
fails, and the file at the image's path is as it was. If the image can't take its name, the file
at FILE is as it was too.

To check a run against a manifest, use `--check-manifest FILE`. It opens FILE before anything
else, and refuses it if it doesn't start as a manifest does. It then writes the image as the
arguments say, and compares the manifest this run would write with FILE, line by line. So you
can keep a recipe and its manifest, and make the image again wherever you need it:

```console
ferrosys format ... --check-manifest esp.manifest esp.img
```

If `esp.img` is still there from an earlier run, add `--force` to replace it.

If `/etc/hostname` has changed in the tree, the run says so on the standard error:

```text
ferrosys: esp.manifest: the image and what it was made from are not what it records, in 4 lines
- {"entry":{"path":"/etc/hostname",...,"sha256":"9d8f48db...",...}}
- {"image":{"bytes":67108864,"sha256":"05037a71..."}}
+ {"entry":{"path":"/etc/hostname",...,"sha256":"175cc6f3...",...}}
+ {"image":{"bytes":67108864,"sha256":"76ef8af7..."}}
```

A line marked `-` is in FILE but not in this run's manifest, and one marked `+` is the other way
round. The run prints up to a mebibyte of them, and counts the rest. If any line differs, the
check has failed and the run exits 4. The image is written either way.

The first line is compared too, because another version of the tool can write another image. The
arguments are compared as given, so a path among them is compared as you typed it. Run the
recipe from the same directory.

A manifest doesn't record any checker's verdict, or any right to redistribute the image. Keep
those beside it yourself.

### Writing a FAT volume

An EFI System Partition has to be FAT, so that is the main use for this family:

```console
$ ferrosys format -t fat32 --size 512M --volume-id "$(od -An -N4 -tx1 /dev/urandom | tr -d ' ')" \
      --time 1700000000 --label ESP --owner 0:0 \
      --accept-loss change-time,time-precision --from-dir esp-staging esp.img
```

`--volume-id` is this family's identity. It is a 32-bit serial number, written as eight hex
digits. Use either the bare form or the dashed one that every tool prints (`1A2B-3C4D`). It is a
separate option from `--uuid`, because cutting four bytes from a UUID would silently give you a
value you didn't choose.

The number of clusters decides which of the three FAT types a volume is. A driver counts the
clusters and compares the count against two thresholds, whatever the volume says about its type. So
`-t` says which type the geometry has to come out as. If a size can't have enough clusters for
FAT32, `-t fat32` is refused. The tool won't write a FAT16 with a FAT32 label.

On the command line you always name the type. The library has two more choices. It can use whichever
type the geometry gives, and it can write a FAT32 volume with fewer clusters than the specification
sets as the minimum. Every mainstream driver reads a volume like that, but no specification approves
it. So you have to ask the library for it explicitly. The command line has no option for it.

`--label` follows this family's own rules: eleven ASCII characters, upper-cased. The field
contains bytes in an OEM code page, and the volume doesn't record which one. So a label can only
use characters that are the same in every code page. As on ext, a label that doesn't fit the
field is refused, not truncated. `--label ""` writes a volume with no label. A label that begins
with a space is refused, as `mkfs.fat` refuses one.

`--time` has limits too. A FAT directory entry can store 1980-01-01 through 2107-12-31, at a
two-second granularity. An instant outside that is refused, because the alternative is to write
a wrong date that looks plausible.

#### Fidelity and `--accept-loss` on FAT

A FAT directory entry has a name, one attribute byte, three coarse timestamps, a first cluster,
and a length. It has no field for any of these:

- An owner, a group, or permission bits
- A symbolic link
- A second name for a file
- A device number
- An extended attribute

So a build that would drop any of those **fails, and says which entry and which property**. Use
`--accept-loss` to list the ones that can go:

```console
$ ferrosys format -t fat32 --size 512M --volume-id 1A2B3C4D --time 1700000000 \
      --from-dir staging esp.img
ferrosys: /EFI: a FAT volume cannot carry the ownership of this entry
```

Refusing is the default because losing these silently is dangerous. If a root filesystem lost
its modes on the way to FAT without a word, that would be a security bug. A report after the
fact doesn't make it acceptable.

A property counts as lost when its *value* doesn't survive, not just because the format has no
field for it. When you read a FAT image, the owner and the mode are filled in from
`--assume-owner` and `--assume-modes`, which default to root and `0644`/`0755`. So a root-owned
tree with those usual modes goes in, comes back unchanged, and loses nothing by them. That way,
accepting a loss always means something.

A tree walked on a host always loses two things:

- `change-time`, because the format doesn't record a change time on anything. The build stops
  until you accept this one.
- `time-precision`, because the format stores a write time to two seconds, a creation time to ten
  milliseconds, and an access time to the day. This one is counted in the summary and stops
  nothing. Accepting it says that you expected the rounding.

So `--accept-loss change-time` is the realistic minimum for `--from-dir`. You list properties
one by one on purpose. If you accept losing permission bits, that must not mean you also accept
losing every symbolic link in the tree. `--accept-loss all` is the deliberate exception, and it
also covers any property that a later version adds.

Set `--assume-owner` and `--assume-modes` to whatever the extraction will use, so that the two
ends of a round trip agree about what survived. The summary ends with what the build did lose,
in the same words that `--accept-loss` takes:

```console
DIRECTION  PROPERTY             ENTRIES
dropped    time-precision       4
dropped    change-time          4
```

A build that lost nothing says `nothing dropped or synthesized` instead of printing an empty
table, so you never have to guess what silence means.

### Writing an exFAT volume

Use exFAT for a card or a stick that has to be read on another system. It's the format that SDXC
cards specify, and every current desktop operating system reads it as it ships:

```console
$ ferrosys format -t exfat --size 8G \
      --volume-serial "$(od -An -N4 -tx1 /dev/urandom | tr -d ' ')" \
      --label MEDIA --owner 0:0 \
      --accept-loss change-time,time-precision --from-dir card-staging card.img
```

`--volume-serial` is this family's identity. It is the `VolumeSerialNumber` that both boot
regions record, written as eight hex digits. Use either the bare form or the dashed one that
every tool prints. It has the same width as FAT's `--volume-id`, but it's a separate option,
because the two are fields of different formats and store separate values.

There is no `--time` for exFAT, and the tool refuses the option as it does any other that
belongs to another family. An exFAT volume doesn't record an instant of its own anywhere. Every
time on it belongs to an entry, and comes from the source that the entry came from.

`--label` has different rules here again. It takes up to eleven UTF-16 code units, which is
eleven *characters*, not eleven bytes, for anything outside ASCII. The label must be text. The
format stores it as code units, so there's no encoding to guess for bytes that are not text. As
everywhere else, a label that doesn't fit the field is refused, not truncated.

exFAT does two things that FAT can't:

- **It stores a name whole.** A name has up to 255 UTF-16 code units and keeps the case you gave
  it. No second, shortened name is derived beside it, so a listing shows exactly what went in.
- **It looks names up through the volume's own up-case table.** A path in any case finds the
  same entry that a driver reading the volume would find.

```console
$ ferrosys extract card.img --cat /DCIM/IMG_0001.JPG
$ ferrosys extract card.img --cat /dcim/img_0001.jpg   # the same file
```

`--size auto` sizes the volume to hold the contents. It uses the conventional cluster for the
size it picks, and that cluster grows at 7 MiB, past 256 MiB and past 32 GiB. If a tree of many
small files fits below one of those steps, it's fitted there. Past each of the first two steps,
a small file takes eight times the room, and past 32 GiB it takes four times.

#### Fidelity and `--accept-loss` on exFAT

The properties that FAT can't store, exFAT can't store either, for the same reason. An entry set has
a name, five attribute bits, three times, and two lengths. It has no field for an owner, a group, or
permission bits. It also has none for a symbolic link, a second name for a file, a device number, or
an extended attribute.

`--accept-loss`, `--assume-owner` and `--assume-modes` mean exactly what they mean for FAT. If a
build would lose something you haven't accepted, it fails and says which entry and which
property.

The difference is how much *time* survives, which can help you choose between the two families:

- exFAT records a creation time and a modification time to ten milliseconds, and an access time
  to two seconds. Each of the three has a UTC offset.
- FAT records a creation time to ten milliseconds, a write time to two seconds, and an access time
  to the day. It has no zone at all.

A volume this tool writes says that its times are UTC, so a reader doesn't have to guess the
time zone. A host tree still loses `time-precision`, because exFAT's access time has the same
two-second granularity as FAT's write time. But it loses far less of it than on FAT.
### Writing a btrfs filesystem

This is the family for a distribution root image. Fedora and openSUSE both default to btrfs, and
both lay out subvolumes rather than one flat tree. This example makes two subvolumes:

```console
$ ferrosys format -t btrfs --size 8G --fsid "$(uuidgen)" --time 1700000000 \
      --label fedora --owner 0:0 \
      --subvol "$(uuidgen):/@" --subvol "$(uuidgen):/@home" --default-subvol /@ \
      --from-dir root-staging root.img
```

`--fsid` is the filesystem's identity. It's the id that `blkid` reports, and the one you put in a
`UUID=` line in `/etc/fstab`. Give it as 32 hex digits, with or without the dashes. Like ext's
`--uuid`, it has an option of its own, because each one is a field of its own format.

**A btrfs records five identifiers**, and the other four have their own options too:

- `--metadata-uuid` is the id stamped on every tree block, if you want it to differ from the
  visible one. With the two separate, the visible id can change later without rewriting every
  block. The filesystem records that state as a feature bit.
- `--chunk-tree-uuid` is the chunk tree's id.
- `--device-uuid` is the device's id.
- `--subvolume-uuid` is the id of the top-level subvolume.

The last three default to zero, which is a valid value and one that's obviously unset. None of the
three is derived from another identifier. To reproduce a filesystem's bytes, you have to be able
to state all five, and you couldn't state a value that this tool had invented.

`--subvol [ro:]UUID:PATH` makes the source directory at `PATH` the root of its own subvolume.
Repeat it for each subvolume, and **give each one its own identifier**. The filesystem's UUID tree
uses them as keys, so two subvolumes with the same one would produce a tree with a repeated key.
The command line catches this and says which identifier is repeated, before the writer runs. Put
`ro:` in front to make a subvolume read-only. The identifier comes first and the path is
everything after it, so a path can contain a colon.

`--default-subvol PATH` sets the subvolume you get from a mount that doesn't ask for one. Without
it, that mount gets the top-level tree that every btrfs starts with, which is `subvolid=5`. That's
rarely what you want for a root image:

```console
# mount -o subvol=@ root.img /mnt        # what --default-subvol /@ makes the default
```

A subvolume root is still a directory. The source describes it as one, and `--subvol` only says
how to lay it out. The same staging tree therefore works unchanged for every family. A hard link
cannot span two subvolumes in any btrfs. If the source has one that does, the build is refused
rather than silently writing two files.

`--label` can be up to 255 bytes, and the bytes are used as they are. The superblock's label field
doesn't record an encoding, so every reader of the image sees exactly what you gave. As everywhere
else, a label that doesn't fit the field is refused rather than truncated.

Five options set the geometry. The first two are sizes, and each is a power of two from 4K to 64K,
or `auto`, the default:

- `--sector-size` is the smallest addressable unit of file data. `auto` gives 4096.
- `--node-size` is the size of a tree block. `auto` gives 16K, or the sector size if that is
  larger. It decides how much fits in a leaf, and so how large a file can be before it stops
  fitting inside the metadata.

`--metadata-profile` and `--data-profile` set how each kind of block group is replicated. `dup`
writes two copies on the one device, which protects the trees against a bad sector. `single`
writes one copy. Metadata defaults to `dup` and data to `single`, as the format's own tooling does
on one device.

`--checksum` sets the algorithm for every checksum on the volume, both of the metadata and of
every sector of file data. Choose `crc32c` (the default), `xxhash64`, `sha256`, or `blake2b`. A
kernel verifies each checksum as it reads. The checksums of file data take four bytes a sector
with `crc32c`, eight with `xxhash64`, and thirty-two with the other two. So a volume that has room
for a tree with `crc32c` can be too small for the same tree with `blake2b`. `--size auto` allows
for the algorithm you choose.

Unlike with ext, FAT and exFAT, **nothing in the source is lost**. btrfs has a field for every
property a source can describe:

- An owner and a group
- A full mode
- A link count
- A device number
- Four timestamps, each to the nanosecond
- As many names per object as you give it
- An extended attribute, as a record of its own

btrfs can store everything that an archive or a directory describes, so a build from either never
refuses a tree for that reason. This family doesn't accept `--accept-loss`. The format summary has
a line that says nothing was lost.

`--size auto` makes the filesystem large enough for the contents, but never smaller than the
minimum for its profiles.

The smallest possible btrfs is 109 MiB with the default pair of profiles, and 45 MiB with
`--metadata-profile single`. If you ask for less than the minimum that applies, the build is
refused, and the error gives the size you need.

#### Access times and byte-identical btrfs images

As with every family, the same inputs write the same bytes. If the input is a directory tree on
your machine, though, building from it can change it.

Building an image reads the tree's files. On a filesystem that records access times, reading a
file updates its access time. btrfs stores an access time to the nanosecond, as ext4 and APFS do,
so the change shows up in an image built from the tree. If you run two `--from-dir` builds of one
tree, one after the other, every entry's `atime` can differ by a millisecond. The tool didn't read
a clock. The tree itself changed between the builds.

If your images have to be byte-identical across runs, use a source that doesn't change when it's
read. There are three ways to get one:

- Build with `--from-tar`. The member times are in the archive.
- Mount the staging tree `noatime`.
- Stamp the tree's times before each build.

Every other input is already fixed. You give `--time` and the five identifiers yourself, and the
tool reads nothing else except the source.

### Writing an APFS container

APFS is the filesystem of every Mac, and of the RAM disk that an Apple kernel uses as its root. A
container is a pool of blocks that its volumes share. Each volume is a separate filesystem with
its own name and identifier:

```console
$ ferrosys format -t apfs --size auto --slack 8M --time 1700000000 \
      --container-uuid "$(uuidgen)" --volume "case-sensitive:$(uuidgen):ramdisk" \
      --owner 0:0 --from-dir root-staging ramdisk.img
```

`--container-uuid` is the container's identity, the identifier that its superblock records. It has
its own option, as each family's identity does, because it's a field of this format. Every volume
in the container also records its own identifier.

**Each `--volume [KIND:]UUID:NAME` describes one volume.** It sets the three things a volume has:
how it compares names, its identifier, and its name. Repeat it for more volumes, and each one
takes the next slot. The first volume gets the contents. Every other volume gets what
`--volume-from-dir` gives it, or has only its root directory.

Each volume needs its own identifier, different from the container's, and a command line that uses
one twice is refused. The name is UTF-8, up to 255 bytes. The identifier comes first and the name
is everything after it, so a name can contain a colon.

`KIND` is `case-insensitive` (the default, and what macOS formats) or `case-sensitive`. `inspect`
prints the same words for a volume. Both kinds compare names by their canonical decomposition, so
two ways of encoding the same accented letter are one name. If the volume compares two names in
the source as equal, the build is refused, and the error gives both. For a Linux tree that has
both `Makefile` and `makefile`, use a `case-sensitive` volume.

A container has one volume slot for every 512 MiB of its size, or part of 512 MiB. The number is
fixed when you format it. Two volumes therefore need a container larger than 512 MiB, and
`--size auto` picks one that is. The smallest container is 1,024 blocks, which is 4 MiB at the
default block size.

Three options set the rest of the format:

- `--block-size` is a power of two from 4096, the default, to 65536.
- `--profile` is the macOS release whose shape the container is written in: `macos14`, `macos15`,
  `macos26` (the default) or `macos27`. It decides which Unicode version names are checked
  against, and a code point that version leaves unassigned is refused. It also decides two words
  of each volume's superblock, and macOS 26's kernel mounts either shape.
- `--formatted-by` is the program that every volume records as having formatted it, up to 31
  bytes. It defaults to this tool's name and version.

`--root-snapshot UUID:NAME` gives the first volume a snapshot of itself, and the volume records it
as the one it roots from. The snapshot keeps the whole tree as it is written. The objects it adds
are laid out the way macOS lays them out for a snapshot that it takes. Apple's tools can list the
snapshot, mount it, and keep it as the volume changes. Its identifier must differ from the
container's and from every volume's, and its name is UTF-8, up to 255 bytes. `inspect` reports the
transaction a volume roots from, and lists the snapshot with the volume's others.

`--volume-from-dir SLOT:DIR` fills a later volume from a directory tree, as `--from-dir` fills the
first. `SLOT` counts from 0 in the order of your `--volume` options. It must be 1 or more here,
and you can use it once per volume. `--owner` applies to each tree.

`--volume-group SYSTEM:DATA` joins two volumes as a volume group, the System and Data volumes that
macOS boots from. Each volume records its role and the group's identifier, which is the Data
volume's own. The System volume numbers its files from a range of its own. `inspect` reports each
volume's group with its role.

`--firmlinks FILE` marks the System volume's firmlinks, the directories that macOS joins to a path
in the Data volume. Each line of `FILE` has a directory's absolute path, a tab, and the target's
path relative to the Data volume, and ends in a newline. A target is at most 1,023 bytes, the
longest path macOS resolves. If the System volume has the listed directory, that directory gets
the flag 0x800000 and the attribute `com.apple.fs.firmlink` with its target. The summary gives the
number of directories marked and the number of lines listed.

```console
$ ferrosys format -t apfs --size 1G --time 1700000000 --container-uuid "$(uuidgen)" \
    --volume "$(uuidgen):System" --volume "$(uuidgen):Data" \
    --root-snapshot "$(uuidgen):root" --volume-group 0:1 --firmlinks firmlinks.txt \
    --owner 0:0 --from-dir system-tree --volume-from-dir 1:data-tree boot.img
```

As with btrfs, **nothing in the source is lost**. A volume has a field for every property a source
can describe:

- Owners and modes
- Four times, to the nanosecond
- Hard links
- Device nodes, pipes and sockets
- Extended attributes

This family therefore doesn't accept `--accept-loss`, and the format summary has a line that says
nothing was lost.

`--size auto` searches for a size one block at a time. A container fitted with no slack has no
free blocks at all: macOS mounts it, but it can't take a new file. That's right for a volume that
will only be read, such as a root RAM disk.

If you want to write to the container on macOS, use `--slack` to say how much room you need. It
allows for the blocks that macOS keeps back. Before a change, macOS asks for the blocks it needs
and keeps a margin free besides those. If fewer blocks are free, it refuses the change.

The margin is a number of blocks, whatever their size. It is 100 blocks in a small container. From
10,000 blocks on, it is a hundredth of the container's blocks, up to 4,000. For a process that is
not root, it's a quarter more in a small container, and about twice as much in a large one.

macOS also reserves room ahead of a file that grows. Once the file is large, that can be as much
as 4,095 blocks in one change. If those blocks aren't free, the write that needs them fails.

`--slack` counts all of this, so writes don't fail within the room it leaves. In addition to that
room, it keeps at least 4,535 blocks, plus a mebibyte's worth of blocks. That is 4,791 blocks,
19 MiB, at 4 KiB, and 4,551 blocks, 284 MiB, at 64 KiB.

With `--slack 64M`, any user can write 64 MiB into the container on macOS 15, 26 and 27, in writes
of a mebibyte or less. Each file's records also take room beside its data, about a block for every
sixteen files. The format summary gives the container's `Free blocks` and its `Writable blocks`.
The writable blocks are the free blocks minus what macOS keeps.

### A small partition

A format's defaults suit a general-purpose filesystem. On a small one, two of them take more space
than they're worth: the growth headroom (`--grow`) and the journal. The journal is a real file and
uses its own size in free space, which is 4 MiB of a 16 MiB filesystem. If the partition won't
grow and doesn't need a journal, turn both off:

```console
$ ferrosys format --size 16M --uuid "$(uuidgen)" --time 1700000000 \
      -t ext2 --grow none --reserved-percent 0 boot.img
```

That leaves 3830 of the 16 MiB image's 4096 blocks free, so 93.5% of it is usable. With the
defaults, 2710 are free. If the partition will be mounted read-write and power loss is a real
risk, keep the journal (`-t ext3`). Drop it if the partition is written once and then only read,
as a boot partition usually is. The format summary reports what was reserved and what is left
free, so you can see what any combination costs by running one command.

## `inspect`

```console
$ ferrosys inspect rootfs.img
Filesystem family:          ext
Filesystem variant:         ext4
Filesystem size:            67108864
Allocation unit:            4096
Filesystem identifier:      f0e17055-0000-4000-8000-000000000000

Filesystem volume name:     <none>
Filesystem UUID:            f0e17055-0000-4000-8000-000000000000
Filesystem magic number:    0xEF53
Filesystem features:        has_journal ext_attr resize_inode dir_index orphan_file ...
Filesystem state:           clean
...
Inode count:                16384
Block count:                16384
...

no findings
```

Every report starts with the same five lines, whatever is in the image. They give the family, the
variant, the size of the filesystem, the unit it allocates in, and its identifier. The rest
depends on the family:

- An ext image describes itself in superblock fields.
- A FAT volume describes itself in its parameter block.
- An exFAT volume describes itself in its boot region.
- A btrfs describes itself in its superblock, its chunk map, and its trees.
- An APFS container describes itself in its superblock and each volume's.

If an ext filesystem was left needing recovery, the report shows what you'd see if you mounted it.
The journal is replayed in memory first. A `Journal recovery:` line gives the transactions and
blocks applied, or says that the journal was not replayed. The JSON report has the same
information under `journal_recovery`. `extract` replays the journal too, but `identity` refuses a
filesystem that needs recovery.

To leave the journal unapplied, pass `--no-replay` to `inspect` or `extract`. You then get each
block as it is in the image, which can be missing the filesystem's last writes. The record of the
shutdown becomes a conformance finding, so `--fail-on conformance` fails the image. The journal
itself is still checked, and `inspect` reports one that is missing or damaged. For an image of
another family, the option is refused, and the error says which family it is.

An ext filesystem keeps copies of its superblock. If the first superblock is lost, `inspect` and
`extract` can still read the filesystem: `--superblock N` opens it by the copy at byte N.
[A filesystem without its first superblock](#a-filesystem-without-its-first-superblock) says
where the copies are and what they record.

If a driver mounted a filesystem and didn't unmount it cleanly, the scan reports one finding, in
the same words for all five families:
`the filesystem was not cleanly unmounted, so its metadata may not describe its contents`. On
every family except btrfs, the finding is cosmetic, because the format is working as it should
when it records this. So a strict read of a card that was pulled out of a reader succeeds, and
`--fail-on conformance` passes it.

On btrfs, it's a conformance finding, one grade higher. The record there is a log tree, which has
the writes made durable since the last committed transaction. This tool reads the committed trees
and doesn't read the log. What it reads is therefore sound, but is missing the filesystem's last
writes. So `extract` reads such a filesystem leniently, says so, and exits 1. `extract --strict`
refuses it, and `--fail-on conformance` fails it.

The report also has a line for how the filesystem was left:

- FAT and exFAT print `Volume state`, btrfs prints `Filesystem state`, and APFS prints
  `Container state`. All four use the same words: `clean`, or `not cleanly unmounted`. FAT and
  exFAT also report a medium failure, if a driver met one and recorded it.
- ext prints `Filesystem state` in `dumpe2fs`'s words: `clean` or `not clean`, with ` with errors`
  added if a driver recorded errors.

On an ext filesystem with a journal, a driver records an unclean shutdown as `needs_recovery` in
the features, and leaves the state `clean`. If the filesystem has an orphan file, the driver also
leaves `orphan_present`, which is in the list of features.

The report also gives what the volume records about its own use, which differs by family:

- ext gives the times it was created, last mounted, last written and last checked. It gives the
  path it was last mounted on, its mount count, and the KiB written over its life. If a driver
  recorded errors, it gives their count, with the first and the last. Each of those has a time, an
  error name, an inode or block, and the line of the driver that reported it.
- btrfs gives the times each subvolume was created and last changed. If a subvolume came from
  elsewhere, it also gives the times it was sent and received.
- APFS gives, for each volume, the program that formatted it and up to eight that modified it,
  newest first. Each has its version, a time, and the last transaction it wrote. After those come
  the times the volume was last modified and last unmounted.

A volume doesn't always record a mount, a send, a receive or an unmount. If it doesn't, the table
has no row for it, and its time is `0` in the JSON report. The times an ext filesystem was
created, last written and last checked always have a row. If the filesystem stores one as `0`, it
prints as 1970-01-01T00:00:00Z.

If you only want to know what an image is, and whether it's sound, read the first five lines and
the findings:

```console
$ ferrosys inspect esp.img
Filesystem family:          fat
Filesystem variant:         fat32
Filesystem size:            67108864
Allocation unit:            512
Filesystem identifier:      1A2B-3C4D

Volume label:               ESP
Volume state:               clean
Volume serial number:       1A2B-3C4D
Type string:                FAT32
OEM name:                   ferrosys
Bytes per cluster:          512
Allocation tables:          2
Sectors per table:          1009
Clusters:                   129022
...

no findings
```

In a FAT report, `Type string` is what the volume says about its own type. The number of clusters
is what the variant in the first five lines comes from. No driver reads the string, because the
geometry is what decides the type. If the two disagree, the volume is read by its geometry, and
this report is the only place where you can see the disagreement.

An exFAT report starts with the same lines, and four of its fields aren't in any boot sector:

```console
$ ferrosys inspect card.img
Filesystem family:          exfat
Filesystem variant:         exfat
Filesystem size:            8589934592
Allocation unit:            32768
Filesystem identifier:      5E71-A10C

Volume label:               MEDIA
Volume state:               clean
Percent in use:             0%
Partition offset:           0
Bytes per sector:           512
Sectors per cluster:        64
Bytes per cluster:          32768
Allocation table at sector: 2048
Sectors per table:          2048
Cluster heap at sector:     4096
Total sectors:              16777216
Clusters:                   262080

Allocation bitmap at cluster: 2
Allocation bitmap bytes:    32760
Up-case table at cluster:   3
Up-case table bytes:        5836
Root directory at cluster:  4

no findings
```

Those four are the lines about the allocation bitmap and the up-case table. They say where each
one is, and how long it is. The format records them only in the root directory, as ordinary
directory entries. The report therefore gets them by reading that directory rather than the boot
sector.

`Volume state` comes from the two flags that a mounted driver writes. They're outside the boot
checksum so that a driver can change them.

A btrfs report starts with the same lines again, and then describes two layers, because the format
has two. The upper layer is a logical address space with the trees in it. The lower layer is a
chunk map that translates every address in that space to a place on the device. All the trees can
verify while the map is missing a range, and that isn't the same as both being sound. The report
therefore covers both:

```console
$ ferrosys inspect fedora-root.img
Filesystem family:          btrfs
Filesystem variant:         btrfs
Filesystem size:            8589934592
Allocation unit:            4096
Filesystem identifier:      1b4e28ba-2fa1-11d2-883f-0016d3cca427

Label:                      fedora
Filesystem state:           clean
Metadata identifier:        1b4e28ba-2fa1-11d2-883f-0016d3cca427
Generation:                 42
Bytes used:                 1735983104
Sector size:                4096
Tree block size:            16384
Checksum algorithm:         crc32c
Filesystem features:        free-space-tree free-space-tree-valid block-group-tree ...
Superblock copies:          present, present, outside the device

Mapped chunks:              5
Mapped bytes:               2214592512

ROOT_TREE at:               30523392 (level 0)
CHUNK_TREE at:              22036480 (level 0)
EXTENT_TREE at:             30507008 (level 1)
...

Subvolume <top-level>:      id 5, changed 2023-11-14T22:13:20Z
Subvolume root:             id 256, default, created 2023-11-14T22:13:20Z, changed ...
Subvolume home:             id 257, created 2023-11-14T22:13:20Z, changed ...

no findings
```

The last section, which only a btrfs report has, lists the subvolumes. A subvolume is a filesystem
tree inside the filesystem, with its own inode numbers. Use this section to see which ones are on
an image, and which is the default that you get from a mount without `subvol=`. The top-level tree
is a subvolume too, and the only one that no directory entry names.

`Filesystem features` is one list that covers the superblock's three feature words. It uses the
names that `format -O` accepts, so you can copy a feature from a report straight into a format
command. There's no need to translate from the all-capitals names in the format's own header.

A feature bit that isn't in this crate's own table gets a line of its own, with the word it's in
and its value. The table only prints that line when such a bit is set. The JSON report always has
the unknown bits, zero or not. An image with something this tool doesn't understand can therefore
never look like one that it does.

`Superblock copies` lists each copy rather than counting them, because you need to know which one
is damaged to do something about it. The format has three fixed locations for a copy, and writes
one at each location where the whole copy fits on the device. A filesystem smaller than 256 GiB
therefore has two, and two is the full number for it. One that ends before the second location,
just after 64 MiB, has one.

An APFS report describes a container rather than a filesystem, because that's what an APFS
partition has in it. It gives the container's own fields, then one block for each volume, then the
snapshots of the volume that the scan read. Choose that volume with `--volume`: by its name, by
the identifier that a report prints, or by its slot. To scan one of its snapshots instead, use
`--snapshot`:

```console
$ ferrosys inspect disk.img --volume Data
Filesystem family:          apfs
Filesystem variant:         apfs
Filesystem size:            2147483648
Allocation unit:            4096
Filesystem identifier:      c5941820-3bf0-46f0-a201-6d4d3d9349c1

Block count:                524288
Block size:                 4096
Transaction:                10
Container state:            clean
Block zero:                 block zero holds the live superblock
Compatible features:        0x0
Read-only compatible:       0x0
Incompatible features:      0x2
Volumes:                    2 of 4

Volume 0:                   Macintosh HD
  Role:                     system
  ...
  Read here:                no: unsupported volume features: a sealed volume (0x20)

Volume 1:                   Data
  Role:                     data
  Identifier:               6428f854-0626-447e-99a9-1230723961ac
  Names:                    case-insensitive
  Features:                 0x2, read-only compatible 0x0, incompatible 0x1
  Holds:                    2583 files, 39 directories, 7 symbolic links, 6 other
  Snapshots:                1
  Blocks allocated:         1636
  Formatted by:             newfs_apfs (2332.140.13), 2026-10-09T20:24:58Z, transaction 2
  ...
  Last modified:            2026-10-09T20:25:31Z
  Last unmounted:           2026-10-09T20:25:31Z
  Read here:                yes, and reported on

Snapshot before-upgrade:    transaction 8, taken 2026-10-09T20:25:20Z

no findings
```

Without `--volume`, the report reads the first volume that this tool can read. On a Mac's own
disk, the first slot has a sealed system volume. The tool skips it, and says so on the standard
error. `extract` chooses a volume the same way.

If a volume's superblock can't be read, the volume is listed as `<unreadable>`, with the reason.
You can still read the container's other volumes, and only choosing that one is refused. If you
don't choose a volume, and the search for one gets to an unreadable volume, it stops there rather
than skipping over the damage.

If a volume's superblock can be read but its object map can't, nothing in that volume can be read.
You then get a report of the container without it. The report lists every volume as above, and
says why that one is not read. Its findings are about what the container keeps for all of its
volumes. The run exits 4, because the volume you asked about did not open.

`--volume` and `--snapshot` are only for APFS, and are refused for an image of any other family.
None of the others has more than one filesystem in it. `--newest-checkpoint` is only for APFS too.
With it, the report is about the container's newest state, as
[Damaged APFS checkpoints](#damaged-apfs-checkpoints-and---newest-checkpoint) describes. If macOS
doesn't load that state, a `Checkpoint:` line says why.

`--checkpoint` is only for APFS as well. With it, the report is about the container at the
checkpoint you name, as
[An earlier APFS checkpoint](#an-earlier-apfs-checkpoint-and---checkpoint) describes. A
`Checkpoint:` line then names the one that macOS mounts.

`--generation` is only for btrfs. With it, the report is about the filesystem as an earlier
transaction left it, as [An earlier state of a btrfs](#an-earlier-state-of-a-btrfs-and---generation)
describes. A `Read at generation:` line then says which state that is.

An option for one family is refused for the others, rather than ignored. For example, `--groups`
reports the block-group descriptors of an ext filesystem. A FAT or exFAT volume has one flat
cluster heap instead, and a btrfs is divided by a chunk tree. Neither has groups to report. If the
report just left the section out, it would look as if the volume had no groups in it, which is a
different claim.

`--data` makes the scan of a btrfs read the file data too. An ordinary scan only reads metadata,
so it passes a file whose bytes changed while its metadata stayed sound. With `--data`, the scan
also reads every file. It checks each sector against the checksum that the filesystem recorded for
it, and expands each compressed extent. That reads the whole volume, so you have to ask for it.
The other families don't record checksums of file data, and refuse the option.

By default, `inspect` scans the whole image: every group descriptor, bitmap, inode, extent tree,
and directory block. It also recomputes each metadata checksum. The scan is how it can tell you
that an image is bad, and exit 4, rather than only describe it.

`--quick` reports only the superblock, and gives no verdict. You can't combine it with
`--fail-on`, which is a verdict on the scan that `--quick` skips. Together, they would make a CI
gate that looks as if it works, but exits 0 on a filesystem whose bytes are destroyed. The command
refuses the pair rather than ignoring one of them.

`--fail-on` sets how severe a finding has to be before the filesystem counts as bad. The default
is `integrity`: a filesystem is bad if its own bytes contradict each other, as when a checksum
doesn't match what it covers. It's also bad if the reader has to follow a structure and can't.

The next threshold down is `conformance`, and it means something different. It also faults a
filesystem that is *valid for its format but not the form this tool writes*. A filesystem that
`mke2fs` or `mkfs.fat` made is like that, but it isn't broken. Use `conformance` as an optional
check on this tool's own output. `inspect` doesn't apply it by default.

`--fail-on structural` only faults an image whose structures can't be followed at all.
`--fail-on never` reports every finding and exits 0 whatever the scan found. Use it when you want
the report but not the judgment.

The four severities mean the same thing for every family. The categories of finding don't. Each
family has its own, because a superblock and a boot sector are not the same subsystem under two
names.

If a read of the image file fails during the scan, the failure is the host's, not the
filesystem's. A disk can return an error, for example, or a network share can go away. Each one is
reported as a source failure, after the findings in the table and as `"source_failures"` in the
JSON report.

Source failures don't count towards the verdict. The scan didn't look at what the failed read
should have returned, so the run exits 8, whatever `--fail-on` says. `extract` exits 8 on the same
failure. It's different if the file *ends* early: the image has been cut short, and that is a
finding.

A filesystem with a feature that this build doesn't follow also exits 8. The scan reads it as well
as it can, and prints the report. It cannot give a verdict on a filesystem that it isn't certain
how to read. `e2fsck` also exits 8 on the same image.

A scan reads an image that it has no reason to trust, so there's a limit on what it collects. It
stops at ten thousand findings and says so, in the table, in the `"truncated"` field of the JSON
report, and as a SARIF notification. The image has at least the findings listed, and the rest of
it was not read, so the verdict says "at least *n* findings". Ten thousand is far more than a
filesystem needs to be called bad.

`"bad_ranges_unasked"` in the JSON report is for a program that uses the library, which can give a
reader a list of bad ranges. A scan by `inspect` has no such list, so the field is false.

`--groups` adds every block group's descriptor. It has a limit too, for the same reason. The group
count comes from the superblock, and a crafted one can claim up to four billion. The listing stops
at a million groups, and says how many of the claimed total it showed. It doesn't grow to a count
that no image behind it could hold. The JSON report says the same in `"groups_complete"`.

`--json` reports the same data as a JSON document, in the same shape as the table. It has a head
that means the same thing whatever is in the image, then a body named after the family:

```console
$ ferrosys inspect --json rootfs.img
{"schema":4,"family":"ext","variant":"ext4","size":67108864,"allocation_unit":4096,
 "identifier":"f0e17055-...","offset":0,"findings":{"schema":4,"clean":true,"count":0,
 "truncated":false,"bad_ranges_unasked":false,"findings":[],"source_failures":[]},
 "ext":{"superblock":{...},"features":{...},"journal_recovery":{...}}}
```

The head is six fields and the findings. The body under `"ext"` contains:

- The superblock, with its `clean` and `errors` state. Both are null if the filesystem was read by
  a copy of the superblock, and `superblock_copy` then says which copy.
- The feature names, split by word.
- The unknown feature bits, whether or not there are any. An image with a feature that the tool
  doesn't know can therefore never look like one that it understood.
- The journal recovery.
- Every group descriptor, with `--groups`.

A program that only reads the head never has to know what a block group is. One that wants ext4's
geometry reads the body. Each family's body has its own key after the same head: `"ext"`, `"fat"`,
`"exfat"`, `"btrfs"`, or `"apfs"`.

The table and the JSON differ in one way on purpose. The table leaves out a row that has nothing
to say, because a person reading a report wants to see what the image has. An image with no
journal gets no journal rows.

The JSON body has a fixed shape instead. Almost every key is there for every image of a family,
with the value the filesystem stores. A program can therefore read one without first checking that
this image has it. For that reason, the document has a field or two that the table doesn't print.
The exceptions are keys for something that only some images have, such as `superblock_copy` on ext,
and `volume_group` and `roots_from_transaction` on an APFS volume.

Every finding has its severity, the family that found it, that family's own word for the
subsystem, and the byte offset if there is one. It also has the family's own coordinates. Those
are `{"group":3,"inode":12,"block":40}` for an ext image, and whatever locates a finding in the
other formats.

`--sarif` reports the scan's findings as a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) log,
so a static-analysis or forensic pipeline can read them as it would any other tool's. It only
reports the findings, not the superblock description.

Each finding becomes one result. Its severity maps to a SARIF level: `structural` and `integrity`
are `error`, `conformance` is `warning`, and `cosmetic` is `note`. The result's `properties` have
the exact severity, with the family, the subsystem, the byte offset, and the coordinates. A rule
is named `family/subsystem`, so two formats that both call something a `directory` don't merge
into one rule.

`--sarif` reports scan findings, so it runs the scan and can't be combined with `--quick`. It
selects a different output format from `--json`:

```console
$ ferrosys inspect --sarif rootfs.img > findings.sarif
```

Use `--offset` to read a filesystem that begins partway into a larger file, such as a partition
inside a whole-disk image:

```console
$ ferrosys inspect --offset 1M disk.img
```

The JSON document gives that position back as `offset`, the same field that `detect --json` has.
If you scan a disk and then describe what you found, you can match the two documents by it.

`--length` says where the partition ends. Nothing past that end is read, so a filesystem that is
longer than its partition is reported as truncated. Without `--length`, the read continues into
the next partition, and what's there is taken as part of the filesystem:

```console
$ ferrosys inspect --offset 1M --length 16M disk.img
```

`detect`, `extract` and `identity` accept the same two options.

`--partition N` reads a partition by its number in the disk's partition table, which is the number
`detect` lists for it. The region read is the partition's own offset and length, so this option
replaces the other two, and is refused with either:

```console
ferrosys inspect --partition 2 disk.img
```

If the table doesn't list that number, the command refuses it, and the message lists the ones that
are there.

`--block-size N` is the size of the logical block that the disk's GPT or MBR counts in: 512, 1024,
2048 or 4096 bytes. An image doesn't record it. Without the option, `inspect` looks for a GPT at
each size, and reads an MBR in 512-byte sectors. An MBR written for a device with 4096-byte blocks
counts in those blocks, so read it with `--block-size 4096`:

```console
ferrosys inspect --block-size 4096 --partition 2 disk.img
```

An Apple partition map records its own block size, so it doesn't need the option. If only
`--block-size` finds a table, `detect`'s hint gives the option together with `--partition N`.

## `extract`

`extract` reads a filesystem's contents back out of an image. Each run gives you exactly one of
these:

- A tar archive, with `--to-tar`
- A directory tree on your machine, with `--to-dir`
- One file's bytes, with `--cat`
- What the filesystem records about one path, with `--stat`
- A listing, with `--list`
- Any of those three for an inode number, with `--cat-inode`, `--stat-inode` or `--list-inode`
- The names left in an ext filesystem that lost its inodes, with `--lost-names`
- A manifest of the image, with `--manifest`, or a check against one, with `--check-manifest`

Whichever you choose, and whatever the family, the run covers the whole filesystem and not just one
of its parts, unless you [choose paths](#chosen-paths---paths-from). This matters on a btrfs, which
can have subvolumes. A subvolume is a filesystem tree of its own, and its inode numbers start again
from the same value as the top-level tree's. Every mode goes into a subvolume the way it goes into a
directory.

So `/home/user/notes` finds the file whether or not `/home` is a subvolume, and a listing of the
image has everything in every subvolume once. Symbolic links are followed as well. On a tree where
`/bin` is a link into `/usr`, a path that continues through `/bin` finds the file it leads to.

A btrfs can also store a file's bytes compressed, if a mount was told to. Every distribution that
defaults to btrfs does this for at least some of the tree. This binary includes the three decoders
that the format defines, which are DEFLATE, LZO1X, and Zstandard. You get the file's own content
instead of an error.

A btrfs records a checksum for every sector of file data, and `extract` checks each sector that it
reads. The checksums cover the bytes as they are stored, so a compressed extent is checked before it
is expanded. If a sector's bytes have changed, the run still writes them as the volume has them. It
reports the sector on the standard error, and exits with 1. With `--strict`, it stops there.

An APFS container is read one volume at a time, because each volume is a filesystem of its own and
none is inside another. Choose one with `--volume`, by its name, by the identifier that a report
prints, or by its slot. Without the option, `extract` reads the first volume that this tool can
read, which is also how `inspect` chooses. To read the volume as one of its snapshots keeps it, add
`--snapshot`:

```console
$ ferrosys extract disk.img --volume Data --to-tar - | tar -tv
$ ferrosys extract disk.img --volume Data --snapshot before-upgrade --cat /notes.txt
```

If macOS compressed a file, you get its original content. This binary includes the zlib, LZVN, LZFSE
and LZBITMAP decoders that the file's chunks need. It also reads the chunks that macOS stores
uncompressed behind a marker. A file with any other compression type is refused, and the error gives
the type's number and the file.

### A tar archive

`--to-tar` writes the whole tree as a tar archive. Give it a file name, or `-` for the standard
output:

```console
$ ferrosys extract rootfs.img --to-tar rootfs.tar
$ ferrosys extract rootfs.img --to-tar - | tar -tv
```

GNU tar and bsdtar can both read the archive. Ownership, modes, symlinks, hard links, and device and
FIFO nodes are in the header. The header can't hold these, so they are in PAX records:

- Paths
- Ids
- Times, to the nanosecond, and negative for a file older than the epoch
- Extended attributes
- POSIX ACLs

The archive starts with a `./` member that describes the root directory. It leaves out an ext
filesystem's `/lost+found` if that is empty, because the format makes one for itself. If
`/lost+found` has anything in it, it is written with its contents, like any other directory.
`format --from-tar` reads the archive back in, so a filesystem survives a round trip through the
archive unchanged.

If a name isn't UTF-8, the archive has the name's bytes as they are. The member says so in a
`hdrcharset=BINARY` record, and a reader that converts names then leaves the bytes alone.

Some things don't fit in a tar archive:

- **Sockets.** A socket is the only kind of node that tar has no entry type for. If the image has
  one, the run fails with an error instead of writing an archive that is quietly missing it.
- **BSD flags.** A tar header has no field for the flags that a Darwin filesystem records, such as
  `UF_HIDDEN`. The archive is written without them, and the standard error counts the entries that
  had any, as `Not kept: bsd-flags`.
- **Device numbers past 16777215.** If the image has one, the run fails with an error instead of
  writing an archive that points to another device.

Every other device number goes into the header exactly. Numbers up to 2097151 fit in seven octal
digits. For a larger one, the field is filled with eight digits, the way bsdtar writes it and GNU
tar reads it. Eight digits are enough for a Mac's twenty-four-bit minor numbers.

Before anything is written, the run finds every entry that an archive can't hold, and every ACL that
doesn't decode. But a file whose content can't be read only shows up while the archive is being
written. By then, the file you named as the destination has been created and truncated. To protect
what was there, add `--atomic`:

```console
$ ferrosys extract rootfs.img --to-tar rootfs.tar --atomic
```

The archive is then written to a temporary file beside the destination, and renamed over it once the
walk is complete. If the walk fails, whatever was at that path is untouched.

`--atomic` only works with `--to-tar FILE`, the mode with a destination to rename into. Any other
mode refuses the option instead of ignoring it.

The run reads the image while it writes the archive. So without `--atomic`, it refuses a destination
that is the image itself, whatever name you give it by.

### A directory tree

`--to-dir` writes the tree into a directory on your machine. It is the reverse of
`format --from-dir`:

```console
$ ferrosys extract rootfs.img --to-dir unpacked
Names written:          1284
```

The run makes the destination if it isn't there. If it is, it must be empty, because the result is
meant to be what the filesystem has. A name that is already there would be an entry that the run
can't create. It would only find that out part-way through, with the tree half written.

The destination gets the mode, ownership, times, and extended attributes of the filesystem's root.
Everything in the filesystem appears beneath it, at the same path as inside the image. An ext
filesystem's `/lost+found` is left out if it is empty. `format --from-dir` can read the tree
straight back.

If the destination already had a POSIX ACL or a `user` attribute, the run removes it. A security
label belongs to the host, and stays.

The destination is closed to every other user until the tree is written, and it stays closed if the
run fails. Another process running as the same user can still put a tree of its own there. If you
run as root, so can the directory's owner. Extract into a directory that only the extracting user
controls.

The tree has everything that the archive has, set on the files themselves. That is modes, ownership,
symlinks, hard links, device and FIFO nodes, extended attributes, and POSIX ACLs. It also has
sockets, which an archive refuses. Access and modification times are set to the nanosecond, and
checked against what the destination keeps. No host lets a program set an inode's **change time** or
its **creation time**, so only those two are the time the tree was written.

#### Privileges and `--skip-privileged`

Five parts of a tree need privileges, or a host that permits them:

- A device node needs `CAP_MKNOD`.
- A recorded owner needs `CAP_CHOWN`. In a user namespace, the namespace also has to map the id.
- An extended attribute in the `security` or `trusted` namespace is for the host to write, and not
  for an ordinary process.
- An ACL can list a user or a group, and a file capability can list a root user. In a user
  namespace, either one is set only if the namespace maps the id.
- A hard link is refused by a destination filesystem that can't give a node a second name.

By default, an unprivileged run stops at the first of these and says what it was. That way, a tree
that is meant to be faithful is never quietly incomplete. A root filesystem that is missing
`/dev/null` boots differently, and a `ping` that lost its `security.capability` can't run
unprivileged.

If you want as much of the tree as you can get, add `--skip-privileged`. The standard error then
says what was left out:

```console
$ ferrosys extract rootfs.img --to-dir unpacked --skip-privileged
Names written:          1282
Ownership:              not applied — this process may not set another owner
Attribute not set:      security.capability
Not kept:               special-bits (12 entries)
Skipped:                /dev/console
Skipped:                /dev/null
```

An unprivileged extraction of a real root filesystem runs into the reserved attributes first. A
Debian tree has `security.capability` on the binaries with file capabilities, and a tree built under
SELinux has `security.selinux` on nearly every inode. Each attribute is listed once, however many
entries have it.

A file or a directory can be left without its ACL. Its group then gets no more than the ACL gave the
owning group, within the ACL's mask. `setfacl -b` leaves a mode the same way. A user or a group that
the ACL listed then has what the mode gives everyone.

A tree written without its owners is owned by the process that wrote it. A set-user-ID or
set-group-ID bit there would make a program run as that process. An image can also record the
extracting user as an owner, which any process can set, and the bits there do the same. So only the
superuser writes a file with those two bits, and only if the file's recorded owner was set. A
directory keeps its set-group-ID bit, because that doesn't run anything.

The superuser here means a process that sees itself as root. Root inside a user namespace, as
`unshare -r` makes it, can set every owner that the namespace maps. It therefore keeps both bits, as
GNU tar does there. Outside the namespace, such a program runs as the user that its owner is mapped
to. If you do not trust an image, extract it outside a namespace, or into a directory that other
users can't get to.

#### Destination limits and `--skip-unsupported`

The destination can refuse some of a tree, whatever privileges you have. Each limit is the
destination's own:

- **Long names.** A format that stores up to 255 UTF-16 units has names of up to 765 bytes of UTF-8.
  A Linux filesystem only allows 255 bytes.
- **Extended attributes.** Another operating system's attributes are in no namespace that this host
  knows, such as `com.apple.quarantine`. The kernel only keeps a `user` attribute on a regular file
  or a directory, and allows at most 64 KiB for one value. A destination also has limited room for a
  node's attributes, and a large value can be too big for it.
- **Device numbers.** Another operating system's device number can be wider than this host's. The
  run reads each device node back once it is made. If the host made it as another device, the run
  takes it out again.
- **Times.** Each destination has its own range and precision for times. The run reads every node's
  times back too, and refuses one that was stored as another time.
- **BSD flags.** No destination keeps the BSD flags that a Darwin filesystem records, so an entry
  that has any is refused.

By default, the first refusal stops the run, and the error says which entry it was.

To write everything that the destination can hold, add `--skip-unsupported`. The standard error then
says what is missing or different:

- An entry whose name is refused is left out. If it is a directory, so is everything under it. Each
  is listed as `Skipped:`.
- An attribute that the destination refuses isn't set. It is listed once, as `Attribute not set:`.
- BSD flags aren't set. The entries that had any are counted as `Not kept: bsd-flags`.
- A time that the destination stores as another one stays as the destination has it. The entry is
  listed as `Time not held:`.

A destination that can hold more leaves out less. `--to-tar` keeps every name and attribute that
either option leaves out.

#### Holes and directory modes

A file's contents are written as the filesystem reports them, and a hole reads as zeros. A sparse
file is therefore fully allocated in the destination. A tree that has one takes more space on your
machine than in the image.

A directory's mode is set once its contents are in place, so a directory that the image records as
read-only still gets them. If a directory is recorded *without owner-search permission*, its mode
waits until the whole run is done. To write a second name for a hard-linked file, the run goes
through the directories that lead to the first. It can't go through a directory that it can't
search. Setting such a mode early would make an ordinary user's extraction of an ordinary image fail
part-way.

#### Names in an untrusted image

The image is untrusted input, so the run doesn't treat a name in it as a path to resolve. It creates
every directory and then *opens* it. Everything beneath a directory is created through that open
handle, by a single-component name. A name that has a separator, a `..`, or a NUL is therefore
refused and never followed, and nothing is written outside the destination.

The reader refuses such a name too, when it resolves one. Both `--to-dir` and `--to-tar` are
therefore safe against it, and neither depends on the other's check. The run never walks a path
through the destination tree a second time, so nothing swapped into it during a run can redirect a
write. Symbolic links are written exactly as the image records them, absolute targets and all. This
is safe because the run never follows one.

`--atomic` is for an archive, because one rename can put a whole archive in place. A tree is written
one entry at a time, into an empty directory. If the run fails part-way, you have a partial tree, in
a directory that had nothing else in it.

### Strict and lenient reads

`extract` is the only command whose output is the image's contents. So what it does with a
filesystem that it doesn't fully understand matters more here than anywhere else. An image can have
a feature that this reader doesn't follow. A best-effort reading of it is possible, but the result
looks complete when it is not.

So `extract` always tries a strict read first. With `--strict`, a refusal by that read ends the run.
Without it, `extract` falls back to a lenient read, which is what lets you recover a damaged or
unfamiliar image at all. The standard error says which deviation the lenient read went past, and the
run exits with 1:

```console
$ ferrosys extract odd.img --to-dir unpacked
ferrosys: reading odd.img leniently: ext image refused: unsupported incompatible feature bits 0x00001000: the reader cannot be certain it interprets the on-disk format correctly
ferrosys: what it holds is interpreted best-effort; --strict refuses instead
Names written:          4
ferrosys: read past superblock (structural): unsupported incompatible feature(s) dirdata: the reader cannot be certain it interprets the on-disk format correctly
ferrosys: odd.img: read in full past what --strict refuses, so what was written may not be what the filesystem was given
```

The exit code tells you how the read went:

- **0**: everything the run read matched the format. The standard error can still list what the
  output leaves out, such as a skipped entry.
- **1**: the run finished, but what it read can differ from what the filesystem was given. [Streams
  and exit codes](#streams-and-exit-codes) lists the reasons. Every file that the read got to was
  written, except any listed as `Skipped:`.
- **4**: the run stopped at something wrong in the filesystem, or, with `--strict`, at a byte in the
  `--bad-ranges` list. What it wrote is incomplete. `--check-manifest` also exits with 4 if what the
  run read differs from the manifest.
- **8**: the run couldn't be carried out, and anything it wrote is incomplete. For example, the host
  refused something, a limit stopped the run, or this build doesn't follow a feature of the image.

#### Metadata checks before writing

Most of what a filesystem contains is only read as the tree is walked, and not when the image is
opened. That includes the names and times of a FAT or exFAT volume, and the trees of a btrfs past
its superblocks. So the strict read first goes through everything the mode will read, except file
content, and nothing is written meanwhile. For a tree, that is every entry's metadata, each link's
target and each file's length. For one file, it is the path.

If the strict read finds a deviation there, `extract` falls back before anything is written. It then
does the whole job leniently from the start, so an archive on the standard output comes from one
reading of the image.

If the lenient read is stopped too, you get the strict read's refusal. The verdict on the image is
then the same with `--strict` and without it. A path that the lenient read can't find is one such
case, because what hid the path is what the strict read refused. The only exception is a limit on
the run itself. The run then says which option raises it.

A run therefore reads the metadata it needs at least twice, and a file's content once. On a tree of
many small files, that is most of the work of a listing.

#### Damaged file content

A deviation inside a file's content only shows up when the content is read, which is while it is
being written out. Without `--strict`, the run goes on past it. It writes the file as the image has
it, writes the files after it too, and reports each file and each deviation. It lists the first 16
of either and counts the rest. Here is `extract rotted.img --to-tar rotted.tar`, which exits with 1:

```text
ferrosys: /srv/data.bin: read on past what --strict refuses
ferrosys: read past data (integrity) at tree 5 logical 13631488: FS_TREE: inode 260: the data at 13631488 does not match the checksum recorded for it
ferrosys: rotted.img: read in full past what --strict refuses, so what was written may not be what the filesystem was given
```

If the filesystem can't give some content at all, the run writes zeros for it, and the file keeps
its own length. An extent past the end of the image is one such case, and a compressed stream that
doesn't decode is another. The zeros stand only for blocks or sectors that the image doesn't give,
and never for any that it does.

If the run meets a deviation on the way to an entry, it reports that entry too. That is the entry
itself if the run was resolving a name, or the directory if it was listing one.

A directory of an ext filesystem can have a block that doesn't read, or one whose records break off.
The names past the damage are lost with it, and the run goes on to the rest of the tree. The
standard error then says that files can be missing from that directory:

```text
ferrosys: read past directory (structural) at inode 12 block 264: /srv: DirEntry: field rec_len has invalid value 0, so files may be missing from this directory
```

A btrfs or APFS filesystem keeps the records of its files in a tree, many to a block. If a block of
that tree doesn't read, and no other copy of it does, the run goes on without the block. It loses the
records that were in the block, and it names the files and directories that it can tell are
affected. Here is `extract worn.img --to-tar worn.tar`, which exits with 1:

```text
ferrosys: /srv/mail: read on past what --strict refuses
ferrosys: read past tree (integrity) at tree 5 logical 5259264: /srv/mail: tree block at 5259264: the checksum does not cover it; the records it held, of objects 258 to 260, are left out, so files may be missing from this directory
ferrosys: read past tree (integrity): /srv/mail/letter01.eml: tree block at 5259264: the checksum does not cover it; the inode the name leads to is in it, and the name is left out
ferrosys: read past tree (integrity): /srv/mail/letter02.eml: tree block at 5259264: the checksum does not cover it; the inode the name leads to is in it, and the name is left out
ferrosys: worn.img: read in full past what --strict refuses, so what was written may not be what the filesystem was given
```

What the run does depends on what the block held:

- **The inode of a file or a directory.** The run names it and leaves it out. A directory is left
  out with everything below it.
- **Names of a directory.** The run says that files can be missing from the directory. A btrfs keeps
  each name twice, so the run still gives a name if the other copy is in a block that reads.
- **Another record of a file,** such as where its content is. The run names the file, and writes
  zeros for content that it can't find.

`--paths-from`, `--cat` and `--stat` find the same files as a run over the whole tree. The run
stops, and exits with 4, if nothing leads to the root directory without the block. The top of the
tree is one such block, and the block with the root directory's inode is another.

A file can be left when its directory's inode or names were in the block. `--unreached` reads such
files by their own inodes, as [Unreached files](#on-btrfs-and-apfs) shows.

On APFS, a block of the volume's object map says where blocks of the tree are. If one of those
doesn't read, the run goes on without the tree blocks that it led to.

#### How the read went, in JSON

A `--list --json` or `--stat --json` document ends with three fields:

- `lenient` is whether `--strict` would have refused the run.
- `deviations` is how many deviations the read went on past.
- `more_deviations` is whether it met more than the hundred that a read keeps.

If the filesystem was read by a copy of its superblock, the document has a `superblock_copy` before
them, with the copy's `offset` and `group`.

With `--bad-ranges`, a run that read any listed byte adds `bad_bytes`, the number of them. A run
that read another copy in place of some adds `spared_bytes`, the number of those.

#### FAT code pages and `--charset`

A FAT volume doesn't record a code page, so a strict read refuses a short name that has a byte above
ASCII. A lenient read takes the name as the bytes it is. If you know which page the volume was
written in, give it with `--charset PAGE`: `cp437`, `cp850`, `cp852`, `cp865` or `cp866`. A strict
read then reads the name in that page.

#### FAT and exFAT times, `--clock-zone` and `--clock-error`

A FAT volume records the date and time that a clock showed, but not the clock's time zone.
`extract` reads such a time as UTC. An exFAT volume can record a zone beside each time, and one with
none is read as UTC too. If you know how the clock was set, there are two options for it:

- `--clock-zone ZONE` is the zone the clock was set to. It applies to every FAT time, and to an exFAT
  time with no zone. An exFAT time that has a zone keeps it.
- `--clock-error SECONDS` is how far the clock was ahead of the right time, or behind it if the
  number is negative. It applies to every time, including an exFAT time with a zone.

For example, this reads a card from a camera that was set to Paris time and ran 90 seconds fast:

```console
ferrosys extract card.img --clock-zone CET-1CEST,M3.5.0,M10.5.0/3 --clock-error 90 --list
```

Every form of `extract` that writes a time uses the corrected one: a listing, a body file, an
archive, a directory tree and a manifest. The other families record their times in UTC, so they
refuse both options.

`ZONE` is one of these:

- An offset from UTC, such as `+01:00` or `-03:30`. Use it for a zone with no summer time, or for a
  camera with a fixed offset.
- A POSIX `TZ` rule, such as `CET-1CEST,M3.5.0,M10.5.0/3`. It has the offset, and when summer time
  begins and ends. **The sign is the opposite of the first form's:** `CET-1` is one hour ahead of
  UTC.

The name of a place, such as `Europe/Paris`, is refused. On Linux, the last line of the place's file
under `/usr/share/zoneinfo` is its rule: `tail -n 1 /usr/share/zoneinfo/Europe/Paris`. That is the
rule of today, and `extract` applies it to every year. If the zone had another rule when the volume
was written, use that one.

Twice a year, the change to or from summer time leaves some times in doubt:

- **A time the clock showed twice.** When the clock is put back, it shows one hour twice. The time is
  read as the first of the two.
- **A time the clock never showed.** When the clock is put forward, it passes over an hour. The time
  is read as though the clock had not been put forward yet.

The standard error names each entry with such a time:

```text
ferrosys: /DCIM/IMG_0412.JPG: modification-time, birth-time in doubt: the clock was put back and showed it twice, and it is read as the first
```

`--stat` shows it on a `Doubtful:` line instead. In JSON and in a manifest, the entry has the times
under `doubtful_times`, each as `ambiguous` or `impossible`. A time in doubt doesn't change the exit
status, and `--strict` doesn't refuse it.

Two limits of the FAT format stay, whatever the clock was:

- An access time is a date with no time of day. It's read as the midnight that the day began with, by
  the clock. In UTC, that can be on the day before.
- A write time counts in steps of two seconds.

#### Journal replay and `--no-replay`

If an ext filesystem was left needing recovery, `extract` replays its journal in memory, so you get
what a mount would show. With `--no-replay`, it reads each block as the image has it. That read is
missing the writes in the journal, so a strict read refuses it, and a lenient one says so and exits
with 1. To find the files that those writes change, make a manifest of one read and check the other
against it:

```console
ferrosys extract --manifest replayed.manifest disk.img
ferrosys extract --no-replay --check-manifest replayed.manifest disk.img
```

#### Damaged APFS checkpoints and `--newest-checkpoint`

An APFS container keeps its last few states, each in a checkpoint. If the newest one leads to a
damaged object, macOS mounts the one before it, and so does `extract`. That state is older: new
files can be missing from it, and deleted ones can be back. The run says so and exits with 1, and a
strict read refuses.

The newest state can still have all its files. No file is read through the space manager, the reaper
or a free queue, so damage in one of those costs you nothing. To read the newest state anyway, use
`--newest-checkpoint`:

```console
ferrosys extract disk.img --newest-checkpoint --to-tar newest.tar
```

This run also exits with 1 and says why macOS doesn't load the checkpoint, and a strict read refuses
it. If the damage is in the object map, or in the superblock of the volume you want, the newest state
can't be read at all. Then the state before it, which you get without the option, is what's left. To
see which files differ between the two, make a manifest of one and check the other against it.

If a write didn't finish, its checkpoint isn't complete, and the option doesn't use it. It changes
nothing if macOS loads the newest checkpoint.

#### An earlier APFS checkpoint and `--checkpoint`

A container keeps more states than its newest. `inspect` lists each checkpoint that it still has
the superblock of, by the transaction that wrote it:

```text
Transaction:                412
Checkpoint at 9:            transaction 412, whole, the one macOS mounts
Checkpoint at 7:            transaction 411, whole
Checkpoint at 5:            transaction 410, whole
Checkpoint at 3:            transaction 409, not whole: a checkpoint-mapping block of it does not verify
```

To read the container as one of them left it, give that transaction:

```console
ferrosys extract disk.img --checkpoint 410 --to-tar earlier.tar
```

That state has the files that were deleted after it, and lacks the ones that were made after it. Its
volumes are the ones that it lists, and `--snapshot` names a snapshot that a volume had then. The run
says which state it read and exits with 1, and a strict read refuses it. The transaction of the
checkpoint that macOS mounts gives the same read as a run without the option.

APFS writes a changed object in a new block, and the old block is freed. A later transaction can
write over a freed block. So an earlier state reads only as far as its objects are still there. If
the run meets an object that was written again, the standard error says so. Below the top of a tree,
the run goes on without that object, as it does without a damaged one.

The checkpoint has to be whole. One that a write didn't finish is listed as not whole, and the
option refuses it. You can't give `--checkpoint` and `--newest-checkpoint` together.

#### An earlier state of a btrfs and `--generation`

A btrfs counts its transactions, and the count is its generation. Its superblock keeps the roots of
its last four transactions, and `inspect` lists them:

```text
Generation:                 12
Backup root 0:              generation 9, root tree at 30539776 (level 0), does not read
Backup root 1:              generation 10, root tree at 30474240 (level 0), does not read
Backup root 2:              generation 11, root tree at 30441472 (level 0), reads
Backup root 3:              generation 12, root tree at 30474240 (level 0), reads, the superblock's own
```

To read the filesystem as an earlier transaction left it, give that generation:

```console
ferrosys extract disk.img --generation 11 --to-tar earlier.tar
```

That state has the files that were deleted after it, and lacks the ones that were made after it. The
run says which state it read and exits with 1, and a strict read refuses it. The newest generation
by its number is the same read as a run without the option. Use an earlier one when the newest
doesn't read, for example when the top of its root tree is damaged.

A btrfs writes a changed block in a new place and then frees the old one. A later transaction can
write over a freed block. So an earlier state reads only as far as its blocks are still there. In
the listing, `reads` says that the top block of that state's root tree is. If a block lower down was
written over, the run goes on without it, as it does without a damaged one. The line on the standard
error then says that the block was written again.

The label and the features in a report are the superblock's, so they are the newest ones. The log of
the last writes belongs to the newest state too, and a run at an earlier state says nothing about
it.

### Chosen paths, `--paths-from`

To read part of an image, put the paths in a file, one on each line:

```text
/etc/ssh
/var/log/syslog
```

Then give the file with `--paths-from`:

```sh
ferrosys extract disk.img --paths-from wanted.txt --to-tar wanted.tar
```

`-` reads the list from the standard input. The option goes with `--list`, `--to-tar`, `--to-dir`,
`--manifest` and `--check-manifest`.

Each line is a path in the form that `--list` prints it: from the root, with any
[escapes](#a-listing). So you can cut paths out of a listing and give them back as they are. An empty
line is passed over. If a line is not a path, the run stops with exit 8 before it writes anything,
and names the line's number. There are no patterns.

What you get for each path:

- **A directory** brings everything below it.
- **Every path** brings the directories above it, with the mode, ownership, times and attributes that
  the filesystem records for them.
- **A path through a symbolic link** brings the link, and the file at the place where it really is.
  If `/bin` is a link to `usr/bin`, then `/bin/sh` gives you `/bin` and `/usr/bin/sh`. A path that
  ends at a link brings what the link leads to as well.
- **One name of a file with several** is written as a file, even if the name that comes first in the
  image was not chosen.

On a family that compares names without case, a path finds its file in any case, as `--cat` does. The
file is written under the name that the image has.

Only the directories on the way to a path are read. If another part of the image is damaged, that
changes neither the output nor the exit status, even with `--strict`.

The standard error names a path that didn't give you what is at that path:

- **The image does not have it.** The run goes on, and the exit status is what it would be without
  that path. If the directory it would be in was read past damage, the message says that the damage
  could have lost it.
- **It ends at a link that leads to nothing.** You get the link.
- **It can't be looked for,** because something it goes through does not read. The run goes on and
  exits 1. With `--strict` it stops there, with exit 4.

A manifest records the list by its length and SHA-256. It also has a line for each path that leads
somewhere else, or nowhere:

```text
{"arguments":["--paths-from","wanted.txt"]}
{"paths_from":{"bytes":57,"sha256":"2f77668a..."}}
{"chosen":{"path":"/bin/sh","at":[{"path":"/usr/bin/sh"}],"links":[{"path":"/bin"}]}}
{"chosen":{"path":"/etc/shadow-","absent":true}}
```

`--list --json` has the same objects in an array named `chosen`, at the end of the document. The
array is there whenever the option is given, and is empty if every path was simply there.

With `--deleted`, the paths are the ones that `--deleted --list` prints. If several entries were
found at one path, you get all of them. To get one, use the path it is written at, with `~` and its
slot after the name. The entries you didn't choose are not reported, and don't change the exit
status.

### Bad ranges and unreadable sectors

If an imager can't read a sector, it writes something in its place, often zeros, and nothing in the
image says where. The same goes for a disk that was partly written over. If you have a list of those
places, give it to `extract` with `--bad-ranges FILE`. The run then reports each file that has
content from a listed byte:

```console
ferrosys extract disk.img --bad-ranges disk.bad --to-tar disk.tar
```

The list is text, with one range on each line: `OFFSET LENGTH WHY`. Both numbers are decimal and
count bytes. `OFFSET` counts from the start of the image file, whatever `--offset` or `--partition`
says. `WHY` is one word of your own, which the run gives back with the file. A line that begins with
`#` is a comment:

```text
# second pass
1049600 512 failed
1056768 512 failed
1057280 512 not-tried
```

The standard error lists the file and the parts of it that came from listed bytes, which are in
doubt. It also says how much of the list was read. The run exits with 1:

```text
ferrosys: /srv/data.bin: read from bad ranges: 512 bytes at 1024 (failed), 512 bytes at 8192 (failed), 512 bytes at 8704 (not-tried)
ferrosys: disk.bad lists 3 ranges: 1536 of the bytes listed were read
```

The offsets there count from the start of the file. These rules decide what is reported:

- **The bytes written are the image's own.** The list changes what a run says, and not a byte of
  what it writes.
- **A compressed part is in doubt as a whole.** One listed byte of a compressed run puts everything
  it expands to in doubt.
- **A part that two files share is reported for both.** A listed byte past a file's end isn't
  reported for any file.
- **Another copy is read if there is one.** If a btrfs mirrors its data, the run reads the copy that
  isn't in the list. On a FAT volume, it reads the second allocation table. No file is reported
  then, and the last line says how many bytes were read that way.
- **`--strict` refuses** at the first listed byte that the run would use, and exits with 4.

In every family, the run checks the content of files against the list. `--to-tar`, `--to-dir`,
`--cat` and `--manifest` read content, and so does `--list --bodyfile --digest md5`. Any other
listing doesn't, so it reports no file for its content. If you need a record to keep, write a
manifest. The standard error lists only the first thousand files, with up to four parts of each. The
manifest has the parts of every file.

In every family, the run also checks the records that a file is found by. If it relies on a listed
one, it prints a line that says which, and exits with 1. It prints every such line, up to ten
thousand of them, because only this run knows your list. A listing does this too:

```text
ferrosys: read past directory (integrity) at inode 13 block 264: /srv: the directory's block is read from the 512 bytes at 1081344 of the image, which are listed as bad: failed, so files may be missing from this directory
```

What a listed record puts in doubt depends on the family and on what the record is.

#### Bad ranges on ext

- **A directory, by its inode, its map or one of its blocks.** Files that were in it can be missing
  from what you get, and the line says so.
- **A file's inode.** All of the file is in doubt, whichever bytes of the inode are listed.
- **A block of a file's map.** The part of the file that it maps is in doubt. This includes a
  pointer in an ext2 or ext3 map that reads as zero, where the file seems to have a hole.
- **A block of attributes, or a symbolic link's target.** The line gives the inode it belongs to.
- **The superblock, a group's descriptor, or the journal's log.** Everything found through it is in
  doubt, and one line covers all of it.

If the journal replaces a block, the run checks the place in the log where the block's copy is. If
you open the filesystem with `--superblock`, the run takes a group's descriptor from a copy that
isn't in the list, if there is one.

#### Bad ranges on FAT

- **A directory, by its storage, its own entry or its chain.** Files that were in it can be missing
  from what you get, and the line says so. A directory ends at its first unused slot, so nothing
  listed after that slot is reported.
- **An unused slot in the list** doesn't end the directory, because the zeros that an imager leaves
  look like one. The run reads on to the first unused slot outside the list, so you get the files
  whose entries are past the blank sector. A file that lost only part of its long name there is
  given by its short name. If the directory really did end in the blank sector, a name after it can
  be one left from before.
- **A file's directory entry.** It has the file's length and first cluster, so all of the file is in
  doubt. The entry is in the storage of its directory, so the directory is reported as well.
- **An entry of the allocation table.** If the volume keeps the table twice, the run reads a listed
  entry from the second one, if the entry is outside the list there. Nothing is in doubt then. If
  the entry is listed in both, or the volume keeps only one table, the file whose chain goes through
  it is in doubt. The doubt runs from the cluster that the entry gives to the end of the file. With
  `--deleted`, it is in doubt whether a deleted file's clusters are free, and the line says so.
- **The boot sector.** Everything is found through it, and one line covers all of it.

The second table is only as good as the first if a driver kept both. If they differ outside the
list, a run that reads the second reports the first difference and exits with 1. `--strict` refuses:

```text
ferrosys: read past allocation table (integrity) at cluster 23: file allocation table 1 holds 0x0 for cluster 23 where table 0 holds 0x18, and table 1 is read where bad ranges take in table 0, so what is read by it may be out of date
```

#### Bad ranges on exFAT

An exFAT volume has the same records as a FAT one, with these differences:

- **A file's directory entry** is several slots. The first two have its length, its first cluster
  and its times, and a listed one puts the file in doubt. The slots after them have its name, and
  for a listed one of those, only the directory is reported. If a file lost any of them to a blank
  sector, you do not get the file.
- **An entry of the allocation table** puts nothing in doubt for a file that its directory entry
  says is stored in one run. The run only reads the table for the root directory, and for a file or
  directory in more than one run.
- **The up-case table** says which names differ only by case. The run depends on it if you give a
  path in another case than the volume's, or a path that isn't found.
- **The allocation bitmap** says whether the clusters of a deleted file are free, in place of the
  table.

#### Bad ranges on btrfs

A btrfs filesystem keeps its records as items of its trees, many to a block:

- **A directory, by its inode or an entry of it.** Files that were in it can be missing from what
  you get, and the line says so. Each entry is kept twice, and the run checks the one that it reads.
- **A file's inode.** All of the file is in doubt.
- **A record of where a run of a file is.** The file is in doubt from where the run begins to the
  next record. A short file's own bytes are in such a record, and are reported as content.
- **The record of a file's checksums, an extended attribute, or a symbolic link's target.** The line
  says which, and gives no part of a file.
- **The start of a tree block,** which says what the block has and where. Records of the tree can be
  missing, and one line covers all of them.
- **The superblock, or a record of the root tree or the chunk tree.** Everything found through it is
  in doubt, and one line covers all of it.

If a block has a blank sector in it, it doesn't match its checksum, and none of it is read. The
listed bytes are then reported beside the checksum, and any part of a file that needed the block is
in doubt.

Metadata is kept twice by default. If one copy is in the list, the run reads the other and gives no
warning, but the last line counts those bytes. It reads the superblock from another copy in the same
way.

#### Bad ranges on APFS

An APFS container keeps its records in trees as well, each kept once:

- **A directory, by its inode or an entry of it.** Files that were in it can be missing from what
  you get, and the line says so.
- **A file's inode.** All of the file is in doubt.
- **The compression header of a file stored compressed.** It says how long the content is and where
  it is kept, so all of the file is in doubt.
- **A record of where a run of a file is.** The part of the file in that run is in doubt.
- **An extended attribute, or a symbolic link's target.** The line says which, and gives no part of
  a file.
- **The start of a tree block, or a record of an object map,** which says where a tree block is.
  Records of the tree can be missing, and one line covers all of them.
- **The volume's superblock, the space manager, or block zero's superblock.** Everything is found
  through them, and one line covers all of it.
- **The checkpoint descriptor area.** The container's newest state is found there. If a block of it
  is in the list, a newer state than the one you got can be missing, and the line says so.

A tree block with a blank sector in it is treated as in a btrfs. If a checkpoint's superblock is
blank, the run reads the checkpoint before it. It does the same if an object that the newest
checkpoint needs doesn't verify. It then prints a line that names both, and exits with 1. If you want
the newest one anyway, use
[`--newest-checkpoint`](#damaged-apfs-checkpoints-and---newest-checkpoint).

### A filesystem without its first superblock

An ext filesystem is opened by the superblock at byte 1024. If that is overwritten, `detect` doesn't
recognize the image as a filesystem. But the filesystem has copies of the superblock further in, and
`detect` gives the offset of each one it finds. Use `--superblock N` to open the filesystem by the
copy at byte N:

```console
ferrosys extract --superblock 134217728 damaged.img --to-tar rescued.tar
```

The standard error says which copy it was:

```text
ferrosys: damaged.img: read by the superblock copy at byte 134217728, in block group 1, and not by the filesystem's first superblock
```

N counts from the start of the filesystem. With `--partition` or `--offset`, that is where the
partition or the offset begins. The first copy is where the second block group begins:

| Block size | First copy  | Next copy    |
| ---------- | ----------- | ------------ |
| 1024       | `8389632`   | `25166848`   |
| 2048       | `33554432`  | `100663296`  |
| 4096       | `134217728` | `402653184`  |

These are the places in the usual layout, which has as many blocks in a group as a block has bits. A
filesystem smaller than one group has no copy. If there is no copy at byte N, the error says what is
there instead, and the run exits with 8.

With this option, the image is read as ext, whatever is at its start. Compare the identifier that
`inspect` prints with the one you expect. A disk that was formatted twice can have copies from both
filesystems, and each copy opens the filesystem it belongs to.

A read by a copy takes each part from a different place:

- **The files** come from their own inodes and blocks. They are as current as they were when the
  first superblock was lost.
- **The journal** says whether it has writes to replay, because a copy doesn't record that. If the
  journal doesn't read, `--strict` refuses the filesystem.
- **A group's descriptor** comes from the first table if it matches its checksum there. Otherwise it
  comes from a copy, which says where the group's inodes are.
- **Each inode** is checked against its checksum. An ext3 filesystem doesn't record any, so damage
  in one of its inodes can go unseen.

A copy is written when the filesystem is made or resized, and the kernel leaves it alone after that.
So the `inspect` report has a line for `Counts and times as of:`, with `when the copy was written`
if the counts are that old. For the same reason, it gives the state as not recorded. If the journal
had the first superblock, the counts are the journal's, and the line says so.

The run exits with 1, with `--strict` or without it, because it didn't read the first superblock.
`--strict` still refuses everything else that it would. `inspect` reports the read by a copy as a
conformance finding, and whatever is wrong with the first superblock as another.

### Unreached files

`--unreached` reads the files that no path leads to, in place of the filesystem's own tree. It
reads ext, btrfs and APFS. A FAT or exFAT directory entry is a file's whole record, so a file there
is lost with its name.

On an ext filesystem, a directory has names, and each name leads to an inode that has the file's
record. If a directory is overwritten, the names are lost, but the files are left:

```console
ferrosys extract damaged.img --unreached --list
```

```text
drwxr-xr-x   3   1000   1000       4096 2026-12-23T18:07:13Z /#12 (unreached; was in the root)
-rw-r--r--   1   1000   1000       7311 2026-12-23T18:07:13Z /#12/notes.txt
drwxr-xr-x   2   1000   1000       4096 2026-12-23T18:07:13Z /#12/photos
-rw-r--r--   1   1000   1000     482113 2026-12-23T18:07:13Z /#12/photos/barn.jpg
-rw-r--r--   1   1000   1000        912 2026-12-23T18:07:13Z /#31 (unreached)
```

An inode that nothing names is in this tree's root, as `#` and its number. `e2fsck` uses the same
names in `/lost+found`. A directory that is left still has the names of what is in it, so the files
below it keep their names. Its `..` still points to the directory it was in, and the listing gives
that directory's inode number.

The other forms read the same tree. Give `--cat` and `--stat` a path as the listing shows it.
`--to-tar`, `--to-dir` and `--manifest` take the whole tree. Keep what they write apart from the
files that still have a path, which you get from a run without the option. If the start of the
filesystem is lost, add `--superblock N`.

The run decides what to believe like this:

- **An inode is in use** if its group's bitmap says so and the bitmap matches its checksum.
  Otherwise, the inode's own record decides. If the bitmap disagrees or can't be trusted, the row
  adds `the bitmap marks it free` or `the bitmap does not hold`.
- **An inode's record is valid** if it matches its checksum. Without checksums, every field must
  have a value that an inode in use can have.
- **A name counts** if its directory block matches its checksum. Without checksums, the block has to
  be whole, and to belong to that directory. The run skips a block that fails, with every name in
  it.
- **A file's content** has no checksum on an ext filesystem, and what overwrote the names can have
  overwritten the content as well. So a run that reads any content says that it was not checked, and
  exits with 1. Look at what you recover before you rely on it.

The standard error counts what the tree leaves out. One kind is an inode without a valid record,
whose file cannot be found this way. The other is a file that was deleted while it was open. To read
one inode by its number, use `--stat-inode N`.

In a JSON listing, an inode that nothing names has an `unreached` object. It has `parent` and
`marked_in_use`, each only if it is known. The document ends with three counts:

- `held` is the inodes in use that have a valid record, including those that a path reaches.
- `unread` is the inodes that can have been in use and have no valid record.
- `unlinked` is the inodes in use with no link, such as a file deleted while it was open.

If the tree has nothing in it, the standard error says which of two causes it was. One is that every
inode with a valid record has a path, as on a sound filesystem. The other is that no record is
valid, for example because the inode tables are overwritten. No file can be found this way then, but
its name can be left. The next section shows how to look for it.

#### On btrfs and APFS

A btrfs or APFS filesystem keeps each file's inode and its names in one tree. If a block of that
tree doesn't read, a directory can lose its names, or its own inode. The files in it are left, and no
path leads to them. Each inode also records the directory that it is in, and its name there.
`--unreached` goes by those records:

```console
ferrosys extract worn.img --unreached --list
```

```text
drwxr-xr-x   -      0      0          0 1970-01-01T00:00:00Z /#258 (unreached; stands for the directory of that number, which a path reaches and which names none of these)
-rw-r--r--   1   1000   1000       2210 2026-12-23T18:07:13Z /#258/letter03.eml
-rw-r--r--   1   1000   1000       1874 2026-12-23T18:07:13Z /#258/letter04.eml
drwxr-xr-x   -      0      0          0 1970-01-01T00:00:00Z /#301 (unreached; stands for the directory of that number, whose inode does not read)
-rw-r--r--   1   1000   1000        912 2026-12-23T18:07:13Z /#301/notes.txt
drwxr-xr-x   1   1000   1000         16 2026-12-23T18:07:13Z /#301/photos
-rw-r--r--   1   1000   1000     482113 2026-12-23T18:07:13Z /#301/photos/barn.jpg
```

Each file is under the name that its inode records. Above it, in the tree's root, is a directory that
stands for the one the inode records. Its name is `#` and that directory's inode number. On btrfs, a
directory outside the top-level subvolume has the subvolume's id first, as in `#257:300`. Those are
the numbers that `--stat-inode` takes. The row of such a directory says one of two things:

- **`whose inode does not read`**. The directory's inode was in the lost block. A run without the
  option leaves the directory out, with everything below it.
- **`which a path reaches and which names none of these`**. The directory is still in the
  filesystem's own tree, and its names for these files were in the lost block. To find its path, look
  for its inode number in a `--list --json` listing.

The directory in the root is this tree's own, so it has the owner, mode and times that the run
assumes. A directory below it is an inode of the filesystem, and has its own. An inode that records
no name is in the root as `#` and its own number, and its row says `records no name`. A file with two
names is in this tree only if no path reaches it by either.

A run without the option stops if nothing leads to the root directory. `--unreached` then gives
every file whose inode reads, below a directory that stands for the root.

A btrfs has a checksum of each file's content, so the run checks a file here as it checks any other.
An APFS volume has none. So on APFS a run that reads any content says that it was not checked, and
exits with 1.

In a JSON listing, a name in the root has an `unreached` object with a `kind`. It is
`lost-directory`, `reached-directory` or `nameless`. The document ends with `held` and `unlinked`.
On APFS, `unlinked` counts the files in the volume's private directory, which holds a file that was
deleted while it was open.

### Lost names

If the inodes of an ext filesystem are overwritten, its files can't be found. The blocks of its
directories can still be there, with every name in them. `--lost-names` looks for those blocks and
lists the names:

```console
ferrosys extract damaged.img --lost-names
```

```text
        12 directory    photos (in the root; block 1295)
        31 file         notes.txt (in the root; block 1295)
        14 file         barn.jpg (in inode 12, which was in the root; block 9511)
        15 file         gate.jpg (in inode 12, which was in the root; block 9511)
```

Each row has the inode number that the name led to, the type, and the name. The part in parentheses
says where the name was. To put a path together, look for the directory's inode number among the
names. Here inode 12 is `photos`, so `barn.jpg` was `/photos/barn.jpg`.

This tells you what the filesystem had, and it doesn't recover any content. The names are also
weaker evidence than those in a directory that a path reaches:

- **The names aren't checked**. A directory block's checksum depends on the directory's inode, which
  is lost. The run only takes a block that is whole as a directory's, with valid inode numbers,
  names and types.
- **Some can be old**. A deleted directory leaves its block behind, and so does a filesystem that was
  there before this one. If the group's bitmap marks the block as free, the row adds `which the
  bitmap marks free`. If the bitmap can't be trusted, the row adds `whose bitmap does not hold`.
- **The number can be another file's by now**. If the inode is still in use, with a valid record of the
  same type, the row adds `the inode holds`. `--stat-inode N` shows it, and `--unreached` reads its
  file if no path does.
- **The directory isn't always known**. A directory's first block has the directory's inode number. The
  other blocks don't, and the run matches them to the first by their checksums. Without checksums, the
  row says `directory not known`.
- **Some names go with the inode**. With the `inline_data` feature, a small directory is stored inside
  its inode, so its names are lost when the inode is.

The run reads the whole filesystem, except its own structures, its journal, and the blocks of files
whose inodes are left. So an image that is stored as a file doesn't add its names. If that file's
inode is lost too, it does. Blocks in the `--bad-ranges` list aren't searched, and the standard error
counts them.

If the start of the filesystem is lost, add `--superblock N`. With `--json`, each entry in `names` has
`name`, `inode`, `type`, `inode_holds` and `block`, and has `directory`, `parent` and `marked_in_use`
if they're known. The document ends with `directory_blocks`, `searched` and `unsearched`, which count
blocks.

The run exits with 0 if it read nothing that `--strict` refuses, even if it found names. On a damaged
filesystem it nearly always exits with 1, because it went past the inodes that are lost.

### Assumed owners and modes

`--assume-owner U:G` and `--assume-modes F:D` say what to record if the filesystem has no field for
it. FAT is such a format. Neither option changes anything about an ext image. ext records an owner,
a mode, and three times on every entry, so you get what was stored. They don't change anything about
a btrfs either, which records those and a creation time as well.

A file on your machine needs *some* owner, even if it comes from a format that has no notion of one.
Something has to decide which, so every driver that mounts such a format has `uid=`, `gid=`,
`fmask=`, and `dmask=` mount options. Here, you make the same decision with a flag.

The default is conservative: root ownership, `0644` for a file and `0755` for a directory, and never
anything more permissive. If a tree came out world-writable just because nobody gave an option, a
format limitation would have become a security bug.

The standard error reports whatever was assumed, beside what the host refused. This tells you which
parts of the tree came from the image, and which were policy:

```console
Assumed:                ownership (1282 entries)
Assumed:                permissions (1282 entries)
Assumed:                change-time (1282 entries)
```

The properties have the same names that `format --accept-loss` reads. If an extraction reports one,
you can type it straight back into the build that would preserve it.

### One file's bytes

`--cat` writes a file's bytes to the standard output, and nothing else goes there:

```console
$ ferrosys extract rootfs.img --cat /etc/hostname
ferrosys
```

The path is a path *inside the image*. It is taken as the bytes you typed, because an ext4 name
doesn't have to be text. Symbolic links are followed against the image's own root, so `/lib/modules`
resolves on a merged-`/usr` tree where `/lib` is a link into `/usr`. A path that ends in `/` or `/.`
means a directory, so `/etc/hostname/` finds nothing if `/etc/hostname` is a file.

A `..` component goes up a directory, whether you wrote it or a link in the image has it. A
multiarch root filesystem has links like that, such as `/usr/lib64 -> ../lib`. There is nothing
above the root, so any number of them stays there. Every path leads to something inside the image,
and nothing here touches the files of the machine that reads it.

### A listing

`--list` prints a line for each name in the image, in the columns of `ls -l`:

```console
$ ferrosys extract rootfs.img --list
drwxr-xr-x   2      0      0       4096 2023-11-14T22:13:20Z /etc
-rw-r--r--   1   1000   1000          9 2023-11-14T22:13:20Z /etc/hostname
lrwxrwxrwx   1      0      0         17 2023-11-14T22:13:20Z /etc/mtab -> /proc/self/mounts
```

`--list --json` gives the same listing as a JSON document. It adds each entry's inode number, its
extended attributes, and any POSIX ACL decoded into readable entries. Use the inode number to tell
one file with two names from two files with the same contents. On btrfs, each subvolume numbers
its own inodes, so an entry has a `subvolume` too.

Both forms write each name as the walk gets to it. So the memory a listing needs depends on the
walk, not on how long the listing is.

A field that the family has no notion of is **absent**, not null or zero. A FAT entry has no
`inode`, no `links` and no `xattrs`. The format records a file under one name, with no inode
number and no extended attributes. A link count of one there would be this tool's claim, not the
image's. In the table, the link-count column shows `-` for a family that doesn't count links, so
the columns stay lined up.

What a FAT entry does have is a `synthesized` list, which names the properties that the report
filled in rather than read. The list is always there, even if it's empty, so you can tell "the
image recorded everything" from "this document did not say". `xattrs` works the same way on a
family that records attributes: it's always there, and empty if the entry has none.

`--list --bodyfile` writes a body file, which tools such as `mactime` and plaso read to build a
timeline. Each name is a line of eleven fields between `|` separators:
`MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`.

```console
ferrosys extract rootfs.img --list --bodyfile
```

```text
0|/etc|12|d/drwxr-xr-x|0|0|4096|1700000000|1700000000|1700000000|1700000000
0|/etc/hostname|13|-/-rw-r--r--|1000|1000|9|1700000000|1700000000|1700000000|1700000000
```

What the fields contain:

- The first field is `0`, which is how the format says that no hash was taken.
- The inode is `0` on a family that doesn't number its files.
- A time is in whole seconds since the epoch. It is `0` if the image doesn't record it, such as a
  FAT volume's change time, or if the read filled it in.
- A name is escaped like every other name this tool prints, and a `|` in it is written `\x7c`. So
  each line has exactly eleven fields, and you can get the exact bytes of the name back from it.

`mactime` prints an escape as it is, so `a|b` shows up as `a\x7cb` in its timeline.

A time before 1970 is a negative number, just as the image has it. `mactime` leaves such a time
out of its timeline and says nothing. If all of a file's times are that early, the whole file is
missing from the timeline. The standard error lists each entry with such a time, up to sixteen of
them, and counts the rest:

```text
ferrosys: /home/user/notes.txt: mtime before 1970, which mactime leaves out of a timeline
```

A time of exactly 1970-01-01 00:00:00 is `0` in a body file, so it looks the same as a time that
was not recorded. To tell the two apart, use `--list --json`. It gives every entry's times, and
names the ones that the image does not record.

If your next tool looks files up by MD5, add `--digest md5`. It fills the first field with each
file's MD5:

```console
ferrosys extract rootfs.img --list --bodyfile --digest md5
```

```text
0|/etc|12|d/drwxr-xr-x|0|0|4096|1700000000|1700000000|1700000000|1700000000
f8de6ab5bc7a2bd64fb3950d3ee2daf6|/etc/hostname|13|-/-rw-r--r--|1000|1000|9|...
```

The MD5 is of the bytes that `--cat` writes for the file. A file with several names is read only
once. The lengths that the files declare can add up to at most `--max-total-bytes`. Without
`--strict`, the read goes on past any damage in a file. The standard error then names the file,
and the run exits 1.

### One path's metadata

`--stat` tells you exactly what one path is, such as `/usr/bin/ping`, without listing a hundred
thousand other lines:

```console
$ ferrosys extract rootfs.img --stat /usr/bin/ping
Path:                   /usr/bin/ping
Inode:                  15
Type:                   file
Mode:                   0755 (-rwxr-xr-x)
Owner:                  0:0
Links:                  1
Size:                   76672
Blocks:                 152
Accessed:               2023-11-14T22:13:20Z (0 ns)
Modified:               2023-11-14T22:13:20Z (0 ns)
Changed:                2023-11-14T22:13:20Z (0 ns)
Created:                2023-11-14T22:13:20Z (0 ns)
Xattr security.capability: \x01\x00\x00\x02\x00 \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00
```

It reports the type, the mode in both forms, ownership, size, and times. If the family records
them, it also reports the inode number, the link count, a device node's numbers, a symlink's
target, and every extended attribute. A stored POSIX ACL is decoded, not shown as bytes. If the
path is a symlink, the report describes the link itself, not its target. `--json` gives the same
report as a document.

On a family that records less, the report is shorter, and it says what it assumed:

```console
$ ferrosys extract esp.img --stat /EFI/BOOT/BOOTX64.EFI
Path:                   /EFI/BOOT/BOOTX64.EFI
Type:                   file
Mode:                   0644 (-rw-r--r--)
Owner:                  0:0
Size:                   76672
Accessed:               2023-11-14T00:00:00Z (0 ns)
Modified:               2023-11-14T22:13:20Z (0 ns)
Changed:                2023-11-14T22:13:20Z (0 ns)
Created:                2023-11-14T22:13:20Z (640000000 ns)
Assumed:                ownership, permissions, change-time
```

Three things to notice in that report:

- There is no `Inode:` or `Links:` line, because the format has neither.
- The access time is midnight, because FAT records a date for it but no time of day.
- The change time equals the modification time. The format doesn't record a change time at all, so
  the report uses the closest thing it has. That's why `Assumed:` lists it.

An attribute's value is bytes, and it's printed the same way as a name. Printable characters
appear as themselves, and everything else becomes a `\xNN` escape. A backslash is escaped too, so
what you see stands for exactly one value.

A bidirectional formatting character is also escaped, as `\u{202e}`. It isn't a control character,
but if it were printed as it is, it would reorder the rest of the line. A file called
`photo\u{202e}gnp.exe` would show up as `photoexe.png`.

If you need the bytes themselves, use `--json`. A value that isn't text has a `value_hex` field
beside it, with the exact bytes. If that field is there, the value is not text.

A JSON document escapes both kinds of character as well, with the `\uXXXX` escape that the JSON
grammar defines. A parser gets back the character that the name had, and nothing between the
document and the parser acts on it. The same goes for every name in a document: a path, a symlink
target, an attribute name, a volume label.

In a JSON document, the `mode` field is the permission bits as a **decimal** number, because JSON
has no octal literal. So `509` is `0o775`. The `mode_octal` field beside it has the usual form.

`--stat` reports more about an entry than `--list` does. It adds a device node's numbers. If the
family records them, it also adds how many blocks the entry occupies and its BSD flags. A listing
leaves those out on every family, even one that records them. They take another read for each
entry, and a listing usually covers a whole tree. The creation time and the extended attributes are
in `--stat` and `--list --json`, but not in the table listing.

So if a field is missing from a listing entry, it means "a listing does not include this". If it's
missing from `--stat`, it means "this filesystem does not record it". To see everything about one
path, use `--stat`, which leaves nothing out.

### An inode, by its number

`--cat-inode N`, `--stat-inode N` and `--list-inode N` do what `--cat`, `--stat` and `--list` do,
but for the inode numbered `N`. To find the number, use `--stat` or `--list --json`:

```console
ferrosys extract rootfs.img --list-inode 13
ferrosys extract rootfs.img --cat-inode 13
```

`--list-inode` lists each name that leads to the inode. A file with two names gets two lines, and
the root directory is `/`.

The other two also work on an inode that no name leads to, such as a file deleted while a process
had it open. A listing of such an inode is empty. A report by number never has a `Path:` line, and
its JSON document has no `path`. On ext, the filesystem's own files are inodes as well, and the
journal is commonly inode 8.

An ext filesystem keeps a record for every inode number, in use or not. So on ext, `--stat-inode`
has an `In use:` line, and its document has `in_use`. If an inode is not in use, its record is
whatever the last file to use it left there. The report says when that file was deleted, as
`Deleted:` and `dtime`, if the record has the time. If the inode's slot in the inode table was
never written, there is no record, and the report is just the number and `In use: no`.

The record of a free inode can refer to a link target or an attribute block that can't be read
anymore. That isn't a fault in the filesystem, so the report shows the record and lists what is
missing as `Not read:`. The document lists each one in `not_read`, with the `field` and the
`reason`.

The filesystem's own bitmap says which inodes are in use, and that bitmap can be damaged. If it
is, the report has no `In use:` line and the run exits 1. With `--strict`, the run stops at the
damage.

The blocks that a free inode's record refers to can belong to another file by now. So
`--cat-inode` on an inode that is not in use writes whatever those blocks contain. It names the
inode on the standard error, and exits 1. With `--strict`, it writes nothing and exits 8.

A btrfs numbers the inodes of each subvolume separately, so its reports give the subvolume beside
the number. To ask for an inode in a particular subvolume, write `SUBVOLUME:N`. A number by itself
is an inode of the top-level subvolume. A FAT or exFAT volume doesn't number its files, so
`extract` refuses these options for one.

### A manifest of an image

`--manifest FILE` records an image and the tree in it, so you can check a later read against it.
The manifest has one JSON object on each line, like the one `format --manifest` writes:

```console
ferrosys extract disk.img --offset 1M --length 512M --manifest disk.manifest
```

```text
{"schema":1,"ferrosys":"0.12.0"}
{"arguments":["--offset","1M","--length","512M"]}
{"image":{"bytes":536870912,"sha256":"5d41402a..."}}
{"entry":{"path":"/","type":"directory","mode":493,"uid":0,"gid":0,...}}
{"entry":{"path":"/etc/hostname","type":"file",...,"size":4,"sha256":"9d8f48db...",...}}
{"read":{"lenient":false,"deviations":0,"more_deviations":false}}
```

The lines are:

- `arguments` has the arguments as you gave them, without the image's path, `--force` and the two
  manifest options.
- `image` is the length and SHA-256 of the bytes the filesystem is read from. That is the region
  that `--offset` and `--length` give, the partition that `--partition` gives, or the whole file.
- `entry` is one entry of the tree that an extraction writes. There is a line for each, in the
  order the image is walked. It has the same fields that `format --manifest` gives an entry of its
  source.
- `read` says how the filesystem was read, as the end of a JSON listing does.

With `--paths-from`, the manifest has only the [chosen paths](#chosen-paths---paths-from).

Each line is written as the walk gets to its entry, so a manifest of any length needs only as much
memory as a listing. To write it to the standard output, use `-`.

If there is already a file at FILE, the run is refused. That way, a run that you meant to check
against a recorded manifest can't overwrite it. `--force` replaces the file, once the new one is
complete. If FILE is a link, the file it leads to is the one replaced.

A file's SHA-256 is of what `--to-tar` writes for it. Without `--strict` the read is lenient.
Bytes that fail a checksum are used as the image has them, and zeros stand in for anything the
image can't give.

An entry has `"read_past":true` if the read had to go past a deviation to get to it or to read it.
The run then exits 1. If the family records less, an entry lists what the read filled in, under
`synthesized`. Any [time in doubt](#fat-and-exfat-times---clock-zone-and---clock-error) is listed
under `doubtful_times`. Each of the three fields is absent if it has nothing to say.

With `--bad-ranges`, a file with content from a listed byte has the affected parts of the file
under `bad_ranges`. If the file is stored compressed in a resource fork, the affected parts of the
fork are there as well, under `fork_bad_ranges`. After `arguments`, the manifest records the
length and SHA-256 of the list itself. `read` counts the bytes that were read from the listed
ranges:

```text
{"bad_ranges":{"bytes":74,"sha256":"b94d27b9..."}}
{"entry":{"path":"/srv/data.bin",...,"read_past":true,"bad_ranges":[{"offset":1024,"length":512,"why":"failed"},...]}}
{"read":{"lenient":true,"deviations":0,"more_deviations":false,"bad_bytes":1536}}
```

`--check-manifest FILE` reads the image the same way and compares it with FILE, as
`format --check-manifest` does. If any line differs, the run exits 4, and the standard error names
each one. FILE can come from another version of this tool. The standard error then says which
version recorded it, but that is not a difference:

```console
ferrosys extract disk.img --offset 1M --length 512M --check-manifest disk.manifest
```

You can also use a manifest to see what changed since a snapshot. Record one at the snapshot, then
check it against the volume as it is. The entries that differ are the ones that changed since. The
`arguments` line differs too, because only the first command names the snapshot:

```console
ferrosys extract mac.img --volume Data --snapshot before-upgrade --manifest before.manifest
ferrosys extract mac.img --volume Data --check-manifest before.manifest
```

Lists of known files often identify each file by its MD5 or SHA-1. `--digest md5,sha1` records
either or both beside each SHA-256, for the image and for each file:

```console
ferrosys extract disk.img --partition 1 --digest md5,sha1 --manifest disk.manifest
```

```text
{"image":{"bytes":536870912,"sha256":"5d41402a...","sha1":"7b502c3a...","md5":"0f343b09..."}}
```

When you check against a manifest, give the same `--digest` that it was recorded with. The SHA-256
is recorded either way, and it is the one that ties an image to its manifest.

The manifest is a separate file beside the image. If FILE is the image, under any name, the run is
refused before anything is read.

### Deleted files on a FAT or exFAT volume

`--deleted` reads the entries that a FAT or exFAT volume still has for deleted files and
directories, in place of the live tree. It works with every form of listing, and with `--to-tar`,
`--to-dir` and `--manifest`:

```console
ferrosys extract card.img --list --deleted
```

```text
-rw-r--r--   -      0      0      10000 2023-11-14T22:13:20Z /Long Name Report.txt (deleted: slot 2; clusters 2-6, presumed, 5 of 5 free)
-rw-r--r--   -      0      0        100 2023-11-14T22:13:20Z /?HORT.TXT (deleted: slot 3; clusters 7-7, presumed, 1 of 1 free; first byte lost)
drwxr-xr-x   -      0      0          0 2023-11-14T22:13:20Z /Photos Folder (deleted: slot 5; clusters 8-8, presumed, 1 of 1 free)
-rw-r--r--   -      0      0       5000 2023-11-14T22:13:20Z /Photos Folder/inner picture.jpg (deleted: slot 4; clusters 9-11, presumed, 3 of 3 free)
```

Deleting a file or directory marks its directory entry and leaves the rest of the entry as it was.
On FAT, the mark overwrites the first byte of the short name. The long-name slots in front of the
entry have a checksum over all eleven bytes of the short name. So if those slots survive, they
give that byte back, and the long name with it. If none survive, the byte is lost. The name is
then written with `?` in its place, a character that no short name contains.

On exFAT, the mark clears the in-use bit of each entry in the file's set. The set's checksum still
covers what is left. `intact` says whether the checksum matches with the bits set back.

This is what the Linux kernel and the tools this project tests with leave behind. A system can
also clear part of the first-cluster number in an entry when it deletes the file. The recovery
then reads a different cluster, and the entry looks the same. What Windows leaves behind is not
measured here, so check anything you recover from a volume that Windows wrote.

The clusters listed for an entry are where its bytes were. The reader does **not** follow a
deleted file's chain through the allocation table. It presumes that the other clusters come right
after the first one, as many as the file's length takes. An exFAT file that is marked contiguous
declares its run, and its entry says `declared` instead of `presumed`. If a file was fragmented,
its presumed run is right only up to the end of the first fragment.

Each entry says how many of its clusters the volume records as free now. A cluster that is not
free is allocated to a file written since, or to this same file under another name. In the first
case, it contains the other file's bytes. Renaming or moving a file also leaves a deleted entry
behind, and leaves the clusters as they were. So if a live file or directory begins at the entry's
first cluster, the entry names it:

```text
-rw-r--r--   -      0      0       5500 2026-12-21T20:37:40Z /New Text Document.txt (deleted: slot 2; clusters 2-4, presumed, 0 of 3 free; /docs/Quarterly report.txt begins there)
```

An entry also says if part of it is missing or uncertain:

- `2048 of 6144 bytes held`: the file's clusters run past the volume's end, or begin outside it.
- `name may go on`: a FAT long name whose slots show no end. A file created after the deletion
  takes the first of an entry's slots, and those contain the end of its name. So
  `Quarterly accounts 2025.xlsx` can be left as `Quarterly accounts 2025.xl`. A name that fills
  its slots exactly, with thirteen characters in each, is stored the same way, so its entry says
  this too.
- `not known to be free`: the volume's own record doesn't say whether some of the run's clusters
  are free. One cause is part of an exFAT allocation bitmap that can't be read. The other entries
  are still listed as usual, and the run exits 1.
- `/other.txt names some of these`: the run shares a cluster with another deleted entry's run.

Even if all of a file's clusters are free, that does **not** prove that they still contain the
file. If another file was written there later and then deleted, its clusters are free too, with
its own bytes in them. If its entry is still there, each of the two entries names the other. The
bytes are those of the file written last, and nothing on the volume says which one that was.

If one file was renamed, its two names also name each other, and there the bytes are right for
both. Such a file is written like any other, and the run exits 0.

A deleted directory is read if its clusters are free. On FAT, that means the one cluster its entry
names, and only if that cluster still begins with the directory's own `.` entry. If there was no
end in what was read of a directory, it `may have held more`. The length in an exFAT directory's
entry can't rule that out, because a driver can shorten a directory as it empties it. A directory
that was not read says `not read` and why.

If a directory was renamed and then deleted, it has two deleted entries that name one cluster. Its
contents are listed once, under one of them. An entry in a live directory is chosen before one in
a deleted directory, and within one directory the later slot is chosen. On exFAT, the longest run
that any of them records there is the one that is read. The other entry says what it is `read as`:

```text
drwxr-xr-x   -      0      0          0 2026-12-21T20:44:34Z /New folder (deleted: slot 1; clusters 2-2, presumed, 1 of 1 free; read as /Holiday photos 2025)
drwxr-xr-x   -      0      0          0 2026-12-21T20:44:34Z /Holiday photos 2025 (deleted: slot 5; clusters 2-2, presumed, 1 of 1 free)
-rw-r--r--   -      0      0         19 2026-12-21T20:44:34Z /Holiday photos 2025/beach.jpg (deleted: slot 5; clusters 4-4, presumed, 1 of 1 free)
```

This is what the mtools and `libexfat` releases that the tests run leave behind. If a driver
clears more of an entry than the mark, there is less left to read.

`--list --json` gives the same details in a `deleted` object on each entry:

- `slot` is the entry's slot in its directory.
- `run` has `first`, `clusters` and `declared`. It has `free` if the count is known. It has
  `live`, the path of the live name that begins there, if there is one.
- `recorded`, on a file, is the length its entry records.
- `bytes`, on a file, is how many of those bytes the volume has.
- `partial`, on a file, is `true` if `bytes` is less than `recorded`, or if the clusters are not
  all known to be free. Otherwise it's absent.
- `shared_with`, on a file, is the path of another deleted entry that names some of its clusters,
  if there is one.
- `deleted_directory` is on an entry that was found in a deleted directory. It is that directory's
  first cluster.
- `read_as` is on a directory that is listed under another entry. It is that entry's path.
- `cut` is on a directory that is not known to be read whole.
- `unread` is on a directory that was not read, and gives the reason.
- `first_byte_lost` and `name_end_seen` are on FAT entries.
- `intact` is on exFAT entries.

Some deleted entries have a name that no directory can contain, and those are not in the list.
After the entries, `unlisted` counts them. The standard error gives that count for every form.

`--list --bodyfile` writes ` (deleted)` after each name, which is how a timeline marks a name that
is not allocated. With `--digest md5`, a file that the volume does not have whole gets `0` for its
digest.

`--to-tar` and `--to-dir` write each deleted file with what its clusters contain now. They put it
in the live directories it was found in, and write those directories too. A directory can have any
number of deleted entries with one name. In the tree that is written out, each path has only one
file or directory. So if another deleted entry or a live directory already has the name, the entry
is written with `~` and its slot after the name. The end of a long name is cut to make room, so a
name of up to 255 bytes still fits on the host.

The standard error names the entries that were written with `~` and a slot. It also names the
directories that were written empty because they were not read, and the files that share clusters
with another deleted entry. It names up to sixteen of each kind, and counts the rest.

`--manifest` records the same tree, with the SHA-256 of what those two options write for each
file. The line for a deleted entry has the same `deleted` object as the JSON listing. So if a file
was read from fewer bytes, or from clusters that are not all free, its line says that it is
`partial`.

Some files are read from fewer bytes than their entries record, or from clusters that are not all
known to be free. They are written all the same. The standard error names up to sixteen of them,
says why, and the run exits 1, with or without `--strict`:

```text
ferrosys: /?NDCROSS.BIN: 2048 of its 6144 bytes are read: the volume ends before the rest
ferrosys: /?LLOC.BIN: not free, and maybe holding another file's bytes: 1 of its 3 clusters
```

The other families refuse `--deleted`. An ext directory entry only gives an inode, and the inode
has the file's record. btrfs and APFS record a file in trees that are copied on write.

### Untrusted images and size limits

A file's size is only what the image says it is, and a sparse file can legitimately be much larger
than the filesystem it's in. So nothing in the filesystem's structure limits how much a read of
one file would write. For example, an inode can claim sixteen tebibytes and map nothing. A hole
takes up no space but reads back as zeros. From an image of a hundred kilobytes, extracting that
file would write sixteen tebibytes of zeros.

So `extract` limits the size of a file, whether you ask it to or not. The default limit is
**sixteen times the length of the filesystem being read**. No ordinary file comes close to that,
and no crafted one gets past it. If your image has a file that is legitimately sparser than that,
set another limit with `--max-file-bytes N`:

```console
$ ferrosys extract suspect.img --cat /etc/passwd --max-file-bytes 64M
$ ferrosys extract sparse.img --to-dir out --max-file-bytes 512G
```

You can't turn the limit off. To read a file of some size, give that size as the limit.

If a file is over the limit, the read is an **error**, not a short file. A truncated file that
looked whole would be worse, because a pipeline would pass it on and never know. If you didn't set
a limit and the default one stopped the read, the command says so on the standard error. It also
says what raises the limit.

There is a second limit, on the total. Many files can each declare a length within the first limit
and store none of it. An image can also store one attribute value for any number of files and
directories. So an extraction is also limited in what its files and their attributes declare
between them. A file with more than one name is counted once.

The same limit applies to three other forms of output, and each counts what it reads or writes:

- `--list --json` counts what it writes for the attributes: every name and value, under every name
  of the file.
- A manifest counts the files it reads and the lines it writes together, with a line under every
  name. It doesn't count the `bad_ranges` in a line.
- A body file with MD5s counts what it reads.

The default is the same sixteen times the filesystem's length, and `--max-total-bytes N` sets
another. The total is added up before anything is written, so a run over the limit writes nothing.
The message gives the limit and the option. Here is `extract bomb.img --to-tar -` on a 4 MiB image
of a thousand such files:

```text
ferrosys: the entries of this tree come to 2098176000 bytes between them, past the 67108864 bytes this run is held to
hint: no --max-total-bytes was given, so the budget is sixteen times the length of the filesystem being read; a tree whose files are sparse or compressed, or have many names, may come to more, and naming a larger --max-total-bytes carries it out
```

`--to-dir` writes a run of zeros as a hole, so a sparse file that it extracts takes up only what
the image stores for it.

The limit on one file is the same in every mode that reads a file, and on every family. `--list`
and `--stat` give a file's length but read none of it, so they don't take `--max-file-bytes`. A
body file with MD5s reads each file, so it does. You can list a filesystem with a large sparse file
like any other. `--cat` streams a file to the standard output without keeping it in memory. The
limit still applies, because what a stream *writes* depends on the length that the image declares.

There is one more limit, and it has no option: the longest path a walk builds is 4,096 bytes,
which is Linux's `PATH_MAX`. A tree that is nested deeper is well-formed in every format, and
`inspect` reads all of it. It names what it finds past the limit by the last components of the
path. `--list`, `--to-tar` and `--to-dir` give out whole paths, so each one stops at the first
path over the limit. The message names the limit, and the run exits 8.

## `detect`

`detect` tells you which filesystem is in an image:

```console
$ ferrosys detect rootfs.img
ext4
$ ferrosys detect --offset 1M disk.img
ext2
$ ferrosys detect esp.img
fat32
```

The answer is one word on the first line of the standard output, so it works well in a shell test.
That word is `ext2`, `ext3`, `ext4`, `fat12`, `fat16`, `fat32`, `exfat`, `btrfs`, `apfs`, or
`unrecognized`. For a whole disk, it's the scheme of the partition table, and the partitions
follow (below). `--json` gives a document instead.

For every family, it's the same word that `format -t` takes. So what `detect` says about an image
is what you would type to write another like it. `--offset` points it at a partition inside a
whole-disk image, or at a region that a carver found.

There is one more answer, `unknown`. It means that the library recognized a family that this build
has no name for. `unrecognized` would be the wrong word, because something did recognize the
image.

`detect` asks every family. If one family claims the image, that family is the answer. If two
families claim it, the answer is `ambiguous`, and the run exits 8 as it does for an unrecognized
image.

If an ext filesystem has lost its first superblock, no family claims it, but there can be copies
of the superblock further in. If nothing claims the image, `detect` looks for those copies. It
lists each filesystem that left some, on a line after `unrecognized`:

```text
unrecognized
ext4 superblock copies at 8389632, 25166848: 33554432 bytes, made 2023-11-14T22:13:20Z, uuid 6f1c0a5e-3b1d-4c9e-8a55-2f1f0a7d9c11, label rootfs
```

The `--superblock` option of `inspect` and `extract` takes any of the offsets, which count from
the start of the filesystem. [A filesystem without its first
superblock](#a-filesystem-without-its-first-superblock) shows how to use it. What to know about
the lines:

- **Each filesystem has a line of its own.** A medium that was formatted twice can have copies of
  both filesystems, and nothing in them says which was the last. The time each one was made and
  its label help you tell.
- **A copy outlives its filesystem.** If another family or a partition table claims the image,
  that claim is the answer, and the standard error lists the copies. For a whole disk, it lists
  each partition's copies, with the partition's number. It doesn't list the copies of a sound ext
  filesystem.
- **`detect` looks only in the usual places**, fewer than a thousand of them, for blocks of 1 KiB
  to 64 KiB. For some filesystems of 4 KiB blocks and up to 512 MiB, `mke2fs` shortens every group
  so that the last one can hold its own tables. Those places are included. A filesystem made with
  groups of another length (`mke2fs -g`), or with another number or size of inodes (`-N`, `-i`,
  `-I`), can have its copies elsewhere.
- **A copy is listed only if it's consistent.** Its fields must say that it lies where it does,
  and its checksum must match if it has one.

`--json` always lists the copies under `superblock_copies`, even for a sound filesystem. Its
`filesystems` give the `variant`, `uuid`, `volume_name`, `created`, `block_size`, `blocks` and
`copies` of each. Its `unread` gives the offsets where a read failed. A partition has the same
field. The field is `null` if `-t` names another family.

`detect` also looks for a partition table: GPT, MBR, or the Apple partition map. For a whole disk,
the answer is the table's scheme, `gpt`, `mbr` or `apm`, and then a line for each partition. A
line has the partition's number, its offset and length in bytes, and the word that `detect` gives
for that region. The run exits 8, because the disk has partitions rather than a filesystem. Here
is `detect disk.img` on a disk whose MBR has an ext4 in its first partition:

```text
mbr
1 1048576 16777216 ext4
ferrosys: disk.img: a partition table claims this image, and no filesystem does; mbr at 512 bytes a block: 1 at 1048576 for 16777216 bytes
hint: --partition N reads the partition the table numbers N
```

`detect --partition 1 disk.img` then gives `ext4`, and so does
`--offset 1048576 --length 16777216`. A partition's number is the one its table gives it, which is
also the number the Linux kernel uses for it:

- A GPT partition has the index of its entry, from 1.
- An MBR record has the number of its slot, from 1 to 4. A logical partition has its place in the
  chain, counted on from `5`. An empty slot's number is not used. A record of type 0 has a number
  if it counts sectors. So does each record of a chain that is laid out differently from what the
  format says. The standard error names both.
- An APM partition has the index of its entry in the map, from 1. The map's own entry and each
  entry for free space are numbered too.

A hybrid installer image can have an MBR with two records. The first covers its ISO 9660 volume,
from sector 0, and the other covers the EFI system partition. Both are listed. If a record that
starts at sector 0 is the only one, the sector is the boot sector of the volume it covers. That
volume is then the answer.

An extended partition is listed with its slot number. Its region begins with the chain's first
EBR, which reads as an MBR of its own, so `detect` gives `mbr` for it.

A table inside a partition has its own numbers, so use `--offset` and `--length` to get to the
regions in it. Do the same for a table that you find at `--offset`, because `--partition` numbers
the partitions of the table at the start of the file. The standard error lists anything out of the
ordinary in the disk's table, such as a damaged backup header.

A table can also have traces of a partition that it doesn't list. The standard error names each
one, with the bytes it covers:

- **An unused entry that is not empty**, `residual entry`. If only the type of a GPT entry was
  zeroed, the entry still has its region, its GUID and its name. If the type and count of an MBR
  record were zeroed, it still has its start, so its region has a length of zero. A record in the
  chain of an extended partition can keep its start as well. Its number is then its slot in its
  own sector.
- **A partition that only the backup lists**, under `headers disagree`. A GPT is stored twice. If
  the two copies are sound but differ, `detect` uses the primary as the table. The standard error
  names each partition that the backup lists differently.
- **A GUID that two partitions share**, `duplicate guid`. Each partition has a GUID of its own, so
  a second one is a copy or an edit.
- **Bytes where a GPT header's block has zeros**, `reserved bytes`. No checksum covers the end of
  that block, so data can sit there unseen by the tools that check one.

Here is `detect disk.img` on a GPT whose second entry had its type zeroed:

```text
gpt
1 51200 131072 ext4
ferrosys: disk.img: gpt table: residual entry (conformance) at byte 1152: entry 2 is of type zero, which marks it unused, and still holds the UniquePartitionGUID 5054A102-0000-4000-8000-000000000002, LBA 612 to 867, a name: 2 at 313344 for 131072 bytes
```

`--offset 313344 --length 131072` then reads what is there. Each of these traces can have an
ordinary cause. A tool can clear just one field of an entry, or be stopped between the primary and
the backup.

A crafted table can list tens of thousands of regions, each with a table just as long. So `detect`
reads at most 2 GiB of what one disk's partitions contain. If it didn't have an answer for a
partition by then, the partition is `unread`. To read only that one, use `detect --partition N`.

With `--json`, a whole disk has the family `partitioned`, and the scheme as its variant. Its
`table` has the scheme, the block, each partition, and the table's `anomalies`:

- An anomaly has a `kind`, a `severity`, an `offset`, a `detail`, and the `partitions` it names.
- A partition has its `number`, `offset` and `length`, its `type` and `name`, and the fields that
  its scheme keeps. It also has `family`, `variant` and `claims`, as `detect --json` gives them
  for that region.

If a table and a filesystem both claim one image, the answer is `ambiguous`, as it is for two
families. A filesystem made over a whole partitioned disk can leave the GPT's backup header in the
disk's last sector. If there is no MBR in front of such a GPT, the filesystem is the answer.

A filesystem made over another one can leave the first one's structures in the places where the
second writes nothing. For example, an ext superblock can be left in the space that a btrfs
doesn't use. A btrfs superblock also survives when `mkfs.exfat` formats the medium as exFAT. The
image doesn't say by itself which of the two filesystems it has. Here is `detect reused.img` on
one:

```text
ambiguous
ferrosys: reused.img: ext4 and btrfs each claim this image
hint: -t FAMILY reads the image as the family named, one of ext, fat, exfat, btrfs and apfs
```

`--json` lists every claim under `claims`. To ask whether one family claims the image, and as
which variant, use `-t FAMILY`: `detect -t btrfs reused.img` gives `btrfs`.

`inspect` and `extract` refuse such an image the same way, and each takes the same `-t` to read it
as the family you name. If that family doesn't claim the image, the run exits 8 and says nothing
about what the image does contain. `identity` refuses it too, and takes `-t ext`.

A boot signature is never enough to claim a FAT volume. The `0xAA55` at the end of sector 0 is on
every bootable sector ever written. That includes the master boot record of a disk whose
*partition* has an ext4 filesystem in it. An image is claimed as FAT only if the whole parameter
block is internally consistent. That check keeps a healthy filesystem of another family from being
claimed as FAT too.

`detect` tells you what an image *is*, not whether it's sound. An image with a quirk that
`inspect` would refuse still gets an answer here. An unrecognized image exits 8, because there is
no filesystem to have an opinion about.

## `identity`

`identity` changes what an existing ext filesystem is known by: its UUID, its volume label, or the
seed that its metadata checksums start from. It's the one command that writes to an image it did
not create. It's also the only one whose destination already has something in it that you want to
keep.

```console
$ ferrosys identity --uuid "$(uuidgen)" --label rootfs rootfs.img
3 superblock copies written, journal superblock updated
```

If another family claims the image as well, `identity` refuses it before it writes anything. The
other family's structures could be the filesystem that the image contains, and a rewrite would
write ext's fields over them. To say that ext is the filesystem to rewrite, use `-t ext`.

`identity` rewrites every superblock copy, both the primary and each group's backup. It also
rewrites the journal's own record of the UUID, so no copy is left with the old identity. Each copy
is patched in place. Every field that the change doesn't involve stays as it was, including the
ones this tool doesn't interpret.

It writes nothing until it has read every copy and every check has passed. So if it refuses, the
image is exactly as it was. The image is rewritten in place, a few bytes in each copy.

If a run is cut short partway through the writing, run the same command again to finish it. That
works whichever copies got to the disk, and after a power loss that can be any subset of them. The
second run leaves the image byte for byte as one uninterrupted run would have. The command reports
success only once the writes are on the disk.

The journal has its own copy of the UUID, and on most images a checksum over it. Linux sets
`csum_v3` on the log of any `metadata_csum` filesystem the first time it mounts one. So an image
that has ever been used has a crc32c that covers the whole journal superblock. Examples are a
rescue image that you are cloning, and a rootfs that was booted once and is now being re-stamped
for each device. `identity` computes the checksum again with the new UUID, so the kernel will
still load the log.

`identity` refuses a journal whose stored checksum doesn't match its contents, as it refuses a
damaged filesystem superblock. If it wrote a correct checksum over wrong bytes, a fault that a
checker finds would become one that it doesn't. It also refuses a journal whose first block is not
a journal superblock at all.

A filesystem that needs journal recovery is refused too. Recovery at its next mount would write
the journal's copy of the superblock back over the new identity. Mount it, or run `e2fsck`, first.
`identity` also refuses a filesystem whose journal has transactions in it but whose superblock
asks for no recovery. A superblock restored from a backup can leave it that way. Run `e2fsck` on
that one first.

You must give at least one of `--uuid`, `--label`, and `--set-checksum-seed`. Without one, there
would be nothing to write.

`--offset` and `--length` point it at a filesystem inside a whole-disk image, as in every command
that reads an image, and so does `--partition N`. It doesn't read or write anything past the end
of the region. If a filesystem is longer than its region, it's refused and left untouched.

This command rewrites ext identity fields. If you point it at a sound volume of another family, it
refuses, and says what the image contains with the word that `detect` prints. The volume is fine,
but the request doesn't apply to it. That is a different result from a damaged filesystem, and it
has a different exit code.

### The UUID as checksum seed: `--set-checksum-seed`

```console
$ ferrosys identity --uuid "$(uuidgen)" legacy.img
ferrosys: legacy.img: changing the UUID would invalidate every metadata checksum: this filesystem
has metadata_csum without metadata_csum_seed, so its checksums are seeded from the UUID
itself — set the checksum seed to keep them valid
$ ferrosys identity --uuid "$(uuidgen)" --set-checksum-seed legacy.img
1 superblock copies written, journal superblock updated, metadata_csum_seed set
```

Under `metadata_csum`, every metadata object in the filesystem has a checksum that starts from the
filesystem's seed. Those objects are each group descriptor, inode, bitmap, directory block, and
extent node. If `metadata_csum_seed` is set, that seed is a superblock field, and the UUID can
change freely. If it isn't, the seed *is* the UUID, so changing the UUID makes every checksum in
the image invalid at once.

`identity` refuses to do that. To change the UUID anyway, add `--set-checksum-seed`. It records
the seed that the current UUID gives and turns `metadata_csum_seed` on. The UUID can then change,
and every existing checksum stays valid. You have to ask for it because it sets an incompatible
feature. A kernel that does not know `metadata_csum_seed` will not mount the result.

Images that `ferrosys format` writes already have `metadata_csum_seed`, so this comes up only with
filesystems made elsewhere.

### Filesystems that refuse a new UUID

You can change the label of any of these filesystems, but two features rule out a new UUID
completely:

- `uninit_bg` without `metadata_csum`: each group descriptor has a checksum over the UUID, and
  nothing records a seed for it. Filesystems formatted before `metadata_csum` was a default have
  it.
- `stable_inodes`: the filesystem says that its UUID does not change, whatever its checksums start
  from.

## A round trip, end to end

```console
$ tar -cf rootfs.tar -C rootfs .
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
      --from-tar rootfs.tar rootfs.img
$ ferrosys inspect rootfs.img
$ ferrosys extract rootfs.img --to-tar - | tar -tv
```

Or use a directory tree at both ends, and take the size from the tree instead of giving one:

```console
$ ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir rootfs --owner 0:0 rootfs.img
$ ferrosys extract rootfs.img --to-dir unpacked --skip-privileged
```

Every time is UTC, printed as `YYYY-MM-DDTHH:MM:SSZ`, whatever the zone and the locale of the
machine the tool runs on.
