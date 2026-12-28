# The `ferrosys` command line

The `ferrosys-cli` crate ships one binary, `ferrosys`. It writes ext2, ext3, and ext4
filesystems, FAT12, FAT16, and FAT32 volumes, exFAT volumes, btrfs filesystems, and APFS
containers. It reports on them, reads their contents back out, and changes what an ext
filesystem is known by. It is the library's surface for anyone not writing Rust.

```console
$ ferrosys format  --size SIZE --uuid HEX --time SECS [options] OUT.img
$ ferrosys inspect [options] IMAGE
$ ferrosys extract [options] IMAGE (--to-tar F|- | --to-dir DIR | --cat PATH | --stat PATH | --list)
$ ferrosys detect  [options] IMAGE
$ ferrosys identity [options] IMAGE
```

This binary carries every family, APFS included, so `detect` and `inspect` identify an image
whatever it turns out to hold. The library's default build leaves APFS out, and a program
that wants one family turns the library's defaults off. `format -t` is where you say which
one to write.

Install it from the workspace:

```console
$ cargo install --path crates/ferrosys-cli
```

## Everything the image depends on is an input

Everything an image's bytes depend on is an input you supply, so two runs given the same
inputs write the same image, byte for byte. Reproducibility is the only mode the tool
has, and it is always on.

That has one consequence worth stating plainly: an identity is required, and `--time` is
required for every family whose format records an instant. Each family names its own
identity. That is `--uuid` for ext, `--volume-id` for a FAT, `--volume-serial` for exFAT,
`--fsid` for btrfs, and `--container-uuid` for APFS, beside each volume's own in `--volume`.
The tool mints neither an identity nor a time. Pipe an identity in
from a tool that does, and pass the time explicitly or set `SOURCE_DATE_EPOCH`:

```console
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 rootfs.img
$ SOURCE_DATE_EPOCH=1700000000 ferrosys format --size 512M --uuid "$(uuidgen)" rootfs.img
```

The directory-hash seed defaults to the UUID's bytes, so it too is an identity you
supplied. `--hash-seed` overrides it.

## Streams and exit codes

The standard output carries **exactly one artifact per run**: a report, a listing, a tar
stream, or one file's bytes. Everything else — a format's summary, warnings, errors —
goes to the standard error. So `ferrosys extract img --to-tar - | tar -t` never has a
summary line spliced into its input, and `ferrosys inspect --json img > report.json`
never has a warning in it.

The exit codes mirror `e2fsck`'s. The line between 4 and 8 is whether an opinion about a
filesystem could be formed at all:

| Code | Meaning                                                              |
| ---- | -------------------------------------------------------------------- |
| `0`  | The command did what it was asked, and any filesystem it read is sound. |
| `1`  | The command did what it was asked, by reading the filesystem on past what `--strict` refuses, or by a copy of its superblock, or by reading deleted files that are not all there, or whose clusters are not all known to be free, or the content of files no path reaches. |
| `4`  | A filesystem was read, and it is bad. Or a run wrote or read an image that is not the one `--check-manifest` records. |
| `8`  | The command could not be carried out. The host got in the way, the bytes are no filesystem, a cap stopped a read, or the request is beyond the build or family. |
| `16` | The command line could not be understood.                              |

## A read leaves the image as it was

`detect`, `inspect` and `extract` open the image to read it and for nothing else. An ext
filesystem whose journal needs replaying is replayed in memory, where a mount would write the
result back. A manifest or an archive that would be written over the image is refused.

The tests hold this for every option of the three commands. They run over each family, and
over volumes a kernel left as a crash does. After each run the image has the bytes, the length
and the times it had before.

`format` writes the image it makes, and `identity` rewrites fields of the one it is given.

## `format`

```console
$ ferrosys format --size 512M --uuid f0e17055-0000-4000-8000-000000000000 \
      --time 1700000000 --from-tar rootfs.tar rootfs.img
```

The image streams out through the library's streaming writer, which touches only the
blocks the filesystem uses. The file therefore stays sparse, and the tool writes a
filesystem far larger than memory.

### Where the contents come from

`--from-tar FILE` and `--from-dir DIR` are the two sources. Without either, an ext
filesystem holds only `/lost+found`, and every other family an empty root. Giving both is a
usage error, since nothing here decides the rules for a merge.

**`--from-tar FILE`** reads an uncompressed tar archive. A named file is left on disk, and
each member is read as its file is placed, a mebibyte at a time. Peak memory therefore does
not grow with the archive. `--from-tar -` reads the standard input, which cannot be sought
back over and so is held whole. That is the one case where a large archive needs the
memory to match, and the one that carries a size cap. A stream past four gibibytes is
refused, and naming the archive as a file is both the way past it and the cheaper route.

A compressed archive is named as such rather than reported as malformed tar:

```console
$ gunzip -c rootfs.tar.gz | ferrosys format ... --from-tar - rootfs.img
```

**`--from-dir DIR`** walks a directory tree on this machine. `DIR` itself becomes the
filesystem root. Modes, ownership, all three times, symlinks, hard links, device, FIFO and
socket nodes, and extended attributes with their POSIX ACLs all come across. Each file is
read as it is placed, a mebibyte at a time, so a file costs one mebibyte of memory however
large it is.

The walk records Linux inode metadata and Linux extended attributes, so it runs on Linux
alone. So do `--volume-from-dir` and `extract --to-dir`. A binary built elsewhere refuses
each by name and exits 8, having opened nothing. Everything else in the tool is the same on
every platform: an empty filesystem, `--from-tar`, `inspect`, the rest of `extract`,
`detect`, and every geometry option.

The walk records the uid and gid the host files carry, which for a build that does not run
as root is that user's own. Use **`--owner UID:GID`** to replace them, and a rootless
build almost always wants `--owner 0:0`:

```console
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir staging/rootfs --owner 0:0 rootfs.img
```

**A root file system provisioned in a user namespace** holds files of many owners, as a
distribution's root does. On the host those owners are your own uid and your subordinate ids.
The root's uid 0 is your uid, and its uid 1000 is one such as 100999. A walk from outside the
namespace records those host ids. `--owner 0:0` gives every file to root, the ones that belong
to another user included.

Such a walk also stops at a file you cannot read, names it, and exits 8. A setuid program its
own mode keeps private, such as Alpine's `/bin/bbsuid`, is one.

Read the tree from inside the namespace and both come out right. `fcage`, from
[ferroday-cage](https://github.com/gregordinary/ferroday-cage), archives a root it provisioned
with the owners the root means:

```sh
fcage --export-rootfs rootfs --export-to rootfs.tar
ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-tar rootfs.tar rootfs.img
```

That archive leaves out device nodes, FIFOs and sockets. To keep them, or for a root another
tool provisioned, run the walk in a namespace that maps the same ids. `unshare` from
util-linux makes one from your subordinate range:

```sh
unshare --map-root-user --map-auto \
      ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir rootfs rootfs.img
```

`extract --list` shows the owner of every entry, so it says whether the ids are the root's.

### Sizing the image to its contents

`--size auto` works the size out from what goes in the filesystem, instead of being told:

```console
$ ferrosys format --size auto --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

It plans candidate sizes and places the contents into each. The size it settles on is
therefore one that formats, and one allocation unit less does not. Nothing is written while
it searches, so a size that cannot be found leaves the destination untouched like any other
planning failure. Pair it with `--dry-run` to learn the number without writing anything at
all.

It works for every family, and each measures itself in its own unit. An ext filesystem and
an APFS container are searched a block at a time. A FAT volume, an exFAT volume and a btrfs
are searched a sector at a time. A cluster or a chunk is derived from the size there, rather
than given.

A filesystem that just holds something has nothing left in it. That is right
for an image that will only be read, and useless for one that will be written to.
`--slack` says how much must stay free:

```console
$ ferrosys format --size auto --slack 20% --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
$ ferrosys format --size auto --slack 64M --from-dir staging \
      --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

The share is of the finished filesystem, measured in the room each family leaves free. That
is blocks for ext, and clusters for FAT and exFAT. On btrfs it is room for file data, as
`df` reports it, and on APFS the blocks macOS lets any user write. So `--slack 20%` is what
`df` reports as 80% used. On ext the super-user reservation (`--reserved-percent`) is
separate accounting over the same blocks, so an unprivileged writer sees 15% of it at the 5%
default. `--slack` belongs to `--size auto` and is a usage error over a size that was named
outright, which has no room to find.

On btrfs the share is room for file data, as `df` reports it. That is the space left in its
data chunks, and the device space no chunk claims shared out between the data profile's
copies.

On FAT a share can leave a volume unchanged where a byte figure does not. FAT32 needs 65525
clusters whatever it holds, so a small tree already lands on a volume that is almost
entirely free. Only `--slack 200M` and the like ask for more than that floor already gives.

On a small image the floor is often the journal rather than the contents. A log costs
about 4 MiB whatever goes in the filesystem, so `--size auto -t ext2` is what fits a
boot partition to what it holds.

### The destination must be a regular file

A format writes only the blocks the filesystem uses, and extends the file to its full size
with a single byte at the end. Every byte it does not write must already read as zero,
which a new regular file guarantees and a block device does not. Formatting a device would
leave whatever it held interleaved with the new filesystem, so the tool refuses.

### A file already at the destination is kept

A mistyped path can name another image. So `format` refuses a path something already holds,
before it plans anything. `--force` is how a run says the file there is to be
replaced:

```console
ferrosys format --force --size 512M --uuid "$(uuidgen)" --time 1700000000 rootfs.img
```

The replacement is a *new* file. Its mode comes from this process's umask. Any ownership,
ACLs, or extra hard links the old file carried do not survive. A symbolic link at the path is
replaced itself, and the file it leads to stays as it is. The new file is made in the image's
directory, so the run needs to be able to write there.

### A failing run leaves the destination alone

The source is parsed, the geometry planned, and the inode model built and checked first. The
image is then written to a temporary file beside the destination. It takes the destination's
name last: once the whole of it is on the disk, and the manifest and the `--json` receipt are
written. A run that fails at any point leaves the path as it was, and removes the temporary
file. While `--force` replaces an image, the disk holds both.

A run stopped by a signal leaves the path as it was too, and the temporary file beside it. Its
name is `.ferrosys-`, sixteen hexadecimal digits, and `.tmp`. No later run removes it, since
another run can be writing one like it. It is yours to delete once no run is writing in that
directory.

An archive named by path and a walked tree are read while the image is written. A destination
that is one of those files is therefore replaced only once it has been read.

`--dry-run` reports the geometry the command would realize and writes nothing. What is
already at the path is nothing to it, so `--dry-run` and `--force` do not combine.

### Geometry the command line names, and geometry it does not

A family's layout can be decided by more than its size. Where it is, the choice is spelled
out for the family that records it in its own superblock and reads it back as identity.
btrfs takes `--sector-size`, `--node-size`, `--checksum`, and the two replication profiles.
ext takes `--block-size` and `--inode-size` for the same reason, and APFS takes
`--block-size`.

FAT and exFAT derive their cluster size, table count, reserved sectors, and root capacity
from the volume's size, by the rules their reference formatters use. The command line does
not offer to override them. The library does. A caller can pin a cluster size, a sector
size, an OEM name, a boot sector, or a FAT volume's disk geometry. That caller builds a plan
request directly and formats through the crate. What comes out of either route is the same
filesystem.

### Choosing a filesystem

`-t` (or `--type`) selects which filesystem to write: `ext2`, `ext3`, `ext4` (the default),
`fat12`, `fat16`, `fat32`, `exfat`, `btrfs`, or `apfs`. It names the family as well as the
variant.
Each family takes its own identity and its own options, and an option belonging to another
one is refused by name rather than passed over. A line that named two families has said two
things that cannot both be honored, and is told so.

`exfat` is one word where the others are three, because the format has one revision and
every volume records it. The family is the finest answer there is, so there is no variant
to choose between. `btrfs` is one word because what varies between two btrfs filesystems is a
feature word and a geometry, and both are options. `apfs` is one word for the same kind of
reason. What varies between two containers is a block size, a release profile and their
volumes, and each is an option.

Within the ext family it seeds the whole feature set from that profile's baseline. The `-O`
list and the geometry options layer on top, exactly as they do for `mke2fs -t`:

```console
$ ferrosys format --size 256M --uuid "$(uuidgen)" --time 1700000000 -t ext2 rootfs.img
$ ferrosys format --size 256M --uuid "$(uuidgen)" --time 1700000000 -t ext3 rootfs.img
```

An image is judged by the features it carries, not the profile it started from, so the two
compose freely. `-t ext2 -O has_journal` writes exactly what `-t ext3` does, which is a
journal over the ext2 baseline, and `ferrosys inspect` labels either one `ext3`. The order
of `-t` and `-O` on the line does not matter. The profile is always the base, and `-O`
always layers on top.

### Feature words

Features are named on disk, and `-O` turns them on and off left to right over the selected
profile (ext4 unless `-t` says otherwise):

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 \
      -O ^has_journal,^orphan_file,^metadata_csum_seed,^metadata_csum small.img
```

That clears the journal and the checksums, and leaves the rest of the profile intact.
`extent`, `64bit`, `flex_bg`, `huge_file`, `dir_nlink`, and `extra_isize` are all still
set. The image is therefore an ext4 one without a journal, and `ferrosys inspect` labels
it `ext4`.

`-t ext2` is not a shorthand for a list of `^` words. It selects a different base, and
reaching that base by clearing words means clearing every ext4-layer word, `extent`
included. Name the profile you want, and layer `-O` on top of it.

A combination that must never reach disk is refused by name. Dropping `has_journal` while
`orphan_file` remains is one, since the orphan file's entries are journaled. That is why
the line above clears both.

The same rule covers what the source holds, because a feature word is a promise about the
structures the filesystem carries. Two examples are refused by name and by path. Dropping
`ext_attr` from a source whose entries have extended attributes is one. Dropping
`large_file` from one holding a file of 2 GiB or more is the other. `--accept-loss
extended-attributes` builds the first anyway: it drops every attribute, and the summary
counts the entries that lost one. The second is refused whatever is accepted.

`^large_file` at the 4096-byte block size is refused on its own, before any source is read.
The resize inode a growable filesystem carries is itself a file that large.

`-O` reads btrfs's feature words too, in btrfs's own vocabulary — the words its tooling
takes and `ferrosys inspect` prints back, which are not ext's:

```console
$ ferrosys format --size 1G --fsid "$(uuidgen)" --time 1700000000 -t btrfs \
      -O ^block-group-tree old-kernel.img
```

That is the one most worth naming. A filesystem carrying `block-group-tree` needs a kernel
of 6.1 or newer. Clearing it is how you write an image for an older one.

The grammar is the same in both families. A bare word sets a feature, `^` clears it, and
`none` starts from nothing. The list applies left to right. The vocabularies are disjoint,
so a word belonging to the other family is refused rather than quietly ignored. A feature
this tool does not write is refused by name, and so is one whose prerequisites were not
asked for. `block-group-tree` rests on `free-space-tree` and `no-holes`, so clearing either
of those means clearing it in the same list.

Six btrfs words follow from something else. Every record is written in the form
`mixed-backref` and `skinny-metadata` name, so a list that leaves either cleared is refused.
A list that begins with `none` therefore names both. The option `--metadata-uuid` sets
`metadata-uuid` and `--default-subvol` sets `default-subvol`. Either word named without its
option is refused.

The word `free-space-tree-valid` is carried wherever `free-space-tree` is. The word
`big-metadata` is carried by every filesystem, and a list that clears it changes nothing.

Clearing `extref` suits a tree whose files each have few names in one directory. The names
of one file in one directory go in one record, and `extref` is the record that holds the
ones past it. A tree that needs that record is refused under a list that clears the word.

### ext geometry and defaults

#### `--grow`

`--grow` sizes the reserved descriptor blocks that let the filesystem grow online without
relocating its descriptor table. It defaults to `max`, which reserves as much as the format
allows within 1/64 of the filesystem for each copy. `--grow 4G` reserves exactly enough to
reach a known target, and `--grow none` reserves nothing. What is reserved belongs to the
`resize_inode` feature, so with `-O ^resize_inode` nothing is, and a run that names `max` as well
is refused.

A target the reservation cannot reach from the filesystem's size is refused. The blocks hold
descriptors for a fixed number of groups past the ones there are. At a 1024-byte block that is 32
GiB of growth, or 64 GiB without `64bit`. `--size auto` sizes for the contents, and refuses such
a target as a named size does.

The reservation has a copy beside the superblock and each of its backups, so it costs its
size times the copies. At a 4096-byte block, `max` costs 1.6% of a filesystem of one group,
which is 128 MiB or less. It costs 3.1% of one of two or three groups, 2.0% at 1 GiB and 0.8%
at 4 GiB. [Resize-safe geometry](./design/resize-safe.md) has the table.

The cost is at most 1/32 of the filesystem. `max` keeps every group `none` keeps. It reserves
only what a short last group has room for beside its own metadata.

#### `--block-size` and `--inode-size`

`--block-size` and `--inode-size` set the two sizes every other ext number is derived from.
A block is 1024, 2048, or 4096 bytes, and 4096 by default. An inode is a power of two from
128 up to the block size, and 256 bytes by default. The inode size is therefore the choice
that decides which times an image can carry.

A 128-byte inode holds a whole second from 1901 to 2038 and no creation time. A time outside
that is refused. A creation time, or a fraction of a second, is refused until `--accept-loss
birth-time` or `--accept-loss time-precision` names its loss.

A host's times carry fractions. A `--from-dir` tree fits a 128-byte inode with
`--accept-loss time-precision`, which keeps each time's own second, or with `--fixed-time`,
which writes every time as one second.

#### `--journal`

`--journal N` sizes the journal in filesystem blocks, and `--journal auto`, the default,
sizes it from the filesystem. The journal is a real file and costs its size in free space,
which is four mebibytes of a sixteen-mebibyte filesystem. `-t ext2` writes none, and is the
way to spend that space on contents instead. `N` is from 1024 to 10240000, the bounds `mke2fs`
documents. A size given for a filesystem with no journal is refused.

#### `--errors`

`--errors` sets what a kernel does when it detects an error in the filesystem. `continue`
notes it and carries on, `remount-ro` remounts read-only, and `panic` stops the machine. It
defaults to `continue`, which is the kernel's own default.

#### `--fixed-time`

`--fixed-time` forces every inode's times to one instant, whatever the source recorded. It
is for the image whose contents came from a tree whose timestamps are not reproducible.
`--time` alone stamps the filesystem, and this stamps everything in it.

#### `--hash` and `--hash-signedness`

`--hash` and `--hash-signedness` decide how a directory's names are hashed for its index.
The hash is `half_md4` by default, and `tea` and `legacy` are the alternatives. The
signedness decides whether a name's bytes are read as signed or unsigned, and it is
unsigned by default. That is what makes the hash independent of the host. A `char` is
signed on one architecture and unsigned on another. A directory hashed one way is not
readable by a kernel hashing the other.

An image records which it is, and `inspect` prints it. An image recording neither is shown
as `unrecorded`. Its names were hashed the way the machine that wrote them read a byte. So
every read here takes such a directory entry by entry, and finds each name it holds.

#### `--label`

`--label` names the filesystem, up to sixteen bytes. A longer label is refused rather than
truncated, so the name a filesystem carries is the one that was asked for:

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 --label rootfs fs.img
```

#### `--inodes` and `--bytes-per-inode`

`--inodes` and `--bytes-per-inode` set how many inodes the filesystem has, overriding the
count the size alone would choose. `--inodes 20000` names the count directly.
`--bytes-per-inode 16384` names the density it is derived from, which is one inode for
every so many bytes. The two share one setting, and the last given wins. A density that
would need more inodes in a group than its one-block bitmap indexes is refused rather than
quietly reduced.

A named count is a target, not a floor. It is spread across the groups. Each group's share
is rounded up to fill whole inode-table blocks, and then down to a multiple of eight. The
group's inodes therefore end on a byte boundary in the inode bitmap. That is the same
`s_inodes_per_group` `mke2fs` derives for the request.

The rounding meets or exceeds the request wherever an inode-table block holds a multiple of
eight inodes. Where a block holds fewer than eight, the multiple-of-eight step can leave
the realized total a few inodes short. That is the 1024-byte block at the default 256-byte
inode, and the 2048-byte block once `--inode-size 512` halves how many fit. `ferrosys
inspect` reports the count the filesystem actually carries.

#### `--reserved-percent`

`--reserved-percent` sets the share of blocks held back for the super-user, from 0 to 50,
with up to two decimal places. `--reserved-percent 1.5` reserves 1.5%. It defaults to 5.
The count is exact, `floor(blocks × percent)` in integer arithmetic, so a filesystem's
reservation is reproducible to the block.

#### What an ext filesystem has no field for

An ext filesystem holds most of what a source states. What it has nowhere to put stops the
build, and `--accept-loss` is how you name what can go.

The first is an extended attribute outside ext's namespaces. ext stores an attribute's
namespace as an index and the rest of the name as text. The namespaces
with an index are `user.`, `trusted.`, `security.` and `system.`. A tree walked off a Linux
host carries only those. A tar archive made on another system can carry others. A build
from `from-a-mac.tar` holding one stops, and names the entry and the attribute:

```text
ferrosys: entry /notes.txt carries the extended attribute com.apple.quarantine, which is
outside the namespaces ext stores (user., trusted., security., system.)
```

Use `--accept-loss extended-attributes` to build anyway. The build then drops each such
attribute and keeps every other attribute of the entry. It counts the entries that lost one
in the summary, in the same table a FAT build prints:

```console
DIRECTION  PROPERTY             ENTRIES
dropped    extended-attributes  1
```

`system.data` is the one name inside those namespaces that ext keeps for itself: it is where
an inode keeps a small file's content. An attribute of that name is refused and dropped the
same way. So is every attribute of a build under `-O ^ext_attr`.

The others are a question of `--inode-size 128`. An inode that small ends before the birth
time, and before the part of a time below a second. `--accept-loss birth-time` drops the
first. `--accept-loss time-precision` keeps the whole second of every time and drops the
rest.

A build that lost nothing says `nothing dropped or synthesized`. ext holds the other
properties a tar archive or a host tree states, so naming them changes nothing here.

Two refusals stand whatever you accept, since no property names them. One is a time outside
the years the inode's fields reach. The other is a set of attributes longer than an inode and
one block hold.

#### `--json`

`--json` prints the geometry the format realized on the standard output:

```console
$ ferrosys format --size 64M --uuid "$(uuidgen)" --time 1 --json fs.img
{"schema":4,"family":"ext","variant":"ext4","uuid":"f0e17055-...","volume_name":"",
 "created":1,"features":[...],...}
```

Every JSON document this tool writes opens with the same `"schema"` field. The shape is a
contract of its own that no command-line signature describes, so it names its own version.
The receipt carries what the build lost under `fidelity`, as every family's does. It also
carries `free_blocks` and `free_inodes`, read back from the filesystem that was just written. A format's overhead is otherwise invisible, and on a small image it
is most of it. On a `--dry-run`, where no filesystem was written to have them, both are
`null` and `"written"` is `false`.

#### `--manifest` and `--check-manifest`

The arguments, the source and the tool's version decide the image, byte for byte. `--manifest
FILE` writes down both ends once the image is written, one JSON object a line. `-` writes them
to the standard output:

```console
ferrosys format -t fat32 --size 64M --volume-id 1A2B-3C4D --time 1700000000 \
    --from-tar tree.tar --manifest esp.manifest esp.img
```

`esp.manifest` then reads:

```text
{"schema":1,"ferrosys":"0.11.0"}
{"arguments":["-t","fat32","--size","64M","--volume-id","1A2B-3C4D","--time","1700000000",...]}
{"entry":{"path":"/etc","type":"directory","mode":493,"uid":0,"gid":0,...}}
{"entry":{"path":"/etc/hostname","type":"file",...,"size":4,"sha256":"9d8f48db...",...}}
{"image":{"bytes":67108864,"sha256":"05037a71..."}}
{"receipt":{"schema":4,"family":"fat","variant":"fat32",...}}
```

The first line names the manifest's shape and the tool's version. `arguments` holds the
arguments that asked for the image, as given. It leaves out the destination, `--json`,
`--force` and the two manifest options, none of which changes the image. Where
`SOURCE_DATE_EPOCH` supplied the time, an `environment` line records it.

Each entry of the source follows in path order, with its metadata and its content's SHA-256.
An entry names its fields as `extract --list --json` does. A tree an APFS volume after the
first holds is listed with its slot under `source`, and a firmlink list by its SHA-256. `image`
is the image's length and SHA-256, and `receipt` is what `--json` prints.

`--digest md5,sha1` records either or both beside each SHA-256, as fields of their own. Many
records name a file by its MD5 or SHA-1, and these match one. Two files with one MD5 or one
SHA-1 can be made, so the SHA-256 is what holds an image to its manifest.

The manifest is a file of its own, and a FILE the run reads is refused by any name. That is the
image, an archive the run reads, a file of a tree it walks, and the firmlink list. A file already
at FILE is refused like one at the image's path, and `--force` replaces both. Where FILE is a
link, the file it leads to is the one replaced, and the link stays.

The manifest is written before the image takes its name. A run that cannot write one fails, and
the file at the image's path is as it was. So is the file at FILE where the image cannot take its
name.

`--check-manifest FILE` holds a run to a manifest. It opens FILE before anything else, and
refuses one that does not open as a manifest does. It writes the image as the arguments say. Then
it compares the manifest this run would write with FILE, line by line. So a recipe and its manifest can be
kept, and the image made again wherever it is needed:

```console
ferrosys format ... --check-manifest esp.manifest esp.img
```

Where `esp.img` is there from an earlier run, `--force` replaces it.

Run over a tree whose `/etc/hostname` changed, it says on the standard error:

```text
ferrosys: esp.manifest: the image and what it was made from are not what it records, in 4 lines
- {"entry":{"path":"/etc/hostname",...,"sha256":"9d8f48db...",...}}
- {"image":{"bytes":67108864,"sha256":"05037a71..."}}
+ {"entry":{"path":"/etc/hostname",...,"sha256":"175cc6f3...",...}}
+ {"image":{"bytes":67108864,"sha256":"76ef8af7..."}}
```

A line marked `-` is in FILE and not in this run's manifest, and one marked `+` is the other way
round. Up to a mebibyte of them is named, and the rest are counted. A line that differs is a
failing verdict, and the run exits 4. The image is written either way.

The first line is one of those compared, since another version of the tool can write another
image. The arguments are compared as given, so a path among them is compared as typed: run the
recipe from the same directory. A manifest records no checker's verdict and no right to
redistribute the image. Those are yours to keep beside it.

### Writing a FAT volume

An EFI System Partition is FAT and has no alternative, so it is the case this family exists
for:

```console
$ ferrosys format -t fat32 --size 512M --volume-id "$(od -An -N4 -tx1 /dev/urandom | tr -d ' ')" \
      --time 1700000000 --label ESP --owner 0:0 \
      --accept-loss change-time,time-precision --from-dir esp-staging esp.img
```

`--volume-id` is this family's identity. It is a 32-bit serial number, taken as eight hex
digits in either the bare form or the dashed one every tool prints (`1A2B-3C4D`). It is a
separate option from `--uuid` rather than four bytes cut from one. A value silently
narrowed is a value you did not choose.

The type is what the geometry must *derive to*, not what gets written down. Nothing in a
FAT volume records which of the three it is, and every driver counts the clusters and
compares against two thresholds. So `-t fat32` on a size that cannot reach a FAT32 cluster
count is refused rather than written as a FAT16 wearing a FAT32 label.

The command line names a type outright. The library additionally offers the type the
geometry reaches on its own, and a FAT32 volume below the cluster count the specification
sets for one. That is a shape every mainstream driver reads and no specification blesses.
Asking for it is therefore explicit, and the command line does not ask.

`--label` goes through this family's own rules: eleven ASCII characters, upper-cased. The
field holds bytes of an OEM code page the volume does not record. So a label is held to the
characters every code page spells alike. A label the field cannot hold is refused rather than
truncated, as on the ext side. `--label ""` writes a volume with no label, and a label
beginning with a space is refused, as `mkfs.fat` refuses one.

So is a `--time` the format cannot hold. A FAT directory entry represents 1980-01-01 through
2107-12-31 at a two-second granularity. An instant outside that is refused rather than
written as a plausible-looking one inside it.

#### What a FAT volume cannot carry, and why the build stops

A FAT directory entry holds a name, one attribute byte, three coarse timestamps, a first
cluster, and a length. There is no field for an owner, a group, or permission bits. There
is none for a symbolic link, a second name for a file, a device number, or an extended
attribute. So a build that would drop any of those **fails and names the entry and the
property**. `--accept-loss` is how you name the ones that can go:

```console
$ ferrosys format -t fat32 --size 512M --volume-id 1A2B3C4D --time 1700000000 \
      --from-dir staging esp.img
ferrosys: /EFI: a FAT volume cannot carry the ownership of this entry
```

Refusing is the default because the alternative is worse than inconvenient. A root
filesystem written to FAT with silent mode loss is a security bug wearing a convenience
feature's clothes. No report after the fact makes that acceptable.

A property counts as lost when the *value* does not survive, rather than when the format
has no field for it. That distinction is what keeps the acknowledgement meaningful. A read
of a FAT image fills an owner and a mode in from `--assume-owner` and `--assume-modes`,
which default to root and `0644`/`0755`. A root-owned tree of conventionally moded files
therefore goes in, comes back unchanged, and loses nothing by them.

Two losses a tree walked off a host always takes:

- `change-time`, because the format records no change time on anything. A build stops
  until this one is named.
- `time-precision`, because it stores a write time to two seconds and an access time to the
  day. This one is counted in the summary and stops nothing, so naming it says the rounding
  was expected.

So `--accept-loss change-time` is the realistic minimum for `--from-dir`. Properties are
named one by one on purpose. A caller who accepted losing permission bits must not thereby have accepted
every symbolic link in the tree disappearing. That is the surprise the option exists to
prevent. `--accept-loss all` is the deliberate exception, and it covers a property a later
version names as well.

Set `--assume-owner` and `--assume-modes` to whatever the extraction will use, so the two
ends of a round trip agree about what survived. What the build did cost is the last thing
the summary prints, in the same words `--accept-loss` reads:

```console
DIRECTION  PROPERTY             ENTRIES
dropped    time-precision       4
dropped    change-time          4
```

A build that lost nothing says `nothing dropped or synthesized` rather than printing an
empty table, so silence never has to be interpreted.

### Writing an exFAT volume

An SDXC card specifies exFAT, and every current desktop operating system reads one as it
ships. This is the family for a card or a stick that has to be read somewhere else:

```console
$ ferrosys format -t exfat --size 8G \
      --volume-serial "$(od -An -N4 -tx1 /dev/urandom | tr -d ' ')" \
      --label MEDIA --owner 0:0 \
      --accept-loss change-time,time-precision --from-dir card-staging card.img
```

`--volume-serial` is this family's identity. It is the `VolumeSerialNumber` both boot
regions record, taken as eight hex digits in either the bare form or the dashed one every
tool prints. It is an option of its own, as FAT's `--volume-id` is, because each is a field
of its own format. The two have one width and hold separate values.

There is no `--time` here, and the absence is the format's. An exFAT volume records no
instant of its own anywhere. Every time on it belongs to an entry, and comes from the
source that named it. The flag is refused for this family, the way every option of a family
that was not named is.

`--label` goes through this family's own rules again. It takes up to eleven UTF-16 code
units, which is eleven *characters* rather than eleven bytes for anything outside ASCII.
It takes text rather than bytes. The format stores a label as code units, so there is
no encoding to guess for bytes that are not text. As everywhere else, a label the field
cannot hold is refused rather than truncated.

This family does two things its neighbor cannot. A **name is stored whole**, up to 255
UTF-16 code units, in the case it was given, with no second shortened name derived beside
it. What goes in is therefore what a listing shows. A lookup also folds through the
**volume's own up-case table**. A path in any case therefore reaches the entry a driver
reading the same volume would reach:

```console
$ ferrosys extract card.img --cat /DCIM/IMG_0001.JPG
$ ferrosys extract card.img --cat /dcim/img_0001.jpg   # the same file
```

`--size auto` sizes the volume to hold the contents. Its cluster is the
conventional one for the size it settles on, which grows at 7 MiB, past 256 MiB and past
32 GiB. A tree of many small files that fits below one of those steps is fitted there. Past
each of the first two steps a small file takes eight times the room, and past 32 GiB four
times.

#### What an exFAT volume cannot carry

The same properties a FAT volume cannot, for the same reason. An entry set records a name,
five attribute bits, three times, and two lengths. It has no field for an owner, a group, or
permission bits. It has none for a symbolic link, a second name for a file, a device number,
or an extended attribute.

`--accept-loss`, `--assume-owner` and `--assume-modes` mean exactly what they mean for FAT.
A build that would lose something you have not named fails, and says which entry and which
property.

What differs is how much *time* survives, and it is worth knowing before choosing between
the two families. exFAT records a creation and a modification time to ten milliseconds, and
each of its three times with a UTC offset. FAT records a write time to two seconds, an
access time to the day, and no zone at all. A volume this tool writes says its times are UTC
rather than leaving a reader to guess a locality. A host tree still loses `time-precision`,
because exFAT's access time is two-second granular like FAT's. It loses far less of it.

### Writing a btrfs filesystem

Fedora and openSUSE default to btrfs, and both lay out subvolumes rather than one flat tree.
This is therefore the family for a distribution root image, and the layout is the point
rather than a refinement:

```console
$ ferrosys format -t btrfs --size 8G --fsid "$(uuidgen)" --time 1700000000 \
      --label fedora --owner 0:0 \
      --subvol "$(uuidgen):/@" --subvol "$(uuidgen):/@home" --default-subvol /@ \
      --from-dir root-staging root.img
```

`--fsid` is this family's identity. It is the id `blkid` reports, and the id a `UUID=` line
in `/etc/fstab` names. It is taken as 32 hex digits in either the bare form or the dashed
one. It is an option of its own, as ext's `--uuid` is, because each is a field of its own
format.

**A btrfs records five identifiers**, and the other four have options of their own.
`--metadata-uuid` is the id every tree block is stamped with, where it is to differ from the
visible one. That is what lets the visible id change later without rewriting every block,
and what a filesystem records as a feature bit in that state.

`--chunk-tree-uuid`, `--device-uuid`, and `--subvolume-uuid` are the chunk tree's, the
device's, and the top-level subvolume's. Each defaults to zero, which is a legitimate value
and an obviously unset one. None of them is derived from another. A filesystem whose bytes
you can reproduce is one that states all five. A value this tool invented would be a value
you could not state.

`--subvol [ro:]UUID:PATH` makes the source directory at `PATH` the root of a subvolume of
its own. It is repeatable, and **each needs its own identifier**. The filesystem's UUID tree
is keyed by them, so two subvolumes sharing one would produce a tree with a repeated key.
The command line says so by name, rather than letting the writer discover it. `ro:` in front
makes one read-only. The identifier leads and the path is everything after it, so a path can
contain a colon.

`--default-subvol PATH` says which subvolume a mount that was told none lands on. Without it
a mount lands on the top-level tree every btrfs starts with, which `subvolid=5` names. That
is rarely what a root image wants:

```console
# mount -o subvol=@ root.img /mnt        # what --default-subvol /@ makes the default
```

A subvolume root is still a directory. The source declares it as one and `--subvol` says how
to lay it out, which is why the same staging tree feeds every family unchanged. A hard link
cannot span two subvolumes, and no btrfs holds one. A source naming one is refused rather
than silently written as two files.

`--label` is up to 255 bytes, taken as they come. The superblock's label field records no
encoding, so what you supply is what every reader of the image sees. A label the field
cannot hold is refused rather than truncated, as everywhere else.

The geometry is five options. `--sector-size` is the smallest addressable unit of file data,
and `--node-size` is the size of a tree block. Each is a power of two from 4K to 64K, or
`auto`, the default: 4096 for the sector size and 16K for the node. The node size decides
how much a leaf holds, and so how large a file can be before it stops fitting inside the
metadata.

`--metadata-profile` and `--data-profile` say how each kind of block group is replicated.
`dup` writes two copies on the one device, which is what protects the trees against a bad
sector, and `single` writes one. Metadata defaults to `dup` and data to `single`, which is
what the format's own tooling does on one device.

`--checksum` is the algorithm every checksum on the volume is in, of the metadata and of
every sector of file data. It is `crc32c`, the default, or `xxhash64`, `sha256`, or
`blake2b`. A kernel verifies each one as it reads. The checksums of file data take four
bytes a sector under `crc32c`, eight under `xxhash64`, and thirty-two under the other two.
A volume that holds a tree under the first can therefore be too small for it under the
last. `--size auto` sizes for the algorithm named.

Unlike the other three families, **nothing is lost on the way in**. btrfs has a field for
every property a source states:

- An owner and a group.
- A full mode.
- A link count.
- A device number.
- Four timestamps, each to the nanosecond.
- As many names per object as you give it.
- An extended attribute, as a record of its own.

`--accept-loss` is therefore not an option this family takes, and a build here never refuses
a tree for what it cannot hold. The format summary says so in a line rather than by silence.

`--size auto` sizes the filesystem to hold the contents, never below the minimum
of its profiles.

The smallest a btrfs can be is 109 MiB at the default profile pairing, and 45 MiB at
`--metadata-profile single`. A volume below whichever applies is refused with the number it
would have taken.

#### Two btrfs images from one directory can differ, and it is the directory that changed

Everything above holds the general rule: the same inputs write the same bytes. What is worth
knowing for this family in particular is what counts as *the same inputs* when the input is a
host directory tree.

Walking a tree reads its files, and on a filesystem that records access times, reading a
file updates that file's access time. btrfs stores an access time to the nanosecond, as
ext4 and APFS do, so an image built from the tree shows the change. Two `--from-dir` builds of one
tree, run one after the other, can differ by a millisecond in every entry's `atime`. The
tool read no clock. The tree it was pointed at was not the same tree twice.

If images have to be byte-identical across runs, give the build a source that reading does
not change. `--from-tar` is one, and its member times are in the archive. Mounting the
staging tree `noatime` is another, and so is stamping the tree's times before each build.

Every other input is already fixed. `--time` and the five identifiers are values you state,
and nothing else in the tool reads anything but the source.

### Writing an APFS container

APFS is the filesystem of every Mac, and of the RAM disk an Apple kernel roots on. A
container is a pool of blocks shared by its volumes, each a filesystem with a name and an
identifier of its own:

```console
$ ferrosys format -t apfs --size auto --slack 8M --time 1700000000 \
      --container-uuid "$(uuidgen)" --volume "case-sensitive:$(uuidgen):ramdisk" \
      --owner 0:0 --from-dir root-staging ramdisk.img
```

`--container-uuid` is this family's identity: the identifier the container superblock
records. It is an option of its own, as each family's identity is, because it is a field of
this format. Every volume in the container records an identifier of its own beside it.

**A volume is one directive**, `--volume [KIND:]UUID:NAME`, carrying all three things a
volume has: how it compares names, its identifier and its name. It is repeatable, and each
volume takes the next slot. The first holds the contents, and every other one holds what
`--volume-from-dir` gives it, or only its root directory. Each needs its own identifier,
apart from the container's, and a line where two share one is refused. The identifier leads
and the name is everything after it, so a name can contain a colon: UTF-8, up to 255 bytes.

`KIND` is `case-insensitive`, the default and what macOS formats, or `case-sensitive`. Those
are the words `inspect` prints for a volume. Either kind compares a name by its canonical
decomposition, so two spellings of one accented letter are one name. A source holding two
names its volume compares as one is refused, naming both. A Linux tree holding `Makefile` and
`makefile` is written to a `case-sensitive` volume.

A container has one volume slot for every 512 MiB of it or part of 512 MiB, fixed when it is
formatted. Two volumes therefore need a container larger than 512 MiB, and `--size auto`
finds one. The smallest container is 1,024 blocks, which is 4 MiB at the default block size.

The geometry is three options. `--block-size` is a power of two from 4096, the default,
to 65536. `--profile` names the macOS release whose shape the container is written in:
`macos14`, `macos15`, `macos26` (the default) or `macos27`. It decides which Unicode version a
name is held to, refusing a code point that version leaves unassigned. It also decides two
words of each volume's superblock, and macOS 26's kernel mounts either shape.

`--formatted-by` is the program every volume records as having formatted it, up to 31 bytes.
It defaults to this tool's name and version.

**`--root-snapshot UUID:NAME` gives the first volume a snapshot of itself**, which the volume
records as the one it roots from. The snapshot keeps the whole tree as it is written. Each
object it adds is laid out as macOS lays out one it takes. Apple's tools list the snapshot,
mount it, and keep it as the volume changes. Its identifier is apart from the container's and every
volume's, and its name is UTF-8, up to 255 bytes. `inspect` reports the transaction a volume
roots from, and lists the snapshot beside the volume's others.

**`--volume-from-dir SLOT:DIR` fills a later volume from a directory tree**, as `--from-dir`
fills the first. `SLOT` counts from 0 in `--volume` order and is 1 or more, once per volume,
and `--owner` applies to each tree.

**`--volume-group SYSTEM:DATA` joins two volumes as a volume group**, the System and Data
volumes macOS boots from. Each records its role and the group's identifier, which is the Data
volume's own. The System volume numbers its files from a range of its own. `inspect` reports
each volume's group beside its role.

**`--firmlinks FILE` marks the System volume's firmlinks**, the directories macOS joins to a
path in the Data volume. Each line of `FILE` is a directory's absolute path, a tab, and the
target's path relative to the Data volume, ending in a newline. A target is at most 1,023
bytes, the longest path macOS resolves. Each listed directory the System volume holds gets the
flag 0x800000 and the attribute `com.apple.fs.firmlink` holding its target. The summary counts
the directories marked against the lines listed.

```console
$ ferrosys format -t apfs --size 1G --time 1700000000 --container-uuid "$(uuidgen)" \
    --volume "$(uuidgen):System" --volume "$(uuidgen):Data" \
    --root-snapshot "$(uuidgen):root" --volume-group 0:1 --firmlinks firmlinks.txt \
    --owner 0:0 --from-dir system-tree --volume-from-dir 1:data-tree boot.img
```

**Nothing is lost on the way in**, as on btrfs. A volume has a field for every property a
source states. That is owners, modes, four times to the nanosecond, hard links, device
nodes, pipes, sockets and extended attributes. `--accept-loss` is therefore not an option
this family takes, and the format summary says so in a line.

`--size auto` searches a block at a time. A container fitted with no slack has no free block
at all: macOS mounts it and takes no new file. That is right for a volume that will only be
read, as a root RAM disk is.

**`--slack` is room macOS lets you write.** Before a change, macOS asks for the blocks it needs
and keeps a margin free beside them. It refuses the change where fewer are free. The margin is
counted in blocks, whatever their size. It is 100 in a small container and a hundredth of the
blocks from 10,000 on, at most 4,000. A process that is not root is kept a quarter more in a
small container, and about twice as much in a large one.

A file that grows is also given room ahead of it. Once the file is large, that is as much as
4,095 blocks in one change. The write that draws it fails where they are not free. `--slack`
counts all of this, so the room it leaves is room no write misses. What it keeps beside the room
is at least 4,535 blocks, and a mebibyte's worth of blocks more. That is 4,791 blocks, 19 MiB,
at 4 KiB, and 4,551 blocks, 284 MiB, at 64 KiB.

With `--slack 64M`, any user can write 64 MiB into the container on macOS 15, 26 and 27, a
mebibyte or less a write. Each file's records take room beside its data, about a block for
every sixteen files. The format summary gives the container's `Free blocks` and its `Writable
blocks`. The second is the first less what macOS keeps.

### A small partition

A format's defaults are sized for a general-purpose filesystem, and on a small one they
cost more than they are worth. Two of them dominate. The growth headroom (`--grow`) is one.
The journal is the other, and it is a real file costing its size in free space, which is
4 MiB of a 16 MiB filesystem. On a partition that will not grow and does not need a
journal, say so:

```console
$ ferrosys format --size 16M --uuid "$(uuidgen)" --time 1700000000 \
      -t ext2 --grow none --reserved-percent 0 boot.img
```

That leaves 3830 of the 16 MiB image's 4096 blocks free, which is 93.5% of it usable,
against 2710 at the defaults. If the partition will be mounted read-write and power loss is
a real risk, keep the journal (`-t ext3`). Drop it where the partition is written once and
read afterwards, which is what a boot partition usually is. The format summary reports what
was reserved and what is left free, so the cost of any combination is one command away.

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

Every report opens with the same five lines, whatever the image holds. Those are which
family, which variant of it, how large it is, what it allocates in, and what identifies it.
Everything after them is that family's own:

- An ext image describes itself in superblock fields.
- A FAT volume describes itself in its parameter block.
- An exFAT volume describes itself in its boot region.
- A btrfs describes itself in its superblock, its chunk map, and its trees.
- An APFS container describes itself in its superblock and each volume's.

An ext filesystem left needing recovery is reported as a mount would present it. Its journal
is replayed in memory first, and a `Journal recovery:` line gives the transactions and blocks
applied, or says the journal was not replayed. The JSON report carries the same under
`journal_recovery`. `extract` reads it that way too, and `identity` refuses one needing
recovery.

`--no-replay` leaves the journal unapplied, for `inspect` and `extract` alike. What is reported
is then each block as the image holds it, which can be short of the filesystem's last writes.
The record of the shutdown is a conformance finding there, and `--fail-on conformance` fails it.
The journal itself is still checked, and `inspect` reports one that is missing or damaged.
An image of another family is refused by name.

An ext filesystem keeps copies of its superblock, and `--superblock N` opens it by the copy at
byte N. It is how `inspect` and `extract` read one whose first superblock is lost.
[A filesystem without its first superblock](#a-filesystem-without-its-first-superblock) says
where the copies are and what they record.

A filesystem a driver had mounted and did not unmount cleanly is reported the same way in
every family. A scan gives one cosmetic finding, and its words are the same for all five:
`the filesystem was not cleanly unmounted, so its metadata may not describe its contents`.
The record is the format working rather than failing. A strict read of a card pulled out of
a reader therefore succeeds, and `--fail-on conformance` passes it.

A btrfs says the same words at one grade higher, as a conformance finding. Its record is a
log tree, which holds the writes made durable since the last committed transaction. This
tool reads the committed trees and leaves the log unread. What it reads is therefore sound
and short of the filesystem's last writes. So `extract` reads such a filesystem leniently,
says so and exits 1, `extract --strict` refuses it, and `--fail-on conformance` fails it.

Each body also says how the filesystem was left. FAT and exFAT print a `Volume state` line,
btrfs a `Filesystem state` line, and APFS a `Container state` line. All four use the same
words: `clean`, `not cleanly unmounted`, and a recorded medium failure where a FAT or exFAT
driver met one. ext prints `Filesystem state` in `dumpe2fs`'s words, `clean` or `not clean`,
with ` with errors` where a driver recorded errors. A driver records an unclean shutdown of
an ext filesystem with a journal as `needs_recovery` in its features, and leaves its state
`clean`. On a filesystem with an orphan file it also leaves `orphan_present`, which the
features list.

A body gives what the volume records of its own use as well, which differs by family:

- ext gives the times it was created, last mounted, last written and last checked. It gives the
  path it was last mounted on, its mount count, and the KiB written over its life. Where a
  driver recorded errors, it gives their count, with the first and the last. Each of those has a
  time, an error name, an inode or block, and the line of the driver that reported it.
- btrfs gives the times each subvolume was created and last changed, and the times it was sent
  and received where it came from elsewhere.
- APFS gives, for each volume, the program that formatted it and up to eight that modified it,
  newest first. Each has its version, a time, and the last transaction it wrote. The times the
  volume was last modified and last unmounted follow.

A mount, a send, a receive or an unmount the volume does not record has no row in the table. Its
time is `0` in the JSON report. The times ext was created, last written and last checked always
have a row, and one the filesystem holds as `0` prints as 1970-01-01T00:00:00Z.

So a tool that only wants to know what an image is, and whether it is sound, reads the head
and stops:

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

The FAT body reports the volume's own claim about its type beside the count the head's
variant was derived from. No driver reads that string, because the type follows from the
cluster count and from nothing else. A volume whose string disagrees with its geometry is
read by its geometry, and this is the one place the disagreement is visible.

An exFAT report is the same envelope over a third body, and four of its fields are ones no
boot sector holds:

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

Where the allocation bitmap and the up-case table are, and how long each is, are recorded
nowhere but in the root directory. The format stores them as ordinary directory entries.
Those lines are therefore what a reading of that directory recovered, rather than a field
read off the boot sector.

`Volume state` is the two flags a mounted driver writes, which sit outside the boot checksum
precisely so it can.

A btrfs report is the same envelope again, over the one body in this tool that describes two
layers, because the format has two. Above is a logical address space with the trees on it.
Below is a chunk map that translates every address in it onto the device. A filesystem whose
trees all verify and whose map is missing a range is a different report from one where both
are sound. Both are therefore there:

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

The last section is the one nothing else in this tool has. A subvolume is a filesystem tree
inside the filesystem, with inode numbers of its own. Someone points this command at a
btrfs to ask which ones are on an image. They ask, too, which is the default a mount
reaches with no `subvol=`. The top-level tree is a subvolume too, and it is the one no
directory entry names.

`Filesystem features` is one list across the three words the superblock carries, in the words
`format -O` takes. A feature read off a report can therefore be typed straight back into a
format. Nothing has to be translated from the all-capitals spelling the format's own header
uses.

A bit no feature of this crate's own table covers is reported on its own line, as the word
it belongs to and its value. The table prints that line when such a bit is set, and the
JSON report always carries the unknown bits, zero or not. An image carrying something this
tool does not understand can therefore never read as one it does.

`Superblock copies` is listed one entry at a time rather than counted, because which copy is
damaged is what a person acts on. The format writes a copy at each of three fixed locations
the device is long enough to hold all of. A filesystem smaller than 256 GiB therefore has
two, and two is the whole count for it.

An APFS report describes a container rather than a filesystem, because that is what an APFS
partition holds. It gives the container's own fields, then one block per volume it lists,
then the snapshots of the volume the scan read. That is the volume `--volume` names, by name,
by the identifier a report prints, or by slot. `--snapshot` scans one of its snapshots instead:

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

Without `--volume` the report reads the first volume this tool reads. On a Mac's own disk the
first slot holds a sealed system volume, which is passed over, and the standard error says so.
`extract` chooses the same way.

A volume whose superblock cannot be read is listed as `<unreadable>`, with the reason. The
other volumes of the container still read, and only a choice of that one is refused. A read
naming no volume stops there rather than passing damage over.

A volume whose superblock reads and whose own object map does not is one nothing in it can be
read through. The report is then of the container without it. It lists every volume as above,
with why that one is not read. Its findings are of what the container keeps for all of them.
The run exits 4, since the volume it was asked about did not open.

`--volume` and `--snapshot` belong to this family, and are refused for an image of any
other. None of the others holds more than one filesystem.

An option belonging to one family is refused for another rather than passed over.
`--groups` reports the block-group descriptors of an ext filesystem. A FAT or exFAT volume
has one flat cluster heap, and a btrfs is divided by a chunk tree instead. Asking for them
there is a question with no answer, and is told so. A report that quietly omitted the
section would read as a volume with no groups in it, which is a different claim.

`--data` widens the scan of a btrfs to file data. A scan reads metadata, so a file whose
bytes changed under sound metadata passes it. With `--data` every file is read as well. Each
sector is held to the checksum the filesystem recorded for it, and each compressed extent is
expanded. That reads the whole volume, which is why it is asked for. The other families
record no checksum of file data, and refuse the option.

The whole image is scanned by default: every group descriptor, bitmap, inode, extent
tree, and directory block, with each metadata checksum recomputed. That is what makes a
bad image *bad* (exit 4) rather than merely described. `--quick` reports the superblock
alone and reaches no verdict. It cannot be combined with `--fail-on`, which is a verdict on
the scan `--quick` skips. The two together would be a CI gate that looks armed and exits 0
on a filesystem whose bytes are destroyed. They are refused rather than accepted with one of
them inert.

`--fail-on` moves the line at which the scan's findings make the filesystem bad. It defaults
to `integrity`. A filesystem is bad when its own bytes contradict each other, which is a
checksum that does not match what it covers. It is bad, too, when a structure the reader
must follow cannot be followed.

The threshold below it, `conformance`, means something else, and is worth knowing about
before you reach for it. It faults a filesystem that is *valid for its format but not the
form this tool writes*. A filesystem `mke2fs` or `mkfs.fat` made is exactly that, and it is
not thereby broken. So `conformance` is a check on this tool's own output, an opt-in
self-check, and not what `inspect` does by default.

The four severities mean the same thing for every family. The categories a finding falls
into do not, and are each family's own. A superblock and a boot sector are not one subsystem
under two names. `--fail-on structural` faults only an image whose structures cannot be
followed at all. `--fail-on never` reports every finding and exits 0 regardless, which is
what to use when you want the report and not the judgment.

A read the image file fails during the scan is the host's failure, not the filesystem's.
A disk returning an error is one, and a network share going away is another. Each is
reported as a source failure, after the findings in the table and as `"source_failures"` in
the JSON report.

None counts towards the verdict. The scan did not look at what the failed read held, so the
run exits 8 whatever `--fail-on` says. `extract` exits 8 on the same failure. A file that
*ends* early is different: that is the image cut short, and a finding.

A filesystem carrying a feature this build does not follow also exits 8. The scan reads it as
best it can, and the report is printed. A scan that is not certain how to read a filesystem
has no verdict on it. The same image is an exit 8 from `e2fsck`.

`--groups` is bounded the same way and for the same reason. A superblock's group count is
its own claim, and a crafted one reaches four billion. The listing stops at a million
groups and says how many of the claimed total it showed. It does not grow to a count no
image behind it could hold. The JSON report carries the same fact as `"groups_complete"`.

A scan reads an image it has no reason to trust, so what it collects is bounded. It stops
at ten thousand findings and says so, in the table, in the `"truncated"` field of the JSON
report, and as a SARIF notification. A truncated report is a floor. The image holds at
least these findings, and the rest of it went unread, so the verdict it reaches reads
"at least *n* findings". Ten thousand findings is far past what a filesystem needs to be
called bad.

`"bad_ranges_unasked"` in that report is for a program that uses the library, which can give a
reader a list of bad ranges. A scan by `inspect` has none, so the field is false.

`--groups` adds every block group's descriptor. `--json` reports the same data as a JSON
document, shaped as the same envelope the table is. That is a head which means the same
thing whatever the image holds, then a body named for the family:

```console
$ ferrosys inspect --json rootfs.img
{"schema":4,"family":"ext","variant":"ext4","size":67108864,"allocation_unit":4096,
 "identifier":"f0e17055-...","offset":0,"findings":{"schema":4,"clean":true,"count":0,
 "truncated":false,"bad_ranges_unasked":false,"findings":[],"source_failures":[]},
 "ext":{"superblock":{...},"features":{...},"journal_recovery":{...}}}
```

The head is six fields and the findings. The body under `"ext"` carries the superblock, with
its `clean` and `errors` state. Both are null for a filesystem read by a copy of the superblock,
which `superblock_copy` then names. It also carries the feature names split by word, the unknown
feature bits, the journal recovery, and with `--groups` every group descriptor. The unknown
bits are reported whether or not there are any. An image carrying a feature the tool does
not know can therefore never read as one it understood.

A consumer that reads only the head never learns what a block group is. One that wants
ext4's geometry reads the body. Each family's body sits under its own key below the same head:
`"ext"`, `"fat"`, `"exfat"`, `"btrfs"`, or `"apfs"`.

The two dialects differ in one way on purpose. The table omits a row it has nothing to say
in, because a person reading a report wants what is there. An image with no journal grows no
journal rows.

The JSON body's shape is fixed instead. The same keys are present for every image of a
family, carrying the value the filesystem holds. A consumer therefore indexes a key without
first asking whether this image has one. That is why the document carries a field or two the
table does not print.

Every finding carries its severity, the family that found it, that family's own word for the
subsystem, and the byte offset when there is one. It carries that family's own coordinates
as well. Those are `{"group":3,"inode":12,"block":40}` for an ext image, and whatever
addresses a finding in some other format.

`--sarif` reports the scan's findings as a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/)
log, so a static-analysis or forensic pipeline can consume them as it would any other
tool's. It reports those findings alone,
and not the superblock description.

Each finding becomes one result. Its severity maps to the SARIF level, where `structural`
and `integrity` are `error`, `conformance` is `warning`, and `cosmetic` is `note`. The exact
severity travels in the result's `properties`, together with the family, the subsystem, the
byte offset, and the coordinates it sits at. A rule is named `family/subsystem`, so two
formats that both call something a `directory` do not merge into one rule.

`--sarif` reports scan findings, so it runs the scan and cannot be combined with `--quick`.
It selects a different output format from `--json`:

```console
$ ferrosys inspect --sarif rootfs.img > findings.sarif
```

`--offset` reads a filesystem that begins partway into a larger file — a partition inside
a whole-disk image:

```console
$ ferrosys inspect --offset 1M disk.img
```

The JSON document carries that coordinate back as `offset`, the same field `detect --json`
carries. A caller that scanned a disk and then described what it found lines the two
documents up by it.

`--length` says where the partition ends. Nothing past that end is read, so a filesystem
longer than its partition is reported as truncated. Without it, such a filesystem is read on
into the next partition, and what is read there is taken as its own:

```console
$ ferrosys inspect --offset 1M --length 16M disk.img
```

`detect`, `extract` and `identity` take the same pair.

`--partition N` names a partition by the number the disk's partition table gives it, as
`detect` lists a whole disk. Its offset and length are the region read, so it takes the place
of both options and is refused beside either:

```console
ferrosys inspect --partition 2 disk.img
```

A number the table does not list is refused, and the message lists the ones it does.

`--block-size N` names the logical block the disk's GPT or MBR counts in, one of 512, 1024,
2048 and 4096 bytes. An image records none. Without it, a GPT is looked for at each size, and an
MBR counts in 512-byte sectors. An MBR written for a device of 4096 bytes a block counts in those
blocks, and reads with `--block-size 4096`:

```console
ferrosys inspect --block-size 4096 --partition 2 disk.img
```

An Apple partition map records its own block, so it needs no option. Where a table is one only
`--block-size` finds, `detect`'s hint names it beside `--partition N`.

## `extract`

Exactly one of six things comes out.

Whatever the family, what comes out is the filesystem rather than one of its parts. On a
btrfs that is worth saying plainly, because the format has parts a path could stop at and
does not. A subvolume is a filesystem tree of its own, with inode numbers that start again
from the same value the top-level tree's do. Every mode here crosses that boundary the way
it crosses a directory.

`/home/user/notes` reaches the file whether or not `/home` is a subvolume, and a listing of
the image names everything in every subvolume once. Symbolic links are resolved through as
well. A path continuing through `/bin` on a tree where that is a link into `/usr` therefore
reaches what it names.

A btrfs also stores a file's bytes compressed where a mount was told to. Every distribution
that defaults to this filesystem tells it to for at least some of the tree.
This binary carries the three decoders the format defines, which are DEFLATE, LZO1X, and
Zstandard. A file stored that way comes out as the file rather than as a refusal.

A btrfs records a checksum for every sector of file data, and reading a file holds each
sector to it. The checksums cover the bytes the filesystem stored, so a compressed extent is
held to them before it is expanded. An extraction writes a sector whose bytes have changed as
the volume holds it, names it on the standard error, and exits 1. With `--strict` it stops
there.

An APFS container is read one volume at a time, since each volume is a filesystem of its own
and none is inside another. `--volume` names it by name, by the identifier a report prints,
or by slot. Without it, the first volume this tool reads is read, as `inspect` chooses.
`--snapshot` reads that volume as one of its snapshots keeps it:

```console
$ ferrosys extract disk.img --volume Data --to-tar - | tar -tv
$ ferrosys extract disk.img --volume Data --snapshot before-upgrade --cat /notes.txt
```

A file macOS compressed comes out as its content. This binary carries the zlib, LZVN, LZFSE
and LZBITMAP decoders its chunks are stored with. It also reads the chunks macOS keeps as their
content behind a marker. A compression type it does not decode is refused by its number,
naming the file.

### A tar archive

Ownership, modes, symlinks, hard links, and device and FIFO nodes travel in the header. The
paths, the ids, the times (to the nanosecond, and negative for a file older than the epoch),
the extended attributes, and the POSIX ACLs travel in PAX records, because the header cannot
hold them. GNU tar and bsdtar both read it.

```console
$ ferrosys extract rootfs.img --to-tar rootfs.tar
$ ferrosys extract rootfs.img --to-tar - | tar -tv
```

The archive opens with a `./` member describing the root directory. It omits an ext
filesystem's `/lost+found` where that is empty, since the format makes one for itself. One
that holds anything is written with what it holds, like any other directory. What comes out is
what `format --from-tar` reads back in, so a filesystem survives a round trip through the
archive unchanged.

A name that is not UTF-8 is written as the bytes it is. Its member says so in a
`hdrcharset=BINARY` record, and a reader that converts names takes the bytes as they are.

A socket is the one kind of node tar cannot express, because it has no entry type for one. An
image holding a socket is a typed error rather than an archive quietly missing a file.

A tar header has no field for the BSD flags a Darwin filesystem records, `UF_HIDDEN` and the
rest. The archive is written without them, and the standard error counts the entries that had
any, as `Not kept: bsd-flags`.

A device number goes into the header exactly. Seven octal digits hold numbers to 2097151.
Past that the field is filled with eight, as bsdtar writes it and GNU tar reads it. Eight
digits hold a Mac's twenty-four-bit minor numbers. A number past 16777215 fits neither form.
An image holding one is a typed error rather than an archive naming another device.

Each entry an archive cannot hold is found before anything is written, and so is an ACL that
does not decode. A file whose content cannot be read is met while the archive is written. A
named destination is created and truncated by then. `--atomic` covers that. The archive is
written to a sibling temporary file, and renamed over the destination once the walk is
complete. A walk that fails therefore leaves whatever was at that path untouched.

`--atomic` applies to `--to-tar FILE`, the only mode with a destination to rename into.
Asking for it anywhere else is refused rather than accepted and ignored.

The image is read while the archive is written. So an archive written in place over the
image is refused, by any name.

```console
$ ferrosys extract rootfs.img --to-tar rootfs.tar --atomic
```

### A directory tree

This is `format --from-dir` in reverse:

```console
$ ferrosys extract rootfs.img --to-dir unpacked
Names written:          1284
```

The destination is made if it is not there, and it must be empty. An extraction states what
the filesystem holds. A name already present would be an entry that could not be created,
found part-way through with the tree half written.

The destination takes the filesystem root's own mode, ownership, times, and extended
attributes. Everything the filesystem holds appears beneath it at the path it holds inside the
image. An ext filesystem's `/lost+found` is not written where it is empty. The tree is one
`format --from-dir` reads straight back.

A POSIX ACL or a `user` attribute the destination already had is removed. A security label is
the host's, and stays.

The destination is closed to every other user until the tree is written, and a run that fails
leaves it closed. Another process running as the same user can still put a tree of its own
there. So can the directory's owner, where the run is root's. Extract into a directory only
the extracting user controls.

Everything the archive carries is carried here too, set on the files themselves. That is
modes, ownership, symlinks, hard links, device and FIFO nodes, extended attributes, and
POSIX ACLs, and sockets besides, which an archive refuses. Two things no host lets a caller
set, so the tree carries the time it was written for those two alone. They are an inode's
**change time** and its **creation time**. Access and modification times are set to the
nanosecond, and held to what the destination keeps.

Five parts of a tree need privileges:

- A device node needs `CAP_MKNOD`.
- Setting a recorded owner needs `CAP_CHOWN`, and in a user namespace an id the namespace maps.
- An extended attribute in the `security` or `trusted` namespace is the host's to write.
- An ACL can name a user or a group, and a file capability a root user. In a user namespace, one
  that does is set only where the namespace maps the id.
- A destination filesystem with no notion of a second name for a node refuses a hard link.

An unprivileged run therefore stops at the first of them and names it. That is the right
answer for a tree meant to be faithful. A rootfs quietly missing `/dev/null` is a rootfs
that boots differently, and one whose `ping` lost its `security.capability` is one that no
longer runs unprivileged.

`--skip-privileged` is the opt-in for a run that wants what it can have. What it left out is
named on the standard error rather than assumed:

```console
$ ferrosys extract rootfs.img --to-dir unpacked --skip-privileged
Names written:          1282
Ownership:              not applied — this process may not set another owner
Attribute not set:      security.capability
Not kept:               special-bits (12 entries)
Skipped:                /dev/console
Skipped:                /dev/null
```

A file or a directory left without its ACL keeps no more for its group than the ACL gave the
owning group, within its mask. `setfacl -b` leaves a mode the same way. A user or a group the ACL
named then has what the mode gives everyone.

A tree written without its owners is owned by the process that wrote it. A set-user-ID or
set-group-ID bit there would make a program run as that process. An image can also record
the extracting user as an owner, which any process can set, and the bits there do the same.
So a file is written with those two bits by the superuser alone, and only where its recorded
owner was set. A directory keeps its set-group-ID, which runs nothing.

The superuser here is the process's own view of itself. Root inside a user namespace, as
`unshare -r` makes it, can set every owner the namespace maps. It therefore keeps both bits,
as GNU tar does there. Outside the namespace such a program runs as the user its owner is
mapped to. Extract an image you do not trust without a namespace, or into a directory other
users cannot reach.

The reserved attributes are what an unprivileged extraction of a real root filesystem meets
first. A Debian tree carries `security.capability` on the binaries that hold one, and a tree
built under SELinux carries `security.selinux` on nearly every inode. Each attribute is named
once, however many entries carry it.

Some of a tree has no place on the destination, whatever privilege the process holds. A name
can be longer than the destination takes. A format storing up to 255 UTF-16 units holds names
of up to 765 bytes of UTF-8, and a Linux filesystem takes 255 bytes.

An extended attribute can be one the destination will not hold. Another operating system names
its attributes in no namespace this host knows, such as `com.apple.quarantine`. The kernel
holds a `user` attribute only on a regular file or a directory. It takes at most 64 KiB for
one value. A destination also keeps a room of its own for a node's attributes, and a large
value can be past it.

A device node can record a number wider than this host's, as another operating system's can.
The node is read back once made. One the host made as another device is taken out again
rather than left naming it.

A destination also keeps a time to a range and a fraction of its own. So every node's times
are read back too, and one held as another time is refused like the rest. Each limit is the
destination's own. By default the first refusal stops the run and names the entry.

No destination holds the BSD flags a Darwin filesystem records, so an entry carrying any is
refused like the rest.

`--skip-unsupported` is the opt-in for a run that wants what the destination will hold. An
entry whose name is refused is left out, and a directory takes everything under it along. Each
is named as `Skipped:`. An attribute the destination refuses is not set, and is named once as
`Attribute not set:`. A destination that holds more leaves out less. `--to-tar` keeps every
name and attribute either opt-in leaves out.

Under the same opt-in, BSD flags are not set. The entries that had any are counted as
`Not kept: bsd-flags`.

Under the same opt-in, a time the destination holds as another is kept as it holds it. The
entry is named as `Time not held:`.

A file's contents are written as the filesystem reports them, and a hole reads as zeros. A
sparse file therefore lands in the destination fully allocated. A tree holding one occupies
more space on the host than it does in the image.

A directory's mode is applied once its contents are in place, so one the image records as
read-only still receives them. One recorded *without owner-search permission* waits until
the whole run is done. A second name for a hard-linked file is written by traversing to the
first, and a directory that cannot be searched cannot be traversed. Applying such a mode
early is what would make an ordinary user's extraction of an ordinary image fail part-way.

The image is untrusted input, and a name in it is not a path to resolve. Every directory is
created and then *opened*, and everything beneath it is created through that open handle by
its single-component name. A name holding a separator, a `..`, or a NUL is therefore refused
rather than followed, and nothing lands outside the destination.

The reader refuses such a name too, where it resolves it. Both `--to-dir` and `--to-tar` are
therefore safe against one, and neither depends on the other's check. No path through the
destination tree is walked a second time. Nothing swapped into it while a run is in flight
can redirect a write. Symbolic links are written exactly as the image records them,
absolute targets and all, which is safe precisely because nothing here ever follows one.

`--atomic` applies to an archive, which one rename publishes whole. A tree is published
entry by entry, into an empty directory. A failure part-way therefore leaves a partial tree in
a directory that held nothing else.

### How strictly the image is held to its format

Extraction is the one command whose output is the image's contents. What it makes of a
filesystem it does not fully understand therefore matters more here than anywhere else. An
image carrying a feature this reader does not follow can be interpreted best-effort, and the
result looks complete without being it.

So the strict read is tried first, always. `--strict` makes its refusal the answer. Without
it, the read falls back to a lenient one, which is what makes a damaged or unfamiliar image
recoverable at all. That read names on the standard error the deviation it decided to
interpret through, and the run exits 1:

```console
$ ferrosys extract odd.img --to-dir unpacked
ferrosys: reading odd.img leniently: ext image refused: unsupported incompatible feature bits 0x00001000: the reader cannot be certain it interprets the on-disk format correctly
ferrosys: what it holds is interpreted best-effort; --strict refuses instead
Names written:          4
ferrosys: read past superblock (structural): unsupported incompatible feature(s) dirdata: the reader cannot be certain it interprets the on-disk format correctly
ferrosys: odd.img: read in full past what --strict refuses, so what was written may not be what the filesystem was given
```

Most of what a filesystem holds is met as it is walked rather than where it is opened. That
is a FAT or exFAT volume's names and times, and a btrfs's trees past its superblocks. So
the strict read is first held to what the mode will read, but for a file's content, and
nothing is written meanwhile. For a tree that is every entry's metadata, a link's target and
a file's length. For one file it is the path.

A deviation met there takes the fallback before anything is written. The mode is then
carried out leniently from the start, so an archive on the standard output holds one
reading of the image. Where the lenient read is stopped too, the strict refusal is the
answer, and the image is the same verdict with `--strict` and without it. A path the lenient
read cannot reach is stopped that way, since what hid it is what the strict read refused. A
bound the run is held to is the one exception: the run names the option that raises it.

So a run reads the metadata it needs at least twice, and a file's content once. On a tree of
many small files that is most of what a listing costs.

A deviation inside a file's content is met where the content is read, which is while it is
written out. Without `--strict` the run goes on past it. The file is written as the image
holds it, the files after it are written too, and each file and each deviation is named. Here is
`extract rotted.img --to-tar rotted.tar`, which exits 1:

```text
ferrosys: /srv/data.bin: read on past what --strict refuses
ferrosys: read past data (integrity) at tree 5 logical 13631488: FS_TREE: inode 260: the data at 13631488 does not match the checksum recorded for it
ferrosys: rotted.img: read in full past what --strict refuses, so what was written may not be what the filesystem was given
```

Content the filesystem cannot give at all is written as zeros, at the file's own length. An
extent past the end of the image is one such case, and a compressed stream that does not
decode is another. The zeros stand for the blocks or sectors the image does not give, and for
none it does.

A deviation met reaching an entry names that entry too: resolving a name names the entry, and
listing a directory names the directory.

A directory of an ext filesystem can hold a block that does not read, or whose records break off.
The names past the damage are lost with it, and the run goes on to the rest of the tree. Its
standard error names the directory as one that files can be missing from:

```text
ferrosys: read past directory (structural) at inode 12 block 264: /srv: DirEntry: field rec_len has invalid value 0, so files may be missing from this directory
```

A status of 1 means every file the read reached was written. A status of 4 means the run stopped,
and what it wrote is short.

A `--list --json` or `--stat --json` document ends with three fields. A read by a copy of the
superblock has a `superblock_copy` before them, with its `offset` and `group`:

- `lenient` is whether `--strict` would have refused the run.
- `deviations` is how many deviations the read went on past.
- `more_deviations` is whether it met more than the hundred a read keeps.

A run with `--bad-ranges` that read any listed byte adds `bad_bytes`, how many. One that read
another copy in place of some adds `spared_bytes`.

A FAT volume records no code page. A short name with a byte above ASCII is therefore refused by
a strict read. A lenient one reads it as the bytes it is. `--charset PAGE` names the page
the volume was written in: `cp437`, `cp850`, `cp852`, `cp865` or `cp866`. A strict read then
reads the name in that page.

An ext filesystem left needing recovery is read with its journal replayed in memory, which is
what a mount presents. `--no-replay` reads each block as the image holds it. That is short of
the writes the journal holds, so a strict read refuses it. A lenient one says so and exits 1.
Two manifests, one of each read, name the files those writes change:

```console
ferrosys extract --manifest replayed.manifest disk.img
ferrosys extract --no-replay --check-manifest replayed.manifest disk.img
```

A run that says nothing, and exits 0, read an image it could hold to its format entirely.

### Sectors an imager could not read

An imager that cannot read a sector writes something in its place, often zeros, and nothing in the
image says where. The same goes for a disk that was partly written over. `--bad-ranges FILE` gives
`extract` the list, and each file with content from a listed byte is named:

```console
ferrosys extract disk.img --bad-ranges disk.bad --to-tar disk.tar
```

The list is text, with one range to a line: `OFFSET LENGTH WHY`. Both numbers are decimal and count
bytes, and `OFFSET` counts from the start of the image file, whatever `--offset` or `--partition`
says. `WHY` is one word of your own, which is given back with the file. A line that begins with `#`
is a comment:

```text
# second pass
1049600 512 failed
1056768 512 failed
1057280 512 not-tried
```

The standard error names the file, the parts of it that are in doubt, and how much of the list was
read. The run exits 1:

```text
ferrosys: /srv/data.bin: read from bad ranges: 512 bytes at 1024 (failed), 512 bytes at 8192 (failed), 512 bytes at 8704 (not-tried)
ferrosys: disk.bad lists 3 ranges: 1536 of the bytes listed were read
```

The offsets there count from the start of the file. What the list does and does not change:

- **The bytes written are the image's own.** The list changes what a run says, and no byte of what
  it writes.
- **A part stored compressed is in doubt whole.** One listed byte of a compressed run puts all it
  expands to in doubt.
- **A part two files share is named in both.** A listed byte past a file's end names no file.
- **Another copy is read where there is one.** A btrfs that mirrors its data gives the copy the list
  leaves, and a FAT volume its second allocation table. No file is named then, and the last line says
  how many bytes were read that way.
- **`--strict` refuses** at the first listed byte it would take something from, and the run exits 4.

The list is asked about the content of files in every family. `--list` reads no content, so it names
no file for its content. `--to-tar`, `--to-dir`, `--cat` and `--manifest` read it, and so does
`--list --bodyfile --digest md5`. A manifest is the record to keep: the standard error names the
first thousand files, and the manifest has the parts of every one.

The list is asked about the records as well, in every family. The records are what a file is found by.
A run that rests on a listed one names it and exits 1, a listing among them:

```text
ferrosys: read past directory (integrity) at inode 13 block 264: /srv: the directory's block is read from the 512 bytes at 1081344 of the image, which are listed as bad: failed, so files may be missing from this directory
```

What a listed record of an ext filesystem puts in doubt depends on what it is:

- **A directory, by its inode, its map or one of its blocks.** Files it held can
  be missing from what the run gives, and the line says so.
- **A file's inode.** All of the file is in doubt, whichever bytes of the inode are listed.
- **A block of a file's map.** The part of the file it maps is in doubt. That holds for a pointer of an
  ext2 or ext3 map that reads as zero, where the file seems to have a hole.
- **A block of attributes, or a symbolic link's target.** The line gives the inode it belongs to.
- **The superblock, a group's descriptor, or the journal's log.** Everything found through it is in
  doubt, and the line stands for all of it.

A block that the journal replaces is asked about where the log holds its copy. A filesystem opened
with `--superblock` takes a group's descriptor from a copy the list leaves, where there is one.

On a FAT volume the records are these:

- **A directory, by its storage, its own entry or its chain.** Files it held can be missing from what
  the run gives, and the line says so. A directory ends at its first unused slot, so nothing listed
  after that slot is named.
- **An unused slot in the list** does not end the directory, since the zeros an imager leaves look like
  one. The run reads on to the first unused slot outside the list, and gives the files whose entries are
  past the blank sector. A file that lost only part of its long name there is given by its short name.
  Where the directory did end in the blank sector, a name after it can be one left from before.
- **A file's directory entry.** It holds the file's length and first cluster, so all of the file is in
  doubt. The entry is in the storage of its directory, which is named as well.
- **An entry of the allocation table.** The table is kept twice, and an entry in the list is read from
  the second one where that has it outside the list. Nothing is in doubt then. An entry listed in both
  puts the file whose chain goes through it in doubt, from the cluster it names to the end. So does a
  listed entry of a volume that keeps one table. With `--deleted`, whether the clusters of a deleted
  file are free is in doubt, and the line says so.
- **The boot sector.** Everything is found through it, and the line stands for all of it.

The second table is as good as the first only where a driver kept both. Where they differ outside the
list, a run that reads the second names the first difference and exits 1, and `--strict` refuses:

```text
ferrosys: read past allocation table (integrity) at cluster 23: file allocation table 1 holds 0x0 for cluster 23 where table 0 holds 0x18, and table 1 is read where bad ranges take in table 0, so what is read by it may be out of date
```

On an exFAT volume they are the same, with these differences:

- **A file's directory entry** is several slots. The first two hold its length, its first cluster and
  its times, and those put the file in doubt. The slots after them hold its name, and those name the
  directory alone. A file that lost any of them to a blank sector is not given.
- **An entry of the allocation table** puts nothing in doubt for a file stored in one run, which the
  volume says in the file's directory entry. The table is read for the root directory, and for a file
  or directory in more than one run.
- **The up-case table** says which names differ only by case. A path given in another case than the
  volume's, and a path that is not found, rest on it.
- **The allocation bitmap** says whether the clusters of a deleted file are free, in place of the
  table.

A btrfs filesystem keeps its records as items of its trees, many to a block:

- **A directory, by its inode or an entry of it.** Files it held can be missing from what the run
  gives, and the line says so. Each entry is kept twice, and the list is asked about the one the run
  reads.
- **A file's inode.** All of the file is in doubt.
- **A record of where a run of a file is.** The file is in doubt from where the run begins to the next
  record. A short file's own bytes are in such a record, and are named as content.
- **The record of a file's checksums, an extended attribute, or a symbolic link's target.** The line
  says which, and names no part of a file.
- **The start of a tree block,** which says what the block holds and where. Records of the tree can be
  missing, and the line stands for all of them.
- **The superblock, or a record of the root tree or the chunk tree.** Everything found through it is
  in doubt, and the line stands for all of it.

A block with a blank sector in it does not match its checksum, and none of it is read. The list is named
beside the checksum there, and a part of a file that the block was needed for is in doubt.

Metadata is kept twice by default. Where the list has one copy, the run reads the other and says
nothing. The superblock is read from another copy in the same way.

An APFS container keeps its records in trees as well, each kept once:

- **A directory, by its inode or an entry of it.** Files it held can be missing from what the run
  gives, and the line says so.
- **A file's inode.** All of the file is in doubt.
- **The compression header of a file stored compressed.** It says how long the content is and where it
  is kept, so all of the file is in doubt.
- **A record of where a run of a file is.** The file is in doubt for as long as that run is.
- **An extended attribute, or a symbolic link's target.** The line says which, and names no part of a
  file.
- **The start of a tree block, or a record of an object map,** which says where a tree block is.
  Records of the tree can be missing, and the line stands for all of them.
- **The volume's superblock, the space manager, or block zero's superblock.** Everything is found
  through them, and the line stands for all of it.
- **The checkpoint descriptor area.** The container's newest state is found there. Where a block of it is
  in the list, a newer state than the one read can be missing, and the line says so.

A tree block with a blank sector in it is treated as in a btrfs. Where a checkpoint's superblock is
blank, the run reads the checkpoint before it.

### A filesystem without its first superblock

An ext filesystem is opened by the superblock at byte 1024. Where that is overwritten, the
image is no filesystem to `detect`. The filesystem holds copies of the superblock further in.
`detect` names the offset of each one it finds, and `--superblock N` opens the filesystem by the
one at byte N:

```console
ferrosys extract --superblock 134217728 damaged.img --to-tar rescued.tar
```

It names the copy on the standard error:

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

These are the places of the usual layout, with as many blocks in a group as a block has bits.
A filesystem smaller than one group has no copy. A byte that holds none is named with what is
there instead, and the run exits 8.

The image is read as ext, whatever its start holds by then. Compare the identifier `inspect`
prints with the one you expect. A disk formatted twice can hold copies of both filesystems, and
each opens the filesystem it belongs to.

What a read by a copy takes from where:

- **The files** come from their own inodes and blocks. They are as current as they were when
  the first superblock was lost.
- **The journal** says whether it holds writes to replay, since a copy does not record it. Where
  the journal does not read, `--strict` refuses the filesystem.
- **A group's descriptor** is the first table's where that holds to its checksum. Otherwise it
  is a copy's, which says where the group's inodes are.
- **Each inode** is held to its checksum. An ext3 filesystem records none, so damage in one of
  its inodes can go unseen.

A copy is written when the filesystem is made or resized, and the kernel leaves it alone after
that. So `inspect` says `Counts and times as of:` in its report, and `when the copy was written`
where the counts are that old. It gives the state as not recorded, for the same reason. Where
the journal held the first superblock, the counts are the journal's and the line says so.

The run exits 1, with `--strict` or without it, because the first superblock was not what it
read. `--strict` still refuses everything else it would. `inspect` reports the read by a copy as
a conformance finding, and whatever is wrong with the first superblock as another.

### Files no path reaches

On an ext filesystem a directory holds names, and each name leads to an inode that holds the
file's record. So a directory that is overwritten takes the names with it and leaves the files.
`--unreached` reads those, in place of the filesystem's own tree:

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

An inode that nothing names is in this tree's root, as `#` and its number. `e2fsck` uses the
same names in `/lost+found`. A directory that is left still names what is in it, so the files
below it keep their names. Its `..` still names the directory it was in, and the listing gives
that one's inode number.

The other forms read the same tree. `--cat` and `--stat` take a path as the listing gives it.
`--to-tar`, `--to-dir` and `--manifest` take the whole of it. Keep what they write apart from
the files that still have a path, which a run without the option gives you. Where the start of
the filesystem is lost, add `--superblock N`.

What the run believes:

- **An inode is in use** where its group's bitmap says so and the bitmap holds to its checksum.
  Otherwise the inode's own record says. The row then adds that the bitmap marks it free, or
  that the bitmap does not hold.
- **A name counts** where its directory block holds to its checksum. Without checksums the block
  has to be whole, and to belong to that directory. A block that fails is passed over with every
  name in it.
- **A file's content** has no checksum on an ext filesystem. What overwrote the names can have
  overwritten the content as well. So a run that reads any says that it was not checked, and
  exits 1. Look at what you recover before you rely on it.

The standard error counts what the tree leaves out. An inode whose record does not hold is one,
and its file cannot be found this way. A file deleted while it was open is the other.
`--stat-inode N` reads one inode by its number.

In a JSON listing, an inode nothing names has an `unreached` object. It holds `parent` and
`marked_in_use`, where each is known. The document ends with three counts: `held`, `unread` and
`unlinked`. `held` is the inodes in use whose record holds, those a path reaches among them.

A tree with nothing in it has two causes, and the standard error says which. Every inode whose
record holds can have a path, as on a sound filesystem. Or no record holds, as where the inode
tables are overwritten, and then no file can be found this way.

### What a filesystem does not record

`--assume-owner U:G` and `--assume-modes F:D` say what to record where the filesystem being
read has no field for it. They change nothing about an ext image. ext records an owner, a
mode, and three times on every entry, so what comes out is what was stored. They change
nothing about a btrfs either, which records those and a creation time besides.

They exist because a FAT volume does not. A format with no notion of an owner still has to
become host files with *some* owner, and something has to decide which. Every driver that
mounts such a format has `uid=`, `gid=`, `fmask=`, and `dmask=` mount options for exactly
this reason. Here the same decision is a flag, and its default is the conservative one. That
default is root ownership, `0644` for a file and `0755` for a directory, and never anything
more permissive. A tree that landed world-writable because nothing was named would be a
security bug made out of a format limitation.

Whatever was assumed is reported on the standard error beside what the host refused. An
extraction therefore says which parts of the tree came from the image, and which were
policy:

```console
Assumed:                ownership (1282 entries)
Assumed:                permissions (1282 entries)
Assumed:                change-time (1282 entries)
```

The properties are named in the same words `format --accept-loss` reads. A property an
extraction reports can therefore be typed straight back into the build that would preserve
it.

### One file's bytes

Nothing else goes to the standard output:

```console
$ ferrosys extract rootfs.img --cat /etc/hostname
ferrosys
```

The path is a path *inside the image*, taken as the bytes you typed, because an ext4 name
need not be text. Symbolic links are followed against the image's own root, so `/lib/modules`
resolves on a merged-`/usr` tree where `/lib` is a link into `/usr`. A `..` component
ascends, whether you wrote it or a link in the image stores it. `/usr/lib64 -> ../lib` is
the shape a multiarch root filesystem has. A path ending in `/` or `/.` names a directory, so
`/etc/hostname/` names nothing where `/etc/hostname` is a file.

At the root there is nothing to ascend to, so a run of them stays there. Every path names
something inside the image, and nothing here reaches the machine reading it.

### A listing

```console
$ ferrosys extract rootfs.img --list
drwxr-xr-x   2      0      0       4096 2023-11-14T22:13:20Z /etc
-rw-r--r--   1   1000   1000          9 2023-11-14T22:13:20Z /etc/hostname
lrwxrwxrwx   1      0      0         17 2023-11-14T22:13:20Z /etc/mtab -> /proc/self/mounts
```

`--list --json` produces the same listing as a JSON document. It adds each entry's inode
number, its extended attributes, and any POSIX ACL decoded into readable entries. The inode
number is what tells one file with two names from two files with the same contents. A btrfs
entry has a `subvolume` too, since each subvolume numbers its inodes apart.

The listing is written as the walk reaches each name, in text and in JSON alike. So listing
a tree costs its walk, and not the length of the listing.

A field the family has no notion of is **absent** rather than null or zero. A FAT entry
carries no `inode`, no `links` and no `xattrs`. The format records a node under one name,
with no inode number and no extended attributes. A one there would be this tool answering a
question the format never asked. In the table the link-count column reads `-` for a family
that counts no links, which keeps the columns where a reader expects them.

What a FAT entry does carry is a `synthesized` list naming the properties the report filled
in rather than read. That list is always present, empty or not, so "the image recorded
everything" and "this document did not say" stay distinguishable. `xattrs` is the same on a
family that records attributes: present, and empty where the node has none.

`--list --bodyfile` writes the body file a timeline is built from, which `mactime` and plaso
read. Each name is a line of eleven fields between `|` separators:
`MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`.

```console
ferrosys extract rootfs.img --list --bodyfile
```

```text
0|/etc|12|d/drwxr-xr-x|0|0|4096|1700000000|1700000000|1700000000|1700000000
0|/etc/hostname|13|-/-rw-r--r--|1000|1000|9|1700000000|1700000000|1700000000|1700000000
```

The first field is `0`, the format's word for no hash taken. A family that numbers no node
writes `0` for the inode. A time is whole seconds since the epoch. It is `0` where the image records
none, such as a FAT volume's change time, and where the read filled it in. A name is escaped as
every name this tool prints is, and a `|` in one is written `\x7c`. So each line holds eleven
fields, and its name reads back as the bytes the filesystem holds.

`mactime` prints an escape as it stands, so `a|b` is `a\x7cb` in its timeline.

A time before 1970 is a negative number, as the image has it. `mactime` leaves such a time out of
its timeline and says nothing. A file whose every time was set that early is missing from it
whole. The standard error names each entry with one, sixteen at most, and counts the rest:

```text
ferrosys: /home/user/notes.txt: mtime before 1970, which mactime leaves out of a timeline
```

A time of exactly 1970-01-01 00:00:00 is `0` in a body file, which reads as none recorded.
`--list --json` gives every entry's times, and names those the image does not record.

`--digest md5` fills the first field with each file's MD5, for a tool that looks files up by it:

```console
ferrosys extract rootfs.img --list --bodyfile --digest md5
```

```text
0|/etc|12|d/drwxr-xr-x|0|0|4096|1700000000|1700000000|1700000000|1700000000
f8de6ab5bc7a2bd64fb3950d3ee2daf6|/etc/hostname|13|-/-rw-r--r--|1000|1000|9|...
```

The MD5 is of what `--cat` writes of the file, and a file under several names is read once. What
the files declare between them is held to `--max-total-bytes`. Without `--strict` a damaged file
is read on past its damage. The standard error names it, and the run exits 1.

### One path's metadata

This is the answer to "what is `/usr/bin/ping`, exactly" without listing a hundred thousand
other lines:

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

It reports the type, the mode both ways, ownership, size, and times. Where the family
records them, it also reports the inode number, the link count, a device node's numbers, a
symlink's target, and every extended attribute. A stored POSIX ACL is decoded rather than
shown as bytes. A path naming a symlink describes the link itself, not its target. `--json`
reports the same as a document.

On a family that records fewer of them the report is shorter, and it says what it assumed:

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

Three things to read out of that. There is no `Inode:` and no `Links:` line, because the
format has neither. The access time is midnight, because FAT records a date and no time of
day for it. And the change time equals the modification time, because the format records no
change time at all and the closest thing it has stands in. That is what the `Assumed:`
line is there to say.

An attribute's value is bytes, and it is rendered the way a name is. Printable characters go
out as themselves, and everything else as a `\xNN` escape, with the backslash escaping
itself so the rendering names exactly one value.

A bidirectional formatting character is escaped too, as `\u{202e}`. It is not a control
character, and left alone it reorders the rest of the line, so `photo\u{202e}gnp.exe` would
display as `photo exe.png`. To read the bytes rather than look at them, take `--json`. A
value that is not text carries a `value_hex` field beside it holding the bytes exactly. The
field's presence is itself the signal that the value is not text.

A JSON document escapes both classes as well, as the `\uXXXX` escape the grammar defines. A
parser therefore reads back the character the name held, and nothing between the document
and the parser acts on it. The same rule covers every name a document carries: a path, a
symlink target, an attribute name, a volume label.

In a JSON document the `mode` field is the permission bits as a **decimal** number, since
JSON has no octal literal, so `509` is `0o775`. `mode_octal` beside it carries the usual
spelling.

`--stat` reports more of an entry than `--list` does. It adds a creation time and a device
node's numbers. Where the family records them, it adds how many blocks the entry occupies and
its BSD flags. A listing leaves those out on every family, including the families that record
them. Reading them costs a read per entry, and a listing is the shape a caller uses to walk a
whole tree. Extended attributes are in `--stat` and `--list --json`, and the table listing
omits them.

So a field's absence from a listing entry means "a listing does not carry this". A field's
absence from `--stat` means "this filesystem does not record it". When the question is what
one path holds, `--stat` is the answer that leaves nothing out.

### An inode, by its number

`--cat-inode N`, `--stat-inode N` and `--list-inode N` ask what `--cat`, `--stat` and `--list`
do, of the inode numbered `N`. The number is the one `--stat` and `--list --json` report:

```console
ferrosys extract rootfs.img --list-inode 13
ferrosys extract rootfs.img --cat-inode 13
```

`--list-inode` lists each name that leads to the inode, so a file with two names has two lines,
and the root directory is `/`.
The other two reach an inode no name leads to, such as a file deleted while a process held it
open. Its report has no `Path:` line, its document has no `path`, and a listing of it is empty.
On ext the filesystem's own files are inodes as well, and the journal is commonly inode 8.

An ext filesystem keeps a record for every inode number, in use or not. So `--stat-inode` has an
`In use:` line there, and `in_use` in its document. For an inode that is not in use, the record
is what the last file to have it left. The report gives the time that file was deleted, as
`Deleted:` and `dtime`, where the record holds one. An inode whose slot of the inode table was
never written has no record, and its report is its number and `In use: no`.

A free inode's record can name a link target or an attribute block that no longer reads. That is
no fault of the filesystem, so the report gives the record and names what is missing as
`Not read:`. Its document lists each in `not_read`, with the `field` and the `reason`.

The filesystem's own bitmap says which inodes are in use, and it can be damaged. The report then
has no `In use:` line and the run exits 1. With `--strict` it stops at the damage.

Another file can hold the blocks such a record names. So `--cat-inode` of an inode not in use
writes what those blocks hold, names the inode on the standard error, and exits 1. With
`--strict` it writes nothing and exits 8.

A btrfs numbers its inodes in each subvolume apart. Its reports give the subvolume beside the
number, and `SUBVOLUME:N` names one of that subvolume. A number alone is one of the top-level
subvolume's. A FAT or exFAT volume numbers no file, and the options are refused for one.

### A manifest of what an image holds

`--manifest FILE` records an image and the tree it holds, so a later read can be held to it.
The manifest is one JSON object a line, as `format --manifest` writes one:

```console
ferrosys extract disk.img --offset 1M --length 512M --manifest disk.manifest
```

```text
{"schema":1,"ferrosys":"0.11.0"}
{"arguments":["--offset","1M","--length","512M"]}
{"image":{"bytes":536870912,"sha256":"5d41402a..."}}
{"entry":{"path":"/","type":"directory","mode":493,"uid":0,"gid":0,...}}
{"entry":{"path":"/etc/hostname","type":"file",...,"size":4,"sha256":"9d8f48db...",...}}
{"read":{"lenient":false,"deviations":0,"more_deviations":false}}
```

`arguments` holds the arguments as given, without the image's path, `--force` and the two manifest
options.
`image` is the length and SHA-256 of the bytes the filesystem is read from. They are the region
`--offset` and `--length` name, the partition `--partition` names, or the whole file. Each entry
of the tree an extraction writes follows, in the order the image is walked. It has the fields
`format --manifest` gives an entry of its source. `read` says how the filesystem was read, as a
JSON listing ends by saying.

Each line is written as the walk reaches its entry, so a manifest of any length costs the memory
of a listing. `-` writes it to the standard output. A file already at FILE is refused, so a
recorded manifest is not lost to a run that was to check against it. `--force` replaces it, once
the new one is whole. Where FILE is a link, the file it leads to is the one replaced.

A file's SHA-256 is of what `--to-tar` writes of it. Without `--strict` the read is lenient. Bytes
that fail a checksum are taken as the image holds them, and zeros stand for what it cannot give. An entry the read went past a deviation to reach or to read carries
`"read_past":true`, and the run exits 1. An entry of a family that records less names what the
read filled in, under `synthesized`. Each of the two is absent where it says nothing.

With `--bad-ranges`, a file with content from a listed byte has the parts of it under `bad_ranges`.
A file stored compressed in a resource fork has the parts of the fork as well, under
`fork_bad_ranges`. The list is recorded by its length and SHA-256 after `arguments`, and `read`
counts the bytes read from it:

```text
{"bad_ranges":{"bytes":74,"sha256":"b94d27b9..."}}
{"entry":{"path":"/srv/data.bin",...,"read_past":true,"bad_ranges":[{"offset":1024,"length":512,"why":"failed"},...]}}
{"read":{"lenient":true,"deviations":0,"more_deviations":false,"bad_bytes":1536}}
```

`--check-manifest FILE` reads the image the same way and holds it to FILE, as
`format --check-manifest` does. Each line that differs is named on the standard error, and the
run exits 4. A FILE another version of this tool recorded is held to as well. The standard error
names the version, and it is no difference:

```console
ferrosys extract disk.img --offset 1M --length 512M --check-manifest disk.manifest
```

Read at a snapshot and then as the volume stands, the entries that differ are the ones that
changed since. The `arguments` line differs too, since only the first names the snapshot:

```console
ferrosys extract mac.img --volume Data --snapshot before-upgrade --manifest before.manifest
ferrosys extract mac.img --volume Data --check-manifest before.manifest
```

`--digest md5,sha1` records either or both beside each SHA-256, of the image and of each file. A
list of known files often names each by one of these:

```console
ferrosys extract disk.img --partition 1 --digest md5,sha1 --manifest disk.manifest
```

```text
{"image":{"bytes":536870912,"sha256":"5d41402a...","sha1":"7b502c3a...","md5":"0f343b09..."}}
```

A check takes the same `--digest` as the manifest it is held to. The SHA-256 is recorded either
way, and it is the one that holds an image to its manifest.

The manifest is a file of its own beside the image. A FILE that is the image, by any name, is
refused before anything is read.

### What was deleted from a FAT or exFAT volume

`--deleted` reads the entries a FAT or exFAT volume holds for the files and directories deleted
from it, in place of the live tree. Every listing form takes it, and so do `--to-tar`, `--to-dir`
and `--manifest`:

```console
ferrosys extract card.img --list --deleted
```

```text
-rw-r--r--   -      0      0      10000 2023-11-14T22:13:20Z /Long Name Report.txt (deleted: slot 2; clusters 2-6, presumed, 5 of 5 free)
-rw-r--r--   -      0      0        100 2023-11-14T22:13:20Z /?HORT.TXT (deleted: slot 3; clusters 7-7, presumed, 1 of 1 free; first byte lost)
drwxr-xr-x   -      0      0          0 2023-11-14T22:13:20Z /Photos Folder (deleted: slot 5; clusters 8-8, presumed, 1 of 1 free)
-rw-r--r--   -      0      0       5000 2023-11-14T22:13:20Z /Photos Folder/inner picture.jpg (deleted: slot 4; clusters 9-11, presumed, 3 of 3 free)
```

A deletion marks a directory entry and leaves the rest of it as it was. On FAT the mark
overwrites a short name's first byte. The long-name slots in front of the entry carry a checksum
over all eleven bytes of the short name. So where they survive, they give that byte back, and
the long name with it. Where none survive, the byte is lost. The name is then written with `?`
in its place, a character no short name holds.

On exFAT the mark clears the in-use bit of each entry of the file's set. The set's checksum
still covers what is left. `intact` says whether it holds with the bits set back.

This is what the Linux kernel and the tools this project tests with leave behind. A system can
also clear part of an entry's first cluster as it deletes. The recovery then reads another
cluster, and the entry looks the same. What Windows leaves is not measured here. Check what you
recover from a volume it wrote.

The clusters an entry names are where its bytes were. A deleted file's chain through the
allocation table is not followed. So its clusters past the first are presumed to follow the
first, for as many as its length takes. An exFAT file marked contiguous declares its run, and
its entry says so. A fragmented file's presumed run is right up to the end of its first
fragment.

Each entry says how many of its clusters the volume records as free now. A cluster that is not
free is allocated to a file written since, or to this same file under another name. In the first
case it holds the other file's bytes. A rename and a move each leave a deleted entry behind, and
the clusters as they were. So where a live file or directory begins at the entry's first cluster,
the entry names it:

```text
-rw-r--r--   -      0      0       5500 2026-12-21T20:37:40Z /New Text Document.txt (deleted: slot 2; clusters 2-4, presumed, 0 of 3 free; /docs/Quarterly report.txt begins there)
```

An entry says as well what of it is short:

- `2048 of 6144 bytes held` is a file whose clusters run past the volume's end, or begin
  outside it.
- `name may go on` is a FAT long name whose slots show no end. A file created after the deletion
  takes the first of an entry's slots, which hold the end of its name. So `Quarterly accounts
  2025.xlsx` can be left as `Quarterly accounts 2025.xl`. A name that fills its slots exactly,
  thirteen characters to each, is stored the same way and is said to go on too.
- `not known to be free` is a run some of whose clusters the volume's own record does not answer
  for. Part of an exFAT allocation bitmap that does not read is one cause. The other entries are
  listed as they would be, and the run exits 1.
- `/other.txt names some of these` is a run that shares a cluster with another deleted entry's.

Clusters that are all free are no proof that they hold the file. A file written there later and
deleted in its turn leaves free clusters too, with its own bytes in them. Where its entry is still
there, each of the two names the other. The bytes are those of the one written last, and nothing
on the volume says which that was. Two names of one renamed file say the same of each other, and
there the bytes are right for both. Such a file is written like any other, and the run exits 0.

A deleted directory is read where its clusters are free. On FAT that is the one cluster its entry
names. It is read only where that cluster still begins with the directory's own `.` entry. One
with no end in what was read of it `may have held more`. A driver can shorten an exFAT directory
as it empties it, so the length its entry records does not settle that. One that is not read says
`not read` and why.

A directory renamed and then deleted has two deleted entries that name one cluster. What was in
it is listed once, under one of them. An entry in a live directory comes before one in a deleted
directory, and within one directory the later slot is taken. On exFAT the longest run any of them
records there is what is read. The other says what it is `read as`:

```text
drwxr-xr-x   -      0      0          0 2026-12-21T20:44:34Z /New folder (deleted: slot 1; clusters 2-2, presumed, 1 of 1 free; read as /Holiday photos 2025)
drwxr-xr-x   -      0      0          0 2026-12-21T20:44:34Z /Holiday photos 2025 (deleted: slot 5; clusters 2-2, presumed, 1 of 1 free)
-rw-r--r--   -      0      0         19 2026-12-21T20:44:34Z /Holiday photos 2025/beach.jpg (deleted: slot 5; clusters 4-4, presumed, 1 of 1 free)
```

This is what the mtools and `libexfat` releases the tests run leave behind. A driver that clears
more of an entry than its mark leaves less to read.

`--list --json` carries the same in a `deleted` object on each entry. It holds `slot`, and `run`
with `first`, `clusters` and `declared`. `run` has `free` where the count is known. It has
`live`, the path of the live name that begins there, where there is one.

A file has `recorded`, the length its entry records, and `bytes`, how many of them the volume
holds. It has `partial`, as `true`, where those bytes are fewer or their clusters are not all
known to be free.

An entry found in a deleted directory has `deleted_directory`. A directory listed under another
entry has `read_as`. One that is not known to be read whole has `cut`, and one that was not read
has `unread`, with the reason.

A file has `shared_with`, the path of another deleted entry that names some of its clusters, where
there is one. FAT adds `first_byte_lost` and `name_end_seen`, and exFAT adds `intact`.

After the entries, `unlisted` counts the deleted entries whose name no directory can hold, which
are not among them. The standard error gives that count for every form.

`--list --bodyfile` writes ` (deleted)` after each name, as a timeline marks a name that is not
allocated. With `--digest md5`, a file the volume does not hold whole has `0` for its digest.

`--to-tar` and `--to-dir` write each deleted file as its clusters hold it now. They write it in
the live directories it was found in, which are written too. A directory can hold any number of
deleted entries of one name, and a tree written out holds one node a path. So where another
deleted entry or a live directory has a name, the entry is written with `~` and its slot after
it. The end of a long name gives way to the mark, so a name of up to 255 bytes stays within what a
host holds.

The standard error names each entry written with a mark. It also names each directory written
empty because it was not read, and each file that shares clusters with another deleted entry.

`--manifest` records the same tree, each file by the SHA-256 of what those two write of it. Each
deleted entry's line carries the `deleted` object of the JSON listing. So the line of a file read
from fewer bytes, or from clusters not all free, says it is `partial`.

A file read from fewer bytes than its entry records, or from clusters not all known to be free, is
written all the same. The standard error names it and says why, and the run exits 1, with
`--strict` as without it:

```text
ferrosys: /?NDCROSS.BIN: 2048 of its 6144 bytes are read: the volume ends before the rest
ferrosys: /?LLOC.BIN: not free, and maybe holding another file's bytes: 1 of its 3 clusters
```

The other families refuse `--deleted`. An ext directory entry names an inode, which holds the
file's record. btrfs and APFS record a file in trees that are copied on write.

### Reading an image you do not trust

A file's size is the image's own claim about it, and a sparse file legitimately dwarfs the
filesystem holding it. Nothing structural therefore bounds what a read of one would write.
An inode claiming sixteen tebibytes and mapping nothing costs an extraction sixteen
tebibytes of zeros, from an image of a hundred kilobytes. A hole reads back as zeros and
occupies nothing.

So `extract` caps it whether or not you ask. The default is **sixteen times the length of
the filesystem being read**, which no ordinary file approaches and no crafted one survives.
`--max-file-bytes N` names a different cap, for an image that holds a file legitimately
sparser than that:

```console
$ ferrosys extract suspect.img --cat /etc/passwd --max-file-bytes 64M
$ ferrosys extract sparse.img --to-dir out --max-file-bytes 512G
```

There is no spelling for "no cap", and none is needed. The cap is a size, so a run that
means to read a file of some size names that size.

Over the cap the read is an **error**, not a short file. A truncated file that looked whole
would be the worse outcome, because a pipeline would carry it forward and never know. Where
the cap that stopped a read was the default rather than one you named, the command says so
on the standard error. It also says what raises it.

Many files can each declare a length within that cap and store none of it. An image can also
store one attribute value for any number of nodes. So an extraction is held to a second bound, on
what its files and their attributes declare between them. A node with more than one name is
counted once.

`--list --json` writes every attribute's name and value under every name of the node, and is held
to the same bound on what it writes. A manifest reads each file and writes a line under every
name, and is held to it on the two together. A body file holding MD5s is held to it on what it
reads.

The default is the same sixteen times the filesystem's length, and `--max-total-bytes N` names
another. The sum is taken before anything is written, so a run past the bound writes nothing.
The message names the bound and the flag. Here is `extract bomb.img --to-tar -` on a 4 MiB
image of a thousand such files:

```text
ferrosys: the entries of this tree come to 2098176000 bytes between them, past the 67108864 bytes this run is held to
hint: no --max-total-bytes was given, so the budget is sixteen times the length of the filesystem being read; a tree whose files are sparse or compressed, or have many names, may come to more, and naming a larger --max-total-bytes carries it out
```

`--to-dir` writes a run of zeros as a hole, so a sparse file it extracts occupies what the
image stores of it.

The cap is the same cap in every mode that reads a file, and on every family. `--list` and
`--stat` state a file's length and read none of it, so they do not take `--max-file-bytes`. A
filesystem holding a large sparse file is listed like any other. `--cat` streams a file into the
standard output and holds nothing, and it answers to the cap all the same. What a stream *writes*
follows the length the image declares, so a mode that streamed without the cap would be the one
way past it. A flag that meant something different depending on which family answered would be
the worst of both.

A walk holds one more bound, and this one has no flag: the longest path it builds, 4,096
bytes, which is Linux's `PATH_MAX`. A tree nested deeper is well-formed in every format, and
`inspect` reads it whole. It names what it finds below the bound by the path's last
components. `--list`, `--to-tar` and `--to-dir` hand out whole paths, so each stops at the
first path past the bound. The message names the limit, and the run exits 8.

## `detect`

```console
$ ferrosys detect rootfs.img
ext4
$ ferrosys detect --offset 1M disk.img
ext2
$ ferrosys detect esp.img
fat32
```

One word goes to the first line of the standard output, so it reads well in a shell test. That
word is `ext2`, `ext3`, `ext4`, `fat12`, `fat16`, `fat32`, `exfat`, `btrfs`, `apfs`, or
`unrecognized`. A whole disk is answered with its partition table's scheme, and its partitions
follow (below). `--json` produces a
document instead.

For every family it is the same word `format -t` takes. What `detect` says about an image is
therefore what you would type to write another like it. `--offset` points it at a partition
inside a whole-disk image, or at a region a carver located.

One further answer, `unknown`, is what a tool prints when the library classifies a family
that build has no name for. Something recognized the image, so `unrecognized` would be the
wrong word for it.

Every family is asked, and an image one family claims is that family's. An image two
families claim is answered `ambiguous`, and exits 8 as an unrecognized one does.

An ext filesystem whose first superblock is lost is claimed by no family, and copies of the
superblock can be further in. `detect` looks for them where nothing claims the image, and names
each filesystem that left some on a line after `unrecognized`:

```text
unrecognized
ext4 superblock copies at 8389632, 25166848: 33554432 bytes, made 2023-11-14T22:13:20Z, uuid 6f1c0a5e-3b1d-4c9e-8a55-2f1f0a7d9c11, label rootfs
```

`--superblock` of `inspect` and `extract` takes any of the offsets, which count from the start of
the filesystem ([below its own heading](#a-filesystem-without-its-first-superblock)). What to
know about the lines:

- **Each filesystem has a line of its own.** A medium formatted twice can hold copies of both, and
  nothing in them says which was the last. The time each was made and its label help to tell.
- **A copy outlives its filesystem.** Where another family or a partition table claims the image,
  the answer is that claim, and the standard error names the copies. In a whole disk it names each
  partition's, with the partition's number. A sound ext filesystem's are not named.
- **Only the usual places are looked at**, a few hundred of them, for blocks of 1 KiB to 64 KiB. A
  filesystem made with groups of another length (`mke2fs -g`) can have its copies elsewhere.
- **A copy is named where it holds**: where its fields say that it lies where it does, and its
  checksum holds if it has one.

`--json` always has them under `superblock_copies`, a sound filesystem's too. Its `filesystems` give
the `variant`, `uuid`, `volume_name`, `created`, `block_size`, `blocks` and `copies` of each. Its
`unread` gives the offsets a read failed at. A partition has the same field. It is `null` where
`-t` names another family.

A partition table is asked as well: GPT, MBR, or the Apple partition map. A whole disk is
answered with its table's scheme, `gpt`, `mbr` or `apm`, then a line for each partition. A line
holds the partition's number, its offset and length in bytes, and the word `detect` answers for
that region. The disk exits 8, since it holds partitions rather than a filesystem. Here is
`detect disk.img` on a disk whose MBR holds an ext4 in its first partition:

```text
mbr
1 1048576 16777216 ext4
ferrosys: disk.img: a partition table claims this image, and no filesystem does; mbr at 512 bytes a block: 1 at 1048576 for 16777216 bytes
hint: --partition N reads the partition the table numbers N
```

`detect --partition 1 disk.img` then answers `ext4`, as `--offset 1048576 --length 16777216`
does. A partition's number is the one its table gives it, which is the number the Linux kernel
names it by:

- A GPT partition is its entry's index, from 1.
- An MBR record is its slot, from 1 to 4, and a logical partition is its place in the chain,
  counted on from `5`. An empty slot's number goes unused. A record of type 0 that counts sectors
  is numbered. So is each record of a chain laid out otherwise than the format has it. The
  standard error names both.
- An APM partition is its entry's index in the map, from 1. The map's own entry and each entry
  for free space are numbered too.

A hybrid installer image can hold an MBR of two records. The first covers its ISO 9660 volume,
from sector 0, and the other the EFI system partition. Both are listed. Where such a record is
the only one, the sector is the boot sector of the volume it covers, and the volume is the
answer.

An extended partition is listed with its slot. Its region begins with the chain's first EBR,
which reads as an MBR of its own, so `detect` answers `mbr` for it. A table inside a partition
counts its own numbers, and its regions are named by `--offset` and `--length`. So are those of a
table met at `--offset`, since `--partition` numbers the partitions of the table at the start of
the file. The standard error names what the disk's table holds out of the ordinary, such as a
damaged backup header.

A table can also hold traces of a partition it does not list, and the standard error names each
with the bytes it covers:

- **An unused entry that is not empty**, `residual entry`. A GPT entry whose type alone was zeroed
  keeps its region, its GUID and its name. An MBR record whose type and count were zeroed keeps
  its start, so its region has a length of zero. A record in the chain of an extended partition
  can keep one as well, and there its number is its slot in its own sector.
- **A partition only the backup lists**, under `headers disagree`. A GPT is stored twice, and
  where the two sound copies differ the primary is the table. Each partition the backup lists
  otherwise is named.
- **A GUID two partitions share**, `duplicate guid`. A partition's GUID is its own, so a second
  one is a copy or an edit.
- **Bytes where a GPT header's block has zeros**, `reserved bytes`. No checksum covers the end of
  that block, so data can sit there unseen by the tools that check one.

Here is `detect disk.img` on a GPT whose second entry had its type zeroed:

```text
gpt
1 51200 131072 ext4
ferrosys: disk.img: gpt table: residual entry (conformance) at byte 1152: entry 2 is of type zero, which marks it unused, and still holds the UniquePartitionGUID 5054A102-0000-4000-8000-000000000002, LBA 612 to 867, a name: 2 at 313344 for 131072 bytes
```

`--offset 313344 --length 131072` then reads what is there. Each of these can have an ordinary
cause. A tool can clear one field of an entry and no more, or be stopped between the primary and
the backup.

A crafted table can name tens of thousands of regions, each holding a table as long. `detect`
reads at most 2 GiB of what one disk's partitions hold. A partition it had not answered by then is
`unread`, and `detect --partition N` reads it alone.

`--json` gives a whole disk the family `partitioned` and the scheme as its variant. Its `table`
holds the scheme, the block, each partition, and the table's `anomalies`. An anomaly has a `kind`,
a `severity`, an `offset`, a `detail`, and the `partitions` it names. A partition carries its
`number`, `offset` and `length`, its `type` and `name`, and the fields its scheme keeps. Beside
them are `family`, `variant` and `claims`, as `detect --json` answers for that region.

A table and a filesystem both claiming one image is answered `ambiguous`, as two families are. A
filesystem made over a whole partitioned disk can leave the GPT's backup header in its last
sector. With no MBR in front of it, such a GPT gives way to the filesystem, which is the answer.

A filesystem made over another can leave the first one's structures where the second writes
nothing. An ext superblock in the space a btrfs leaves unused is one. A medium that held a
btrfs and was formatted as exFAT by `mkfs.exfat` is another, since the btrfs superblock
outlives the format. The image alone does not say which of the two it holds. Here is
`detect reused.img` on one:

```text
ambiguous
ferrosys: reused.img: ext4 and btrfs each claim this image
hint: -t FAMILY reads the image as the family named, one of ext, fat, exfat, btrfs and apfs
```

`--json` lists every claim under `claims`. `-t FAMILY` asks whether one family claims the
image, and as which variant: `detect -t btrfs reused.img` answers `btrfs`.

`inspect` and `extract` refuse such an image the same way, and each takes the same `-t` to
read it as the family named. An image that family does not claim exits 8, and says nothing of
what the image does hold. `identity` refuses it too, and takes `-t ext`.

A FAT volume is never claimed by its boot signature. `0xAA55` at the end of sector 0 appears
on every bootable sector ever written. That includes the master boot record of a disk whose
*partition* holds an ext4 filesystem. A FAT volume is claimed only when the whole
parameter block is internally consistent. That is what keeps a healthy filesystem of
another family from being claimed as this one as well.

This asks what an image *is*, not whether it is sound. An image with a quirk `inspect`
would refuse still classifies here. An unrecognized image exits 8, since there is no
filesystem to have an opinion about.

## `identity`

```console
$ ferrosys identity --uuid "$(uuidgen)" --label rootfs rootfs.img
3 superblock copies written, journal superblock updated
```

Changes what an existing ext filesystem is known by: its UUID, its volume label, or the seed
its metadata checksums derive from. It is the one command that writes to an image it did
not create, and the only one whose destination already holds something worth keeping.

An image another family claims as well is refused before anything is written. Its
structures could be the filesystem the image holds, and a rewrite would write ext's fields
over them. `-t ext` names ext as the filesystem to rewrite.

Every superblock copy is rewritten, the primary and each group's backup alike. So is the
journal's own record of the UUID. No copy is left claiming the old identity. Each copy
is patched where it lies, and keeps every field this change does not name, including the
ones this tool has no opinion about.

Nothing is written until every copy has been read and every check has passed, so a refusal
leaves the image exactly as it was. The image is rewritten in place, a few bytes in each
copy.

A run cut short partway through the writing is finished by running the same command again.
That holds whichever copies reached the disk, which after a power loss is any subset of them.
The second run leaves the image byte for byte as one uninterrupted run would have. Success
is reported only once the writes are on the disk.

The journal keeps its own copy of the UUID, and on most images a checksum over it. Linux
sets `csum_v3` on the log of any `metadata_csum` filesystem the first time it mounts one. An
image that has ever been used therefore carries a crc32c covering the whole journal
superblock. A rescue image being cloned is one such image, and so is a rootfs that was
booted once and is now being re-stamped per device. That word is recomputed with the UUID,
so the log stays one the kernel will load.

A journal whose stored checksum does not match its contents is refused, as a damaged
filesystem superblock is. Writing a correct checksum over wrong bytes would replace a fault
a checker finds with one it does not. So is a journal whose first block is not a journal
superblock at all.

A filesystem needing journal recovery is refused too. Recovery at its next mount would write
the journal's copy of the superblock back over the new identity. Mount it, or run `e2fsck`,
first. So is one whose journal holds transactions while its superblock asks for no recovery,
which a superblock restored from a backup can leave. Run `e2fsck` on that one first.

At least one of `--uuid`, `--label`, and `--set-checksum-seed` is required. A run that would
write nothing is a command line that meant to say something.

`--offset` and `--length` point it at a filesystem inside a whole-disk image, as every
image-reading verb takes them, and so does `--partition N`. Nothing past the region's end is read
or written, and a filesystem longer than its region is refused untouched. This command
rewrites ext identity fields. Pointed at a sound volume of another family, it refuses with
the word `detect` prints for what the image holds. The volume is fine and the request does
not apply to it. That is a different verdict from a damaged filesystem, and it carries a
different exit code.

### When the UUID is the checksum seed

```console
$ ferrosys identity --uuid "$(uuidgen)" legacy.img
ferrosys: legacy.img: changing the UUID would invalidate every metadata checksum: this filesystem
has metadata_csum without metadata_csum_seed, so its checksums are seeded from the UUID
itself — set the checksum seed to keep them valid
$ ferrosys identity --uuid "$(uuidgen)" --set-checksum-seed legacy.img
1 superblock copies written, journal superblock updated, metadata_csum_seed set
```

Under `metadata_csum`, every metadata object in the filesystem carries a checksum seeded
from the filesystem's seed. Those objects are each group descriptor, inode, bitmap,
directory block, and extent node. Where `metadata_csum_seed` is set, that seed is a
superblock field and the UUID is free to move. Where it is not, the seed *is* the UUID, so
changing the UUID invalidates every checksum in the image at once.

That is refused rather than half-performed. `--set-checksum-seed` is the way through. It
records the seed the current UUID implies and turns `metadata_csum_seed` on, after which
the UUID moves and every existing checksum stays valid. It is asked for rather than assumed
because it sets an incompatible feature. A kernel that does not know `metadata_csum_seed`
will not mount the result.

Images `ferrosys format` writes carry `metadata_csum_seed` already, so this is a question
about filesystems made elsewhere.

### When the UUID is the filesystem's to keep

Two features refuse a new UUID outright. A label changes on either.

Under `uninit_bg` without `metadata_csum`, each group descriptor carries a checksum over the
UUID, and nothing records a seed for it. Filesystems formatted before `metadata_csum` was a
default carry it. Under `stable_inodes`, the filesystem says its UUID does not change, whatever
its checksums derive from.

## A round trip, end to end

```console
$ tar -cf rootfs.tar -C rootfs .
$ ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
      --from-tar rootfs.tar rootfs.img
$ ferrosys inspect rootfs.img
$ ferrosys extract rootfs.img --to-tar - | tar -tv
```

Or with a tree at both ends, and the size taken from the tree rather than named:

```console
$ ferrosys format --size auto --slack 20% --uuid "$(uuidgen)" --time 1700000000 \
      --from-dir rootfs --owner 0:0 rootfs.img
$ ferrosys extract rootfs.img --to-dir unpacked --skip-privileged
```

Every time is UTC, printed as `YYYY-MM-DDTHH:MM:SSZ`. The tool has no time zone and no
locale.
