# ferrosys-cli

The `ferrosys` command creates a filesystem, reports on one, and reads one back. One binary
includes five families:

- ext2, ext3, and ext4
- FAT12, FAT16, and FAT32
- exFAT
- btrfs
- APFS

It creates, reports on and reads all five, including btrfs subvolumes, and APFS volumes and their
snapshots. It runs in userspace as a single self-contained binary, in safe Rust, and is built on
the [`ferrosys`](https://crates.io/crates/ferrosys) library. It builds on Rust 1.88 or newer.

> **Status:** ferrosys is under active development, and its version numbers follow Cargo's
> `0.x` rules. A breaking change increases the minor version, and a `0.x` requirement only
> resolves within that minor version. You only get a breaking release if you ask for it.

```sh
cargo install ferrosys-cli

ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
    --from-tar rootfs.tar rootfs.img
ferrosys inspect rootfs.img
ferrosys extract rootfs.img --to-tar - | tar -tv
ferrosys detect rootfs.img          # prints: ext4

ferrosys format --type fat32 --size auto --volume-id 1a2b3c4d --time 1700000000 \
    --owner 0:0 --accept-loss all --from-dir seed/ seed.img
ferrosys format --type exfat --volume-serial 1234abcd --size 4G card.img
ferrosys format --type btrfs --size 2G --fsid "$(uuidgen)" --time 1700000000 \
    --subvol "$(uuidgen)":/@root --default-subvol /@root --from-dir staged/ root.img
ferrosys extract root.img --cat /@root/etc/hostname
ferrosys format --type apfs --size auto --slack 8M --time 1700000000 \
    --container-uuid "$(uuidgen)" --volume "case-sensitive:$(uuidgen)":ramdisk \
    --owner 0:0 --from-dir staged/ ramdisk.img

ferrosys inspect fedora-root.img
ferrosys extract fedora-root.img --cat /etc/os-release

ferrosys inspect disk.img
ferrosys extract disk.img --volume Data --to-tar - | tar -tv
```

Each [release](https://github.com/gregordinary/ferrosys/releases) from 0.11.0 on also has the command
as a static program for 64-bit x86 Linux.

## Subcommands

### `format`

`format` writes a filesystem of the type you choose with `--type`: `ext2`, `ext3`, `ext4`,
`fat12`, `fat16`, `fat32`, `exfat`, `btrfs`, or `apfs`. The default is `ext4`. It can be empty, or
have the contents of a tar archive (`--from-tar`) or of a directory tree on your machine
(`--from-dir`). With `--from-dir`, `--owner UID:GID` overrides the host's ownership. Give the image
size, or use `--size auto` to fit it to the contents.

The size, the timestamps, and the family's own identity are inputs. Each family has its own
identity option:

- `--uuid` for ext
- `--volume-id` for FAT
- `--volume-serial` for exFAT
- `--fsid` for btrfs
- `--container-uuid` for APFS, and one `--volume` for each volume, with its identifier and its name

The tool only reads what you give it, so the same inputs write the same image every time. This
guarantee is for one ferrosys version.

Each family's geometry has its own options. If you use an option that belongs to another family,
ferrosys refuses it, and the error says which option it was. `--dry-run` reports the geometry and
writes nothing. The image only gets its name once it is complete and its manifest and receipt are
written. If there is already a file with that name, it is only replaced with `--force`.

`--manifest FILE` records the arguments, every entry of the source with its content's SHA-256, and
the image's SHA-256, as one JSON object per line. `--check-manifest FILE` writes the image again,
and exits 4 if any line of that record differs, listing each one. You can then keep a recipe and
its manifest instead of the image. `--digest md5,sha1` records either or both beside each SHA-256.

`--from-dir` runs on Linux, because it records Linux inode metadata and Linux extended attributes.
`--from-tar` reads an archive on any platform the binary builds for.

### `inspect`

`inspect` reports what a filesystem says about itself, and whether it is sound. The output is a
table for a person to read, JSON, or SARIF for a pipeline that ingests findings.

A full scan walks every structure the family has, and collects each deviation as a typed
anomaly:

| Family | What a scan walks |
|---|---|
| ext | Group descriptors, bitmaps, inodes, extent trees, directory hash indexes, and the journal |
| FAT | Both allocation tables and every chain |
| exFAT | The allocation bitmap, the up-case table, and every entry set |
| btrfs | The chunk map, every tree, and every metadata block's checksum |
| APFS | One volume's file-system tree, every node's checksum, and the counts the volume keeps |

A btrfs report also lists the subvolumes, and says which one is the default. An APFS report lists
every volume of the container, its role, and whether ferrosys reads it. It also lists the snapshots
of the volume that the scan read, which you choose with `--volume`.

`--fail-on` sets the severity at which the run fails.

### `extract`

`extract` reads the contents back, in one of these forms:

- A tar archive
- A directory tree on your machine (`--to-dir`, the inverse of `--from-dir`)
- One file's bytes
- One path's full metadata (`--stat`), including extended attributes and decoded ACLs
- One inode by its number (`--cat-inode`, `--stat-inode`, `--list-inode`), whether or not a name
  leads to it
- A listing, as text, as JSON, or as the body file a timeline is built from (`--bodyfile`). Add
  `--digest md5` to put each file's MD5 in the body file
- A manifest of what is in the image (`--manifest`). `--check-manifest` checks a later read against
  it, by this version of the tool or another
- The names left in an ext filesystem that lost its inodes (`--lost-names`)

To read part of an image, list the paths you want in a file, and give it with `--paths-from`.

A btrfs is read the same way, including its subvolumes. A path crosses into a subvolume the way it
enters a directory.

An APFS container is read one volume at a time. Choose the volume with `--volume`, by name,
identifier, or slot. To read one of its snapshots, name it with `--snapshot`.

A FAT volume records its times without a time zone. If you know the zone and the error of the clock
that wrote them, give them with `--clock-zone` and `--clock-error`.

`extract` also reads damaged images and deleted files:

- `--superblock N` opens an ext filesystem by a copy of its superblock.
- `--unreached` reads the files of an ext, btrfs or APFS filesystem that lost their path.
- `--deleted` reads the deleted files that a FAT or exFAT volume still has.
- `--newest-checkpoint` reads an APFS container at its newest state, if that is damaged and macOS
  mounts an older one.
- `--checkpoint XID` reads an APFS container at an earlier checkpoint that it still keeps.
- `--generation N` reads a btrfs as an earlier transaction left it.
- `--bad-ranges FILE` takes the list of the bytes that an imager couldn't read, and names each file
  that has content from them.

The guide's [chapter on recovery](https://gregordinary.github.io/ferrosys/recovery.html) goes
through a damaged disk with these, step by step.

### `detect`

`detect` says which filesystem is in an image, in one word. You can also give it an offset to look
at. For a whole disk, it prints the partition table's scheme and a line for each partition. If an ext
filesystem lost its first superblock, it lists the copies that are left.

Every command that reads an image can read one of those partitions, with `--partition N`.
`--block-size N` gives the size of the logical block that a GPT or an MBR counts in.

### `identity`

`identity` changes what an existing ext filesystem is known by: its UUID, its volume label, and
the seed for its metadata checksums. It writes every superblock copy, and the journal's own record
of the UUID.

It writes nothing until every check has passed. It refuses a filesystem that needs journal
recovery, because the next mount would undo the change.

## Read-only commands

`detect`, `inspect` and `extract` only open the image to read it. If an ext journal needs to be
replayed, they replay it in memory. The tests run every option of the three commands over each
family, including volumes that a crash left mounted. They check that each image keeps its bytes,
its length and its times. `identity` is the command that writes to an image you give it.

## Streams and exit codes

Each run writes at most one artifact to the standard output: a report, a listing, a tar stream, or
one file's bytes. Everything else goes to the standard error, so a pipe never receives a summary
line in place of an artifact.

The exit codes mirror `e2fsck`'s. The difference between 4 and 8 is whether the command could form
an opinion about a filesystem at all:

| Code | Meaning |
| ---- | ------- |
| `0`  | The command did what you asked, and any filesystem it read is sound. |
| `1`  | The command did what you asked, but something it read is in doubt. Only `extract` uses this code, and the standard error says why. |
| `4`  | The command read a filesystem, and it is bad. Or a run wrote or read an image that is not the one `--check-manifest` records. |
| `8`  | The command could not be carried out. The host got in the way, the bytes are not a filesystem, a cap stopped a read, or the request is beyond the build or family. |
| `16` | The command line could not be understood. |

## Documentation

The guide's [command-line chapter](https://gregordinary.github.io/ferrosys/cli.html) covers
every subcommand and option.

## License

Licensed under either of Apache License, Version 2.0 or the MIT license, at your option.
The binary includes every family and every decoder, and with them two crates that have their own
licenses. One is `ferrosys-ucd`, whose Unicode tables are data from the Unicode Character
Database, distributed under the Unicode License v3 (`LICENSE-UNICODE`). The other is
`ferrosys-lzfse`, whose LZVN and LZFSE decoders are derived from Apple's lzfse project,
distributed under the BSD-3-Clause license. The LZBITMAP decoder reads the layout libzbitmap
decodes. The notices for both are in `THIRD-PARTY-NOTICES`.
