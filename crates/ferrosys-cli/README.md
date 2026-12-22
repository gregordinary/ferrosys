# ferrosys-cli

The `ferrosys` command line: create a filesystem, report on one, and read one back. One
binary carries five families:

- ext2, ext3, and ext4
- FAT12, FAT16, and FAT32
- exFAT
- btrfs
- APFS

It creates, reports on and reads all five: btrfs subvolumes, and APFS volumes and their
snapshots, included. It runs in userspace as a single self-contained binary, in safe Rust,
over [`ferrosys`](https://crates.io/crates/ferrosys). It builds on Rust 1.88 or newer.

> **Status:** ferrosys is under active development. The version numbers follow the `0.x`
> semantics of Cargo, so a breaking change increases the minor version.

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

## The five subcommands

### `format`

`format` writes a filesystem of the type `--type` names: `ext2`, `ext3`, `ext4`, `fat12`,
`fat16`, `fat32`, `exfat`, `btrfs`, or `apfs`. The default is `ext4`. The source is a tar
archive (`--from-tar`), a directory tree on this machine (`--from-dir`, with
`--owner UID:GID` to override the host's ownership), or empty. You name the size, or
give `--size auto`, which finds it from the contents.

The size, the timestamps, and the family's own identity are inputs. The identity option is
`--uuid` for ext, `--volume-id` for FAT, `--volume-serial` for exFAT, `--fsid` for btrfs,
and `--container-uuid` for APFS. Each APFS volume is one `--volume` naming its identifier
and its name. The tool reads only what you give it, so the
same inputs write the same image every time.

Each family's geometry has its own options. ferrosys refuses an option that belongs to
another family, and names it. `--dry-run` reports the geometry and writes nothing. The image
takes its name only once it is whole and its manifest and receipt are written, and `--force`
lets it replace a file already there.

`--manifest FILE` records the arguments, every entry of the source with its content's
SHA-256, and the image's SHA-256, one JSON object a line. `--check-manifest FILE` writes the
image again and exits 4 if any line of that record differs, naming each line. A recipe and its
manifest can then be kept in place of the image. `--digest md5,sha1` records either or both beside
each SHA-256.

Walking a tree records Linux inode metadata and Linux extended attributes, so
`--from-dir` runs on Linux. `--from-tar` reads an archive on any platform the binary
builds for.

### `inspect`

`inspect` reports what a filesystem says about itself and whether it is sound. The output
is a table a person reads, JSON, or SARIF for a pipeline that ingests findings.

A full scan walks every structure the family has, and collects each deviation as a typed
anomaly:

| Family | What a scan walks |
|---|---|
| ext | Group descriptors, bitmaps, inodes, extent trees, directory hash indexes, and the journal |
| FAT | Both allocation tables and every chain |
| exFAT | The allocation bitmap, the up-case table, and every entry set |
| btrfs | The chunk map, every tree, and every metadata block's checksum |
| APFS | One volume's file-system tree, every node's checksum, and the counts the volume keeps |

A btrfs report also lists the subvolumes and which of them is the default. An APFS report
lists every volume of the container, its role, and whether it is read. It also lists the
snapshots of the volume the scan read, which is the one `--volume` names. `--fail-on`
sets the severity at which the run fails.

### `extract`

`extract` reads the contents back, in one of seven forms:

- A tar archive
- A directory tree on this machine (`--to-dir`, the inverse of `--from-dir`)
- One file's bytes
- One path's full metadata (`--stat`, extended attributes and decoded ACLs included)
- One inode by its number (`--cat-inode`, `--stat-inode`, `--list-inode`), whether or not a name leads to it
- A listing, as text, as JSON, or as the body file a timeline is built from (`--bodyfile`), with each file's MD5 under `--digest md5`
- A manifest of what the image holds (`--manifest`), which `--check-manifest` holds a later read to, by this version of the tool or another

A btrfs is read the same way, subvolumes included. A path crosses a subvolume boundary the
way it crosses a directory. An APFS container is read one volume at a time. `--volume`
names it, by name, identifier, or slot, and `--snapshot` names one of its snapshots.

### `detect`

`detect` says which filesystem an image holds: one word, at an offset if asked. A whole disk is
answered with its partition table's scheme and a line for each partition. `--partition N` reads
one of them on every verb that reads an image, and `--block-size N` names the logical block a GPT
or an MBR counts in.

### `identity`

`identity` changes what an existing ext filesystem is known by: its UUID, its volume
label, and the seed its metadata checksums derive from. It writes every superblock copy,
and the journal's own record of the UUID. It writes nothing until every check has passed,
and refuses a filesystem needing journal recovery, which its next mount would undo.

## A read leaves the image as it was

`detect`, `inspect` and `extract` open the image to read it and for nothing else. An ext
journal that needs replaying is replayed in memory. The tests run every option of the three
over each family, volumes left mounted by a crash among them. They hold each image to the
bytes, the length and the times it had. `identity` is the command that writes to an image it
is given.

## Streams and exit codes

The standard output carries exactly one artifact per run: a report, a listing, a tar
stream, or one file's bytes. Everything else goes to the standard error, so a pipe never
receives a summary line in place of an artifact.

The exit codes mirror the exit codes of `e2fsck`. The line between 4 and 8 is whether an
opinion about a filesystem could be formed at all:

| Code | Meaning |
| ---- | ------- |
| `0`  | The command did what it was asked, and any filesystem it read is sound. |
| `1`  | The command did what it was asked, by reading the filesystem on past what `--strict` refuses. |
| `4`  | A filesystem was read, and it is bad. Or a run wrote or read an image that is not the one `--check-manifest` records. |
| `8`  | The command could not be carried out. The host got in the way, the bytes are no filesystem, a cap stopped a read, or the request is beyond the build or family. |
| `16` | The command line could not be understood. |

## Documentation

The guide's [command-line chapter](https://gregordinary.github.io/ferrosys/cli.html) covers
every subcommand and option.

## License

Licensed under either of Apache License, Version 2.0 or the MIT license, at your option.
The binary carries every family and every decoder, and with them two crates under licenses
of their own. One is `ferrosys-ucd`, whose Unicode tables are data from the Unicode Character
Database, distributed under the Unicode License v3 (`LICENSE-UNICODE`). The other is
`ferrosys-lzfse`, whose LZVN and LZFSE decoders are derived from Apple's lzfse project,
distributed under the BSD-3-Clause license. The LZBITMAP decoder reads the layout libzbitmap
decodes. The notices for both are in `THIRD-PARTY-NOTICES`.
