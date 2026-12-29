# Installation

You need Rust 1.88 or newer, which is the minimum for every crate in the workspace.

## The library

`ferrosys` is a Rust library. Add it to a project with:

```sh
cargo add ferrosys
```

or by editing `Cargo.toml`:

```toml
[dependencies]
ferrosys = "0.12"
```

It is pure Rust, and its features decide what gets compiled. The first five in the table below are
the filesystem families. The default build has the first four of them, and the three decoders they
use. It can read what a Linux kernel mounts, including a compressed btrfs root filesystem, and it
depends on `thiserror`, `miniz_oxide`, and `ruzstd`.

To add APFS, turn it on along with the decoders for the files a Mac compresses:

```toml
[dependencies]
ferrosys = { version = "0.12", features = ["apfs", "lzvn", "lzfse", "lzbitmap"] }
```

If you turn the default features off, you only get the families that you list. A project that only
needs an ext image compiles no FAT code, for example.

| Feature | Default | What it adds | What it depends on |
|---|---|---|---|
| `ext` | on | The ext2/ext3/ext4 family, in the `ext` module: the formatter, the reader, the feature model, and the on-disk structures | None |
| `fat` | on | The FAT12/FAT16/FAT32 family, in the `fat` module: the formatter, the reader, the geometry planner, the on-disk structures, and the classifier that recognizes a FAT volume | None |
| `exfat` | on | The exFAT family, in the `exfat` module: the formatter, the reader, the planner, the on-disk structures, and the classifier | None |
| `btrfs` | on | The btrfs family, in the `btrfs` module: the reader over its two layers, the formatter, the B-tree engine, the chunk map, and the on-disk structures | None |
| `apfs` | off | The APFS family, in the `apfs` module: the container and volume reader, snapshots, the scan, the geometry planner, the formatter, the on-disk structures, and the classifier | `ferrosys-ucd` |
| `zlib` | on | Reading a btrfs extent, or an APFS file's chunks, compressed with DEFLATE | `miniz_oxide` |
| `lzo` | on | Reading a file whose extents are compressed with LZO1X | None |
| `zstd` | on | Reading a file whose extents are compressed with Zstandard | `ruzstd` |
| `lzvn` | off | Reading an APFS file whose content is compressed with LZVN | `ferrosys-lzfse` |
| `lzfse` | off | Reading an APFS file whose content is compressed with LZFSE. It turns on `lzvn` too, because an LZFSE stream can contain LZVN blocks | `ferrosys-lzfse` |
| `lzbitmap` | off | Reading an APFS file whose content is compressed with LZBITMAP | None |
| `tar` | off | `ArchiveSource` and `ArchiveSink`, which build a filesystem from a tar stream and write one back out as a tar stream. They keep PAX times, `SCHILY.xattr.*` attributes, and `SCHILY.acl.*` records | `tar` |
| `dir` | off | `DirectorySource` and `DirectorySink`, which build a filesystem from a directory tree on this machine and write one back out as a tree. They keep modes, ownership, times, hard links, special files, and extended attributes. Available on Linux, because both use Linux metadata and extended attributes | `rustix` |
| `serde` | off | `Serialize` on the findings types, each family's scan report and planned layout, the fidelity report, `Usage`, and the ext feature model, so that you can put them in a document of your own | `serde` |

A feature turns on a whole family. `ext` is ext2, ext3, and ext4 together, and `fat` is FAT12,
FAT16, and FAT32 together, because the formats in each set share their on-disk structures.

### Licenses

Two crates in the workspace have a license of their own. You only get them if you turn on a feature
that depends on them:

- `ferrosys-ucd` is under the Unicode License v3. It has the Unicode Character Database tables that
  APFS names are compared with, and `apfs` depends on it.
- `ferrosys-lzfse` is under the BSD-3-Clause license of Apple's lzfse project. It has the LZVN and
  LZFSE decoders, which are derived from that project, and `lzvn` and `lzfse` depend on it.

Every other crate in the workspace is under MIT OR Apache-2.0. In the default build, that covers all
of the code from this project.

### Decoders

The six decoder features are named after the algorithm. An encoding belongs to a run of bytes, not
to the format around it. btrfs and APFS are the families here that store compressed runs. If you
choose your own features and want to read those files, add the decoders next to the family:
`--features btrfs,zstd`, or `--features apfs,zlib,lzfse,lzbitmap`.

A missing decoder can affect one file or the whole filesystem:

- If a *file* was stored with an algorithm that your build can't decode, reading that file is an
  error that says which algorithm it was.
- If a *filesystem* says in its feature word that it uses such an algorithm, the reader refuses the
  whole filesystem.

You can verify a filesystem without any of the decoders. Its checksums cover the bytes as they are
stored, so ferrosys checks them whether or not it can decompress those bytes.

### Building without the default features

If you want some families and not others, turn the default features off and list the ones you need:

```toml
[dependencies]
ferrosys = { version = "0.12", default-features = false, features = ["ext", "tar"] }
```

With `default-features = false` and no families, you still get a working build. It has the parts
that don't belong to a family, and it only depends on `thiserror`:

- The `crc32c` primitive
- The source and extraction types
- The partition locator
- `detect`, which says what is in an image

With no family code compiled, `detect` recognizes a whole disk's partition table and no filesystem.

`tar`, `dir`, and `serde` work with any family. A source can feed any family's writer, and a sink
can take from any family's reader. For example, `--no-default-features --features fat,dir` builds a
FAT volume from a directory tree on your machine and extracts one back, with no ext code compiled.
If you want the default families and both sources, add the two features:

```toml
[dependencies]
ferrosys = { version = "0.12", features = ["tar", "dir"] }
```

### Feature unification

Cargo combines the features that every crate in a build asks for. If anything in the build depends
on this crate with a family turned on, that family is on for everyone, and `detect` recognizes it.
Only the final application can choose a subset, not a library that it depends on.

If you're writing a library that depends on this crate, turn the default features off and list the
families you read. Otherwise you turn on the four default families in every build that uses your
library.

The [API reference](./api-reference.md) documents the public interface.

## The command line

The `ferrosys` command writes, inspects, and reads back filesystems from a shell prompt. If you have
Rust, install it from the registry:

```sh
cargo install ferrosys-cli
```

or from a checkout of the workspace:

```sh
cargo install --path crates/ferrosys-cli
```

### A program to download

On 64-bit x86 Linux, you can also download the program. Each
[release](https://github.com/gregordinary/ferrosys/releases) from 0.11.0 on has an archive with it and
a `SHA256SUMS` file. The program is static, so it runs on any distribution, and you don't need Rust or
any library. Check the archive and unpack it:

```sh
sha256sum -c SHA256SUMS
tar -xzf ferrosys-*-x86_64-unknown-linux-musl.tar.gz
./ferrosys-*/ferrosys --version
```

The archive's `licenses` folder has the license of everything in the program.

On 64-bit x86 Linux, you can build the same program byte for byte. To check a download, get the source
of the same version, run `ci/static-build.sh`, and compare the SHA-256 that it prints with the
program's. You need Git, Python, and `rustup`. A machine of another architecture builds the program
too, but its bytes differ.

The program uses the musl C library, whose memory allocator is slower than most distributions'. When
storage is fast, an ext extraction can take up to twice as long: 0.17 seconds instead of 0.10 for 30,000
small files. btrfs takes the same time with both. If that matters to you, build the command with
`cargo install`.

### What it does

It writes to a regular file, takes its identifiers and timestamps as inputs, and uses `e2fsck`'s
exit codes. See [the command-line chapter](./cli.md) for the details.
