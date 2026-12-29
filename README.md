# ferrosys

ferrosys is a pure-Rust library and command-line tool for building and reading filesystem
images. It works on ordinary files and byte streams in userspace, in safe Rust. It has five
filesystem families:

- ext2, ext3, and ext4
- FAT12, FAT16, and FAT32
- exFAT
- btrfs
- APFS

Each family is a Cargo feature. The default build includes the first four. If you only need
one, turn the default features off and name it. To add APFS, enable it along with the decoders
for its compressed files: `--features apfs,lzvn,lzfse,lzbitmap`.

This Cargo workspace has four crates:

- [`ferrosys`](crates/ferrosys) is the library. Every family has a reader and a writer.
- [`ferrosys-cli`](crates/ferrosys-cli) is the `ferrosys` command. It includes all five
  families.
- [`ferrosys-ucd`](crates/ferrosys-ucd) has the Unicode Character Database tables used to
  compare APFS names, under the Unicode License v3. The library's `apfs` feature depends on it.
- [`ferrosys-lzfse`](crates/ferrosys-lzfse) has the LZVN and LZFSE decoders. They are derived
  from Apple's lzfse project, under its BSD-3-Clause license. The library's `lzvn` and `lzfse`
  features depend on it.

Every crate in the workspace builds on Rust 1.88 or newer.

> **Status:** ferrosys is under active development, and its version numbers follow Cargo's
> `0.x` rules. A breaking change increases the minor version, and a `0.x` requirement only
> resolves within that minor version. You only get a breaking release if you ask for it.

## Capabilities

### Filesystem families

Each family is a separate on-disk format with its own reader and writer:

- **ext2, ext3, ext4.** One lineage, from the classic direct/indirect block map to
  extent trees of any depth.
- **FAT12, FAT16, FAT32.** One lineage. The number of clusters decides which of the three a
  volume is.
- **exFAT.** A separate format that only shares part of its name with FAT. Each volume has an
  allocation bitmap, and an up-case table that the reader uses to match names.
- **btrfs.** A copy-on-write filesystem made of B-trees over a logical address space. A chunk
  tree maps that space onto the device, and every metadata block has its own checksum. ferrosys
  reads a whole btrfs volume, and writes a complete one, subvolumes included, from a source tree.
- **APFS.** A container of volumes under a checkpoint. Each volume is a tree of records found
  through an object map, and every object has its own checksum.

ferrosys reads the volumes of an APFS container and their snapshots. It refuses an encrypted or
a sealed volume, and the error says which. It also reads the files macOS compresses with zlib,
LZVN, LZFSE or LZBITMAP, and the ones stored whole behind a compression header.

It writes APFS containers too, with a source tree for each volume. Each entry keeps its BSD
flags, and a compressed file keeps its stored form. With the same identifiers and time, an
empty container matches what `newfs_apfs` writes to a file, block for block.

### Resize-safe ext geometry

You can grow an ext image in place later, and its descriptor table stays where it is. The writer
places backup descriptors and reserves GDT blocks for this, and you choose how much growth to
reserve for.

### Byte-reproducible images

The same inputs always give the same image. The identifiers and timestamps in an image are
inputs too, and the writer adds nothing else of its own.

This guarantee is for one ferrosys version. `ext::FeatureSet::DEFAULT` means the same feature
words in every version, and `ext::FeatureSet::LATEST` tracks current `mke2fs`. With either one,
the bytes written can differ from one version to the next.

### Fidelity and accepted loss

An ext image keeps everything in a source tree:

- Every file type, with ownership and mode bits
- Nanosecond timestamps
- Extended attributes and POSIX ACLs

The filesystem has metadata checksums, a jbd2 journal, and an orphan file.

Some formats can't store everything in your tree. In that case, ferrosys lists each property that
the format can't keep.

### Reader robustness

The reader bounds-checks every field, and a bad one is a typed error. It also reads images that
other tools wrote. You can scan a whole image for problems, and get the findings as JSON, SARIF,
or a table.

A scan allocates memory in proportion to the bytes in the image, not to a count that the image
declares.

### Streaming and sparse images

ferrosys streams in both directions. The writer only writes the blocks the filesystem uses, so
an image stays sparse and can be larger than memory. The reader goes through a file one window
at a time, so extracting many gigabytes takes no more memory than extracting a few.

ext images use 64-bit block addressing, so they can be larger than 16 TiB.

### Sources and sinks

You can build any family's image from a tree you describe in code, a tar archive, or a
directory on your machine. You can extract any family's image to an archive or a directory.

File contents are passed as handles, so formatting needs memory for the largest single file at
most, not for all of them together.

### Records, partitions and deleted files

- A manifest records an image and every entry in it. Each file has its SHA-256, and its MD5 or
  SHA-1 if you ask for them. You can check a later run against it.
- ferrosys reads the GPT, MBR or Apple partition map of a whole disk, and lists its partitions.
- It lists the deleted files that a FAT or exFAT volume still has, and can write them out.
- It opens an ext filesystem by a copy of its superblock, if the first one is lost.
- It finds the files of a damaged ext filesystem that no path leads to, by their inodes. If the
  inodes are lost, it lists the names that are left.
- It reads the whole image, or only the paths you choose.
- If you know how the clock of a FAT or exFAT volume was set, it corrects the volume's times.
- If an imager couldn't read some sectors, ferrosys lists each file with content from them, and
  which parts of the file are affected.

The [crate README](crates/ferrosys/README.md) and the
[guide](https://gregordinary.github.io/ferrosys/) have the complete feature list.

## The command line

Install the binary:

```sh
cargo install --path crates/ferrosys-cli
```

Each [release](https://github.com/gregordinary/ferrosys/releases) from 0.11.0 on also has the
command as a static program for 64-bit x86 Linux.

Write an ext4 image from a tar archive, inspect it, and read it back:

```sh
ferrosys format --size 512M --uuid "$(uuidgen)" --time 1700000000 \
    --from-tar rootfs.tar rootfs.img
ferrosys inspect rootfs.img
ferrosys extract rootfs.img --to-tar - | tar -tv
```

Write a FAT32 image and an exFAT image:

```sh
ferrosys format --type fat32 --size auto --volume-id 1a2b3c4d --time 1700000000 \
    --owner 0:0 --accept-loss all --from-dir seed/ seed.img
ferrosys format --type exfat --volume-serial 1234abcd --size 4G card.img
```

Write a btrfs image with a subvolume, and read one file out of it:

```sh
ferrosys format --type btrfs --size 2G --fsid "$(uuidgen)" --time 1700000000 \
    --subvol "$(uuidgen)":/@root --default-subvol /@root --from-dir staged/ root.img
ferrosys extract root.img --cat /@root/etc/hostname
```

Read one volume of an APFS container, first as it is now and then from one of its snapshots:

```sh
ferrosys inspect disk.img
ferrosys extract disk.img --volume Data --to-tar - | tar -tv
ferrosys extract disk.img --volume Data --snapshot before-upgrade --cat /notes.txt
```

| Command | What it does |
|---|---|
| `format` | Writes a filesystem of the type you choose with `--type`, empty or from a tar archive or a directory tree. |
| `inspect` | Reports on a filesystem and says whether it is sound. |
| `extract` | Reads the contents back as a tar archive, a directory tree, one file's bytes, one path's metadata, or a listing, or records them in a manifest. |
| `detect` | Says which filesystem is in an image. |
| `identity` | Gives an ext filesystem a new UUID, label, or checksum seed. |

Choose the image size with `--size`, or use `--size auto` to fit it to the contents. Every command
that reads an image works with all five families. `identity` only works with ext, and says so if
you give it anything else. The exit codes follow `e2fsck`'s.

The [command-line chapter](https://gregordinary.github.io/ferrosys/cli.html) of the guide
covers every option.

## Build and test

```sh
cargo build
cargo test
cargo doc --no-deps            # clean under RUSTDOCFLAGS="-D warnings"
ci/lint-features.sh            # and in every feature configuration
```

## Documentation

Both of these are on GitHub Pages:

- **[The guide](https://gregordinary.github.io/ferrosys/)** introduces the library and the
  command line. It is built with [mdbook](https://rust-lang.github.io/mdBook/) from
  [`book/`](book). To build it yourself, run `mdbook serve book` or `mdbook build book`.
- **[The API reference](https://gregordinary.github.io/ferrosys/api/)** is the crate's
  rustdoc, with every feature on. To build it yourself, run `cargo doc --no-deps --all-features`.

The guide's code examples are compiled against the crate, so they stay in step with the API. To
test them, build the crate into its own directory, then run the tests with the same toolchain:

```sh
cargo build --features fat,exfat,btrfs,apfs --target-dir target/book
RUSTUP_TOOLCHAIN="$(rustup show active-toolchain | cut -d' ' -f1)" \
    mdbook test book -L target/book/debug/deps
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

`ferrosys` and `ferrosys-cli` are under that license. Two crates have their own licenses, and
the library only depends on each one if you enable a feature that uses it:

- [`ferrosys-ucd`](crates/ferrosys-ucd), through `apfs`: its Unicode tables are data from the
  Unicode Character Database, distributed under the Unicode License v3
  ([LICENSE-UNICODE](crates/ferrosys-ucd/LICENSE-UNICODE)).
- [`ferrosys-lzfse`](crates/ferrosys-lzfse), through `lzvn` and `lzfse`: its decoders are
  derived from Apple's lzfse project, distributed under the BSD-3-Clause license
  ([LICENSE](crates/ferrosys-lzfse/LICENSE)).

In the library's default build, all of this project's code is under MIT OR Apache-2.0. The
LZBITMAP decoder reads the layout libzbitmap decodes. The hashes of an ext filesystem follow
ext4-view and FreeBSD's ext2fs. The binary includes all of these, and the notices are in
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
[PROVENANCE.md](crates/ferrosys/PROVENANCE.md) says what each part of the library is written from.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
