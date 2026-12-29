# Code provenance

`ferrosys` is distributed under MIT OR Apache-2.0. This page lists what each part of the library is
written from, and the license of any code used as a source. Every rule of a format comes from one of
these:

- **Published documentation**: a format's specification or documentation, an RFC, or a paper.
- **Permissively licensed code**: this page gives each project's license and what was taken from it.
- **Observation**: what a tool prints and writes when it is run, and what a kernel does with an
  image. A comment in the source that states an observed rule says so.

## Filesystems and partition tables

The last column lists the tools and kernels whose behavior was observed.

| Part | Documentation | Code | Observed |
|---|---|---|---|
| ext2, ext3, ext4 | The kernel documentation's ext4 and jbd2 pages, and acl(5) | ext4-view, FreeBSD's ext2fs | e2fsprogs 1.47.4, a Linux kernel |
| FAT12, FAT16, FAT32 | Microsoft's FAT32 File System Specification | None | dosfstools 4.2, mtools 4.0.49, a Linux kernel |
| exFAT | Microsoft's exFAT file system specification, 1.00 | None | exfatprogs 1.4.3, libexfat 1.4.0, a Linux kernel |
| btrfs | The btrfs documentation and manual pages, and the Data Structures page of the archived btrfs wiki | None | btrfs-progs 7.3, a Linux kernel |
| APFS | Apple File System Reference, and the Unicode Standard | None | `newfs_apfs`, `fsck_apfs` and the kernel of macOS 14, 15, 26 and 27 |
| GPT and MBR | The UEFI specification, 2.10, and Microsoft's "How Basic Disks and Volumes Work" | None | util-linux 2.42.4, parted 3.8, a Linux kernel, macOS |
| Apple partition map | *Inside Macintosh: Devices*, and Technical Note TN1189 | None | parted 3.8, a Linux kernel, macOS |
| Time zone rules, for FAT and exFAT times | The `TZ` environment variable in POSIX.1-2024, and RFC 9636 | None | None |

For exFAT, `ci/catalog/exfat.json` in the repository lists the rules one by one. Each rule has its
clause in the specification or its observation, the code that applies it, and the test that checks
it.

## Hashes, checksums and codecs

| Part | Written from |
|---|---|
| CRC-32, CRC-32C, CRC-16 | Their polynomials and the definition of the division |
| MD5 | RFC 1321 |
| SHA-1, SHA-256 | FIPS 180-4 |
| BLAKE2b | RFC 7693 |
| XXH64 | The xxHash specification |
| ext directory-name hashes | RFC 1320 for MD4, and Wheeler and Needham's paper for TEA. ext4-view and FreeBSD's ext2fs for how each is applied to a name |
| LZO | The kernel documentation's LZO stream format page |
| LZBITMAP | The layout that libzbitmap decodes |
| LZVN, LZFSE | The `ferrosys-lzfse` crate, derived from Apple's lzfse project |
| zlib, zstd | The `miniz_oxide` and `ruzstd` crates |
| APFS name comparison | The `ferrosys-ucd` crate, with tables from the Unicode Character Database |

## Permissively licensed code

| Project | License | What was taken |
|---|---|---|
| ext4-view | MIT OR Apache-2.0 | How a name is packed into words, the words of each half-MD4 round, the number of TEA cycles, and the seed used when none is set (`src/hash.rs`) |
| FreeBSD's ext2fs | BSD-2-Clause | The legacy directory hash, the unsigned forms, the minor hash and the end of the hash space (`src/hash.rs`). The hashes of an extended-attribute block (`src/ondisk/xattr.rs`) |
| libzbitmap | MIT | The LZBITMAP layout (`src/compress/lzbitmap.rs`) |
| Apple's lzfse | BSD-3-Clause | The decoders of the `ferrosys-lzfse` crate, which is under that license |

The first three projects are read for the rule, and the code that applies it here is this project's
own. The notices of those three projects are in `THIRD-PARTY-NOTICES`.

## Comparisons between implementations that share a source

Two readers written from one source can share its mistakes. If this crate follows another
implementation, its results are therefore also checked against a tool that shares nothing with
either of them:

- **Directory-name hashes**: every hash is compared with the one that `debugfs` from e2fsprogs
  reports. `e2fsck` checks the indexes and the attribute hashes of the images.
- **LZBITMAP**: the decoder is run beside libzbitmap. It is also run on files that macOS wrote, and
  the correct result is what macOS itself reads from them.

If you compare `ferrosys` with ext4-view on directory hashes, you are comparing two readers of one
source. The same is true if you compare LZBITMAP results with libzbitmap, or with a decoder derived
from `ferrosys` or libzbitmap.
