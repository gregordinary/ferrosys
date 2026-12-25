# Where the code comes from

`ferrosys` is distributed under MIT OR Apache-2.0, and this page says what each part of it is
written from. Every rule of a format rests on one of these:

- **Published documentation**: a format's specification or documentation, an RFC, or a paper.
- **Permissively licensed code**, named here with its license and what was taken from it.
- **Observation**: what a tool prints and writes, and what a kernel does with an image, when it is
  run. A comment that states an observed rule says so.

## Filesystems and partition tables

| Part | Documentation | Code | Observed |
|---|---|---|---|
| ext2, ext3, ext4 | the kernel documentation's ext4 and jbd2 pages; acl(5) | ext4-view, FreeBSD's ext2fs | e2fsprogs 1.47.4, a Linux kernel |
| FAT12, FAT16, FAT32 | Microsoft's FAT32 File System Specification | none | dosfstools 4.2, mtools 4.0.49, a Linux kernel |
| exFAT | Microsoft's exFAT file system specification, 1.00 | none | exfatprogs 1.4.3, libexfat 1.4.0, a Linux kernel |
| btrfs | the btrfs documentation and manual pages; the Data Structures page of the archived btrfs wiki | none | btrfs-progs 7.3, a Linux kernel |
| APFS | Apple File System Reference; the Unicode Standard | none | `newfs_apfs`, `fsck_apfs` and the kernel of macOS 14, 15, 26 and 27 |
| GPT and MBR | the UEFI specification, 2.10; Microsoft's "How Basic Disks and Volumes Work" | none | util-linux 2.42.4, parted 3.8, a Linux kernel, macOS |
| Apple partition map | *Inside Macintosh: Devices*; Technical Note TN1189 | none | parted 3.8, a Linux kernel, macOS |

`ci/catalog/exfat.json` in the repository lists exFAT's rules one by one, each with its clause or
its observation, the code that applies it, and the test that holds it.

## Hashes, checksums and codecs

| Part | Written from |
|---|---|
| CRC-32, CRC-32C, CRC-16 | their polynomials and the definition of the division |
| MD5 | RFC 1321 |
| SHA-1, SHA-256 | FIPS 180-4 |
| BLAKE2b | RFC 7693 |
| XXH64 | the xxHash specification |
| ext directory-name hashes | RFC 1320 for MD4, Wheeler and Needham's paper for TEA; ext4-view and FreeBSD's ext2fs for how each is applied to a name |
| LZO | the kernel documentation's LZO stream format page |
| LZBITMAP | the layout libzbitmap decodes |
| LZVN, LZFSE | the `ferrosys-lzfse` crate, derived from Apple's lzfse project |
| zlib, zstd | the `miniz_oxide` and `ruzstd` crates |
| APFS name comparison | the `ferrosys-ucd` crate, tables from the Unicode Character Database |

## Permissively licensed code

| Project | License | What was taken |
|---|---|---|
| ext4-view | MIT OR Apache-2.0 | how a name is packed into words, the words of each half-MD4 round, the number of TEA cycles, and the seed used where none is set (`src/hash.rs`) |
| FreeBSD's ext2fs | BSD-2-Clause | the legacy directory hash, the unsigned forms, the minor hash and the end of the hash space (`src/hash.rs`); the hashes of an extended-attribute block (`src/ondisk/xattr.rs`) |
| libzbitmap | MIT | the LZBITMAP layout (`src/compress/lzbitmap.rs`) |
| Apple's lzfse | BSD-3-Clause | the decoders of the `ferrosys-lzfse` crate, which carries that license |

The first three are read for the rule, and the code here is this project's own. Their notices are in
`THIRD-PARTY-NOTICES`.

## What a shared source means for a comparison

Two readers written from one source can share its mistakes. Where this crate follows another
implementation, its results are also held to a tool that shares nothing with either:

- Every directory-name hash is compared with what e2fsprogs's `debugfs` reports, and `e2fsck` checks
  the indexes and the attribute hashes of the images.
- LZBITMAP is decoded beside libzbitmap, and read from files macOS wrote with macOS's own reading
  as the answer.

A project that compares `ferrosys` with ext4-view on directory hashes, or with libzbitmap or a decoder
derived from either on LZBITMAP, is comparing two readers of one source.
