# Safe by construction

`ferrosys` is written entirely in safe Rust. It forbids `unsafe` at the crate root, and so do
`ferrosys-ucd`, `ferrosys-lzfse` and `ferrosys-cli`:

```rust,ignore
#![forbid(unsafe_code)]
```

No item in a crate can override `forbid`, so this covers every line of the workspace. It doesn't
cover the dependencies. The Safety section of the crate's README says which crates each feature
adds to your build, and which of them use `unsafe`. The script `ci/readme-facts.sh` measures that
table from the tree.

## Byte order of the on-disk types

A filesystem's byte order is part of its format, and doesn't depend on the host. ext2, ext3, and
ext4, FAT12 through FAT32, exFAT, btrfs, and APFS all store their structures little-endian.

Three structures are big-endian:

- The jbd2 journal in an ext filesystem: its superblock, and every descriptor, commit, and revoke
  block in its log.
- The header and the map of a resource fork, where a compressed APFS file is stored in one.
- An Apple partition map. The other two partition tables, GPT and MBR, are little-endian.

ferrosys reads and writes each on-disk structure one field at a time, through accessors that say
which byte order they use. An image therefore comes out the same on every architecture. If you
build one on a big-endian host, it is byte-identical to one built on a little-endian host.
