# Safe by construction

`ferrosys` forbids `unsafe` at the crate root, as `ferrosys-ucd`, `ferrosys-lzfse` and
`ferrosys-cli` do at theirs:

```rust,ignore
#![forbid(unsafe_code)]
```

`forbid` is the level no item can override, so every line of the workspace is safe Rust. The
crate README's Safety section says which crates each feature adds to a build, and which of them
use `unsafe`. `ci/readme-facts.sh` measures that table from the tree.

## On-disk types serialize through explicit byte accessors

All five families fix their byte order in the format, not in the host. ext2, ext3, and
ext4, FAT12 through FAT32, exFAT, btrfs, and APFS all store their structures little-endian.
The jbd2 journal an ext filesystem carries is big-endian: its superblock and every
descriptor, commit, and revoke block in its log. So is an Apple partition map, where a GPT and
an MBR are little-endian.

Every family reads and writes each on-disk structure field by field, through explicit
accessors of the order that structure defines. The byte layout is therefore spelled out
at every field. The result is portable across architectures: an image built on a
big-endian host is byte-identical to one built on a little-endian host.
