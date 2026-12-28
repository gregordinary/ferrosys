# Resize-safe geometry

You can grow an ext2, ext3, or ext4 image from ferrosys in place, up to a maximum size that is fixed
when you format it. This page describes the geometry that makes that safe.

Growing in place this way only applies to the ext family. FAT12, FAT16, FAT32, and exFAT each fix
their allocation tables at format time, and a resize rewrites those tables. btrfs grows through its
own chunk tree under a running kernel. An APFS container shares one pool of blocks among its
volumes.

An ext4 filesystem grows by adding block groups, and each new group needs a slot in the
group-descriptor table. If nothing was set aside for that table to grow, the kernel converts the
filesystem to a distributed descriptor layout the first time it grows. That in-place conversion can
corrupt the filesystem.

`ferrosys` writes a geometry that never needs that conversion. The distributed layout is called
`meta_bg`, and the writer never produces it. An image that was grown somewhere else can have it,
though, so the reader does open one.

Two structures make growth safe. ferrosys works both of them out before it writes any byte.

## Reserved descriptor blocks

When you format an image, you can give a **maximum grow target**, which is the largest size the
image can ever occupy. The formatter reserves exactly enough group-descriptor-table blocks to
describe a filesystem that large. The resize inode tracks the reservation: its double-indirect map
points at the reserved blocks in the primary group and in every backup. As the filesystem grows
toward the target, it uses up those blocks in place, and the descriptor table never has to move.

If you know which device you'll flash the image to, use that device's size as the target. ferrosys
doesn't derive a target from the image's size by a fixed multiplier. It honors the one you give, up
to the format's maximum. If a target is larger than the reservation can represent, the planner
rejects it. The alternative would be a filesystem that needs the corrupting conversion to grow.

If you don't give a target, ferrosys reserves as much as it can. The limit is one block in
sixty-four of the filesystem for each copy of the reservation.

A full map in the resize inode takes 1024 blocks a copy at a 4096-byte block, whatever the image's
size. Those 1024 blocks are a sixty-fourth of a 256 MiB filesystem, but a quarter of a 16 MiB one.
From 256 MiB up, the reservation is therefore the whole map, and the filesystem can grow to about
8 TiB. Below that, it is the share the image can spare. For example, a 16 MiB image reserves 64
blocks and can grow online to 520 GiB.

There is a copy of the reservation beside the superblock and beside each of its backups. The total
cost is the reservation times the number of copies, which is at most one block in thirty-two of the
filesystem. At a 4096-byte block:

| Filesystem | Groups | Copies | Reserved per copy | Cost |
| --- | --- | --- | --- | --- |
| 16 MiB | 1 | 1 | 64 blocks | 1.6% |
| 128 MiB | 1 | 1 | 512 blocks | 1.6% |
| 256 MiB | 2 | 2 | 1024 blocks | 3.1% |
| 512 MiB | 4 | 3 | 1024 blocks | 2.3% |
| 1 GiB | 8 | 5 | 1024 blocks | 2.0% |
| 4 GiB | 32 | 8 | 1024 blocks | 0.8% |

The default reservation can be smaller than that. The filesystem keeps every group that it would
have with no reservation, and the last group can be a short one. If that group has room for its own
metadata but not for a whole copy of the share as well:

- Every copy is cut down to what the group has room for. If the group has room for nothing more,
  nothing is reserved in any copy.
- Every copy is smaller still if copies that large would push a flex block group's packed tables
  past the filesystem's end.
- The group is left off only if keeping it would leave those tables no room at all. With no
  reservation, that size is refused.

The default reservation only uses room that the groups and the filesystem's own structures leave
free. If a size formats with no reservation, it therefore formats with the default one too. The
reservation does take room that your files could use. If your tree fills the image to within that
cost, build it with `--grow none`.

## Superblock and descriptor backups

ferrosys copies the superblock and the group-descriptor table into backup groups by the
`sparse_super` rule. The backups are in group 1, and in the groups that are powers of 3, 5, and 7.
If the primary copy is damaged, a checker can recover the filesystem from a backup. Growing the
filesystem doesn't disturb the backups.

## Flex block groups

A flex block group packs the block bitmaps, inode bitmaps, and inode tables of its groups into its
first group. The remaining groups are contiguous data space. ferrosys computes the packing to the
byte. That includes a partial final group, and the table slots that a single-group flex block group
reserves for later growth.

With all of this in place, a kernel can grow the image in place and online, up to its declared
maximum. A checker accepts it as clean at every size along the way.
