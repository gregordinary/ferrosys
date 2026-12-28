# Deterministic output

If you give ferrosys the same source and the same inputs, you get a byte-identical image on any
machine. Every family that it writes works like this by default: ext2, ext3, ext4, FAT12, FAT16,
FAT32, exFAT, btrfs, and APFS.

Other tools take some values from the machine, such as a random identifier or the current time.
Here, every one of those values is an input that you supply. A format only records what it has a
field for, so the list is short in each family:

- **ext2, ext3, and ext4** have three: the **filesystem UUID**, which is a 16-byte value, the
  **directory-hash seed**, and the **timestamps**. A hash-indexed directory orders its names by a
  hash that starts from the seed. The image records the seed, and also whether a name's bytes are
  hashed as signed or unsigned. A directory built on one host therefore reads the same way on
  another.
- **FAT12, FAT16, and FAT32** have two: the **volume serial number** and the **timestamps**. The
  serial number is a 32-bit value in the boot sector and its backup. A directory entry stores a
  calendar date rather than an instant, and ferrosys converts to it in UTC. The machine's own time
  zone never affects an image.
- **exFAT** has one: the **volume serial number**. An empty exFAT volume doesn't record a time
  anywhere, so that one value is enough to reproduce it. Timestamps only get into an image with the
  files that have them.
- **btrfs** has five. The first two are the **filesystem id** that a person sees and the **chunk
  tree id** that every tree block repeats. The others are the **device id**, the **top-level
  subvolume id**, and one **instant**. The format's own tooling takes all five from a random source
  and the clock. In ferrosys they are inputs, so the bytes of the filesystem depend only on what
  you ask for.
- **APFS** has an **identifier** for the container, another for each volume, and one **instant**.
  Every time the container records is that instant. `newfs_apfs` takes the identifiers from a
  random source, and reads the clock for each time as it goes.

If you want a value from the clock or from a random source, compute it yourself and pass it in. The
default doesn't use either.

The values that a filesystem assigns internally are fixed too. ferrosys assigns inode numbers from
the source in sorted path order, and allocates clusters the same way. If you run it twice over one
source, the same objects go in the same places, and the bytes are identical. Anything that affects
the order on disk is sorted, or otherwise put in a fixed order. That includes directory entries,
block groups, and the position of an entry set in its directory.

## The scope of the guarantee

You get identical bytes from identical inputs if you use one version of ferrosys and one feature
set. `ext::FeatureSet::DEFAULT` has the same feature words in every version, and
`ext::FeatureSet::LATEST` tracks current `mke2fs`. With either one, the bytes can still differ from
one version to the next.

If you depend on an exact on-disk format, record the whole policy that the image is built with.
`ext::FormatOptions::policy_pin` writes it out for you. It has the resolved feature set, and other
options that change the bytes, such as the grow reservation. A list of feature names isn't enough,
because it omits the block size and the inode size. A geometry pin records the geometry that one
size resolves to, so it changes if a version resolves that size differently.
