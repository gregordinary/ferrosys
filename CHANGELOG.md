# Changelog

All notable changes to ferrosys are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is below `1.0`, the minor version is the breaking axis: a
breaking change bumps the minor, and the patch covers backward-compatible fixes and
additions.

## [0.12.0] - Unreleased

Reading, scanning and extracting take less time and fewer reads in every family, most of all on
btrfs and APFS. `--size auto` finds the smallest FAT volume for a tree, and an ext scan and a strict
read hold a filesystem to two rules they let pass. `extract` reads a btrfs or APFS filesystem past a
block of its file tree that does not read, and `--unreached` finds the files such a block cut off.
The `ferrosys` command is a quarter smaller.

A breaking release, and these are the changes a caller can see:

- In the library, every family's `format_to` is `format_to(sink, source, size, options)` and
  returns the plan it wrote. Every `FormatPlan::write_to` borrows the plan and returns nothing.
- The FAT format options take `accepted_loss` with a set, as the exFAT ones do. `accept_loss` and
  `accept_all_loss` are gone.
- `format -t fat16 --size auto`, and the other FAT types, can give a smaller volume than 0.11.0
  gives.
- An APFS volume names the version that wrote it, `ferrosys (0.12.0)`. Every other image of a size
  you name has the bytes 0.11.0 writes.
- `ferrosys-ucd` gives functions where it gave constants.
- `fat::TimeField` and `exfat::TimeField` are one type, at both paths.
- `extract` exits 1 for a btrfs or APFS filesystem with a block of its file tree that does not read,
  and gives the other files. It exited 4 and gave none.

The minimum supported Rust version is 1.88, as before. `ferrosys` and `ferrosys-cli` move to `0.12.0`
together, with `ferrosys-lzfse` `0.10.3` and `ferrosys-ucd` `0.10.0`.

### Added

- `NodeKind::from_mode` gives the kind of file a POSIX mode names, and `NodeKind::mode_type` the
  file-type bits a kind has.
- `btrfs::FormatPlan::slack` gives the blocks a plan reserves and does not spend.
- `ext::FormatOptions` has an `accepted_loss` method beside its field, as the other families' options
  have one.
- `json::Object::or_null` writes a field that may have no value.
- `format`, `inspect` and `extract` take `--threads N`, the most threads to take digests on at once.
  Without it they use as many as the system offers. No number changes what is written.
- `Threads` is the same in the library, which works on the calling thread alone unless it is given
  another number. `Manifest::threads`, `OpenOptions::threads` and `btrfs::FormatOptions::threads`
  take it.
- `Manifest::digest_while` digests a run of bytes, such as an image, while what comes after it is
  recorded.
- `format --from-dir` says on the standard error where entries of the tree belong to ids of the
  caller's subordinate ranges in `/etc/subuid` and `/etc/subgid`. Those are the owners of a tree
  made in a user namespace, as a walk from outside it records them. The image and the exit status
  are what they are without the line.
- `extract --unreached` reads a btrfs filesystem and an APFS volume, as it reads an ext one: the
  files that no path reaches, such as those of a directory whose inode or names were in a block of
  the tree that does not read. An inode of either format records its directory and its name there,
  so each file is under that name, below a directory in the root that stands for the one it
  records. That directory is `#` and the recorded one's number, as `--stat-inode` takes one, and a
  listing says whether its inode does not read or a path reaches it. Where nothing leads to the root
  directory, the tree holds every file whose inode reads. A btrfs file is held to its checksums.
  An APFS volume keeps none of a file's content, so a run that reads any exits 1, as on ext.
- `btrfs::Reader::unreached` and `apfs::Reader::unreached` give that tree, an `Unreached`, which is
  an `FsTree` as the ext one is. `UnreachedTop` is a name in its root and `UnreachedKind` what the
  name is. `ReadError::OwnName`, in each of the two families, is a name an inode records that such
  a tree cannot give it.
- `extract` and `inspect` take `--checkpoint XID` for an APFS container, and read it at the whole
  checkpoint of transaction `XID`. An earlier one holds what was deleted since: its volumes are the
  ones it lists, and `--snapshot` names a snapshot a volume held then. A run at another checkpoint
  than the one macOS mounts says so and exits 1, and `--strict` refuses it. An object of that state
  which a later transaction wrote again is named as one, and a walk goes on without it below the
  top of a tree. `inspect` lists each checkpoint the container keeps, by transaction, with whether
  it is whole and which one macOS mounts, as `checkpoints` in JSON.
- In the library that is `apfs::CheckpointChoice::Transaction`. `Container::checkpoints` lists the
  states as `apfs::KeptCheckpoint`, and `Container::chosen_over` gives the transaction macOS
  mounts where another was chosen. A strict open at one is `apfs::ReadError::CheckpointChosen`, a
  transaction no whole checkpoint records is `apfs::ReadError::NoSuchCheckpoint`, and block zero
  holding a later state than the one chosen is `apfs::BlockZero::Later`.
- `extract` and `inspect` take `--generation N` for a btrfs, and read the filesystem as transaction
  `N` left it, by the backup root the superblock keeps of it. That state holds what was deleted
  since. A run at an earlier state than the newest says so and exits 1, and `--strict` refuses it.
  A block of that state which a later transaction wrote again is left out, with the records it
  held, and named. `inspect` lists each root the superblock keeps, by generation, with whether the
  top of its tree reads, as `backup_roots` and `read_generation` in JSON.
- In the library that is `btrfs::RootChoice`, which `btrfs::Reader::open_at` and
  `btrfs::Volume::open_at` take. `Volume::backup_roots` lists the roots as `btrfs::BackupRoot`,
  `Volume::earlier_root` and `Volume::generation` say which one is read, and
  `btrfs::ondisk::SuperBlock::backup_roots` is the ring itself. A strict open of an earlier root is
  `btrfs::ReadError::EarlierRoot`, and a generation the superblock keeps no root of is
  `btrfs::ReadError::NoSuchGeneration`.

### Changed

- Reading a btrfs filesystem takes a third to a quarter of the processor time: a tree block is held
  to its packing and key order once for each time it is read from the disk, and to what its parent
  records on every visit. `inspect` of 30,000 files takes 0.10 s, from 0.54 s.
- `inspect --data` verifies btrfs data that files or snapshots share once. Sixteen subvolumes that
  share 600 MiB take 0.26 s, from 3.8 s. A fault in shared data is reported for every file that
  has it, as before.
- Reading a compressed btrfs or APFS file in small pieces decodes each part of it once. Reading
  100 MiB of zlib on btrfs 4 KiB at a time takes 0.48 s, from 8.3 s.
- Reading an APFS container takes less than half the processor time. A name of ASCII characters is
  compared without the Unicode tables, and what an object map answered is held for the next search.
- SHA-256 takes two thirds of the processor time it took, SHA-1 less than half, and MD5 five sixths.
- A manifest takes its digests on several threads. `extract --manifest` of a 1.5 GB image that holds
  1 GB of files takes 2.6 s, from 6.6 s, and `format --manifest` of it 3.3 s, from 6.9 s, on a laptop with eight cores.
- A btrfs checksummed in SHA-256 or BLAKE2b is written and checked on several threads. Writing 1 GB
  of files with SHA-256 takes 0.64 s, from 2.9 s, and `inspect --data` of them 0.93 s, from 3.3 s.
- An ext or APFS format from an archive on the standard input holds one copy of each file's
  contents. A 600 MB archive peaks at 606 MB of memory, from 1206 MB.
- The ext writer writes adjacent blocks in one call of up to a mebibyte, and every family seeks
  its output only where a write does not follow the one before it.
- An ext scan reads each block of the inode tables once.
- `--size auto` works out once what does not change with the size. On APFS it takes about the time
  and memory a size you name does: 0.24 s for 30,000 files, from 1.96 s.
- A FAT or exFAT file is read up to a mebibyte at a time where its clusters lie together, and one
  read from its end asks the allocation table once for each link. Looking up many paths in a
  directory reads the directory a few times and not once for each. A file's chain is read from the
  table 8 KiB at a time, and a count of a volume's free clusters reads a mebibyte of it at a time.
- An archive opened by name is read through a buffer. An archive of 60,000 small files takes about
  1,900 reads for its headers, from 60,000.
- A source whose hard links name one another in a chain, a layer that replaces many files, and a
  btrfs file linked from many directories all take time in proportion to their number, and not to
  its square.
- The `ferrosys` command is 7.4 MB, from 10 MB, on 64-bit x86 Linux.

### Fixed

- A lenient read of a btrfs or APFS filesystem goes on past a block of the tree of its files that
  does not read, where the block is below the tree's root and no other copy of it reads. One such
  block ended the read with no file. The read leaves out the records the block held, and what it
  passed says which objects they were of. A name whose inode was in the block is named and left out,
  a directory with all that is below it. A directory whose names were in the block says that files
  may be missing from it. On APFS the same holds for a block of the volume's object map, which costs
  the read the tree blocks it led to. A strict read refuses the filesystem.
- A lenient listing of a btrfs directory gives a name whose listed copy is in a block that does not
  read, where the copy kept under the name's hash is in one that does. `extract --paths-from` and a
  whole extraction give every file that `--cat` gives. They gave none from such a directory.
- `--size auto` for a FAT volume gives the smallest size that holds the tree. It passed over every
  size below the one its automatic cluster size steps up at: 60,000 files of one byte took a FAT16
  volume of 1.97 GB, and take one of 127 MB.
- A FAT file is read by the sector. A read took the whole cluster, so one bad sector lost up to 64
  of them to a caller recovering a file a sector at a time.
- A strict read of an ext file refuses a mapping block that the file's block map names twice, as a
  scan reports it.
- A strict read of an ext filesystem refuses a root directory with an encryption flag that the
  filesystem's features give no meaning, as it does for any other inode.

## [0.11.0] - 2026-12-29

More is read from a damaged image, and what is in doubt is named. `extract` reads the files of an
ext filesystem that no path reaches, takes a list of the bytes an imager could not read, extracts
only the paths a list names, and reads the times of a FAT or exFAT volume by the clock that wrote
them. The guide goes through a damaged disk from start to end. The `ferrosys` command is also a
static program for 64-bit x86 Linux.

A breaking release, and these are the changes a caller can see:

- In the library, `OpenOptions` and the options of ext and FAT that hold it are `Clone` and not
  `Copy`. `exfat::Reader::open_with` takes an `exfat::OpenOptions`, `btrfs::Volume::open_with` takes
  its options by reference, and `write_content` returns a `ContentRead`.
- `extract` exits 1 for an ext filesystem with a lost block in a directory, and gives the other
  files. It exited 4 and gave none.
- An APFS container whose newest checkpoint reaches damage is read at the one macOS mounts.
  `extract` names both and exits 1, and `--strict` refuses.
- `format` writes some ext and btrfs images with other bytes than 0.10.1, as e2fsprogs 1.47.4 and
  btrfs-progs 7.3 do. An APFS volume names the version that wrote it, `ferrosys (0.11.0)`.
- The findings document is schema 4.

The minimum supported Rust version is 1.88, as before. `ferrosys` and `ferrosys-cli` move to `0.11.0`
together, with `ferrosys-lzfse` `0.10.3` and `ferrosys-ucd` `0.9.1`.

### Added

- `extract` takes `--unreached`, which reads the files of an ext filesystem that no path reaches:
  what is left where a directory or the root was overwritten. An inode nothing names is under `#`
  and its number, and what is below a directory that is left keeps its name. Every form that reads
  a tree takes it, and so do `--cat`, `--stat` and `--superblock`. A run that reads a file's
  content this way exits 1, since the filesystem keeps no checksum of it.
- `ext::Reader::unreached` is the same in the library. It gives an `ext::Unreached`, an `FsTree`
  that any sink takes. `Unreached::held` counts the inodes in use whose record holds, so a
  filesystem with nothing unreached is told from one whose inodes are all lost, and `extract` says
  which it is.
- `extract` takes `--lost-names`, which lists the names left in an ext filesystem's directory
  blocks where the inodes that led to them are lost. Each name has the inode number it led to, its
  type, its block, and the directory it was in where that is known. No content is read, and the
  standard error says that the names cannot be checked. `--json` gives the same as a document.
- `ext::Reader::lost_names` is the same in the library. It gives an `ext::LostNames`, whose `search`
  finds each `ext::LostBlock` and whose `names` gives what one holds.
- A release on GitHub holds the `ferrosys` command as a static program for 64-bit x86 Linux, which
  needs nothing installed beside it. The archive has the license of everything in the program, and
  `SHA256SUMS` has its digest. On 64-bit x86 Linux, `ci/static-build.sh` builds the same bytes from
  the same version.
- The guide has a chapter on recovering files from a damaged image, which goes through one disk from
  finding its filesystem to listing the names of what is lost.
- `inspect` and `extract` take `--newest-checkpoint`, which reads an APFS container at its newest
  whole checkpoint where macOS mounts an older one. Damage to the space manager, the reaper or a
  free queue costs no file, so the newest state may read in full. A run at a checkpoint macOS does
  not load says so and exits 1, and `--strict` refuses it.
- `apfs::CheckpointChoice` is the same in the library, taken by `apfs::OpenOptions::checkpoint` and
  `Container::open_at`. `Container::not_loaded` says why macOS does not load the checkpoint read, and
  a strict open refuses it as `ReadError::CheckpointNotLoaded`.
- `detect` names the superblock copies of an ext filesystem whose first superblock is lost, with the
  offsets `--superblock` takes. Each filesystem that left some has a line after `unrecognized`, and
  a disk formatted twice shows both. Where another family or a partition table claims the image, the
  standard error names them, a partition's with its number. The first word and the exit status are
  what they were. `--json` always has them, under `superblock_copies`.
- `ext::superblock_copies` is the same in the library. It looks where a formatter puts a copy, for
  every block size, and gives each filesystem with its copies.
- A scan of an APFS container reads the description of its embedded boot driver, reaches the blocks
  the driver is kept in, and reports a description that does not hold: another version, a run past
  the container's end, or runs that are not the blocks the driver's length takes. It reported the
  driver's blocks as reached by nothing it walks. `apfs::ondisk::BootDriver` is the description.
- `extract` takes `--bad-ranges FILE`, a list of the image's bytes that are not the medium's own, such
  as the sectors an imager could not read. Each file with content from a listed byte is named, with
  the parts of it that are and the word the list gives, and the run exits 1. The bytes written are
  the image's own. A part stored compressed is in doubt whole, and a mirrored btrfs is read from the
  copy the list leaves. A manifest has the parts under each entry's `bad_ranges`, and the list by its
  digest. `--strict` refuses the first such file.
  - In an ext filesystem the list is asked about the records as well. A file whose inode is in it is
    in doubt whole, and one whose map is, in the part that is mapped there. A directory is named with
    the files that may be missing from it. So are a listed superblock, group descriptor, attribute
    block, link target and journal log. The run exits 1, and `--strict` refuses.
  - A filesystem opened with `--superblock` takes a group's descriptor from a copy the list leaves.
  - On a FAT volume the records are the boot sector, the directories and the allocation table. A file
    whose directory entry is in the list is in doubt whole, and one whose chain goes through a listed
    entry of the table is from there on. A directory is named as in an ext filesystem.
  - A FAT volume keeps its allocation table twice. An entry in the list is read from the second table
    where that has it outside the list, so a blank sector of the first costs no file and the run
    exits 0. A second table that differs from the first anywhere outside the list may be out of date.
    A run that reads it says so and exits 1, and `--strict` refuses.
  - A blank sector of a FAT or exFAT directory reads as the directory's end. One in the list does not
    end it, and the files whose entries are after the sector are given.
  - An exFAT volume is asked about as a FAT one is, by the two entries that place a file. A file in
    one run rests on no entry of the table. A name found by its case folding rests on the up-case
    table, and a count of what is free on the allocation bitmap.
  - In a btrfs the records are the superblock and the items of the trees. A file whose inode is in the
    list is in doubt whole, and one of whose extent records is, in the part it maps. A directory is
    named as in an ext filesystem. A listed tree block that does not read is named by the list as
    well as by its checksum. Metadata kept twice is read from the copy the list leaves, and so is the
    superblock.
  - In an APFS container the records are the superblocks, the checkpoint descriptor area, the space
    manager, the object maps and the records of the trees. A file whose inode or compression header is
    in the list is in doubt whole, and one of whose extent records is, in the part it maps. Where a
    checkpoint may have been lost to the list, the line says that a newer state may be missing.
- `BadRanges` is the same list in the library. `BadRanges::parse` reads one from a file of
  `OFFSET LENGTH WHY` lines, and `OpenOptions::bad_ranges` carries it into an open of any family.
  - `PassedDeviations::bad_content` gives the parts of a file that a read took from the list,
    `bad_bytes` the listed bytes of the image that were read, and `spared_bytes` those another copy
    was read in place of. Each is a `RangesMet`.
  - `FidelityReport::bad_ranges` gives the parts of each entry a sink wrote.
  - A strict read refuses the file with `TreeError::BadRange`, and with the `ReadError::BadRange` of
    the family.
  - A scan is of the image as it stands, and asks nothing of the list. `bad_ranges_unasked` of its
    `ScanReport` and `FindingReport` says so, and so does each rendering.
- `extract` takes `--clock-zone ZONE` and `--clock-error SECONDS`, for a FAT or exFAT volume whose
  clock you know. FAT records no zone for its times, and an exFAT time may have none beside it. Such a
  time is read as UTC without the options. `ZONE` is an offset such as `+01:00`, or a POSIX `TZ` rule
  such as `CET-1CEST,M3.5.0,M10.5.0/3`. The error is how far the clock was ahead of the right time.
  Every form that gives a time has it corrected.
  - An hour that the clock showed twice, or passed over, leaves a time in doubt. The run names each
    entry with one. JSON and a manifest have it under `doubtful_times`. The exit status is what it
    was.
  - An exFAT time with a zone beside it keeps the zone, and is corrected by the error alone.
- `WriterClock` and `ClockZone` are the same in the library, taken by `fat::OpenOptions::clock` and
  `exfat::OpenOptions::clock`. `Attributes::doubtful_times` and `FidelityReport::doubtful_times` give
  the times in doubt, each with a `ClockDoubt`.
- `extract` takes `--paths-from FILE`, a list of paths to read in place of the whole tree. `-` is the
  standard input. It goes with `--list`, `--to-tar`, `--to-dir`, `--manifest` and
  `--check-manifest`, and with `--deleted` and `--unreached`. A line is a path as `--list` prints it.
  - A directory brings everything below it, and each path the directories above it. A path through a
    symbolic link brings the link and what it leads to.
  - Only the directories on the way to a path are read, so damage elsewhere in the image changes
    neither the output nor the exit status.
  - A path the image does not have is named on the standard error and leaves the exit status alone.
    One that cannot be looked for, because of damage on the way to it, is named and exits 1. A
    manifest and the JSON listing record both.
- `choose` is the same in the library. It finds paths in any `FsTree` and gives the `TreePart` they
  come to, with what each one names. `FsTree::keep_to` holds every later walk of a reader to a part,
  and so every sink. `FsTree::child` finds one name in a directory.
- `from_printable` gives back the bytes of a path that `printable` escaped.
- Seven proofs over arithmetic that reads or lays out an image, each for every value of its inputs:
  - what an accepted FAT or exFAT boot sector addresses is inside the volume;
  - a FAT's table has an entry for each cluster it is laid out with;
  - a run inside a btrfs chunk is inside the device in each copy, and each byte of a superblock copy
    is kept from the chunk it lies in.

  `ci/kani.sh` runs them under Kani.
- A catalog of the exFAT rules the library applies, in `ci/catalog/`. Each has the clause of the
  specification, or the tool it was observed in, with the code that applies it and the test that
  holds it. `ci/catalog.sh` fails on a row whose code or test is not in the tree.
- `PROVENANCE.md` says what each part of the library is written from: the documentation, the
  permissively licensed code and what was taken from it, and the tools and kernels observed.
  `THIRD-PARTY-NOTICES` carries the notices of ext4-view and FreeBSD's ext2fs, whose rules the ext
  hashes follow.

### Changed

- On x86-64, `ferrosys-lzfse` 0.10.1 decodes entropy-coded LZFSE streams of 64 KiB and more about
  three times as fast, those of a few KiB about twice as fast, and LZVN about twice as fast. Every
  stream decodes to the same bytes, or is refused for the same reason. A decoder may write anywhere
  in the buffer it is given, so what the buffer holds past the bytes produced is unspecified. The
  LZFSE decoder holds at most 40,000 bytes of heap at once, on every target. It held 73,792 on a
  64-bit one. A block's tables, 7,888 bytes, are on the stack.
- The options an image is opened with, in the library:
  - `OpenOptions` is `Clone` and not `Copy`, and so are `ext::OpenOptions` and `fat::OpenOptions`,
    which hold it. The `common` builder of those two and of `apfs::OpenOptions` is not `const`.
  - `exfat::Reader::open_with` takes `exfat::OpenOptions`, which holds an `OpenOptions` in its
    `common` field as the other families' do.
  - `btrfs::Volume::open_with` takes the options by reference.
- The findings document has `bad_ranges_unasked`, and its `schema` is 4. `inspect --json` holds one
  under `findings`, where the field is false.
- A lenient read of a btrfs directory gives its files where the second copy of its entries, which
  the listing is only checked against, does not read. One such block left `extract` with no file at
  all.
- `write_content` returns a `ContentRead`, which holds whether the read went past a deviation, as
  `read_past`, and the parts of the file that came from the reader's bad ranges. It returned a
  `bool`.
- A lenient read of an ext directory goes on past a block that does not read, and past one whose
  records break off. It lists every other name the directory holds, and the rest of the tree. The
  deviation it keeps names the directory and says that files may be missing from it. Such a block
  ended the read, so one lost sector of one directory left `extract` with no file at all. The run
  exits 1, where it exited 4. A strict read refuses the directory, as before.
- A lenient lookup in an ext directory finds every name the directory lists, whatever is wrong with
  the directory's index.
- The errors for a FAT volume of 4085 or 4086 clusters say that the count is too near the one that
  divides FAT12 from FAT16, as the format's specification warns. Which volumes are refused is
  unchanged.
- `format` writes two families' images with other bytes than 0.10.1, as the releases the gates
  compare with do: e2fsprogs 1.47.4 and btrfs-progs 7.3.
  - An ext4 block group that holds a copy of the superblock has its block bitmap written, with its
    checksum. The group was marked `BLOCK_UNINIT` where nothing else was in it.
  - An empty `/lost+found` on an ext filesystem of 1 KiB blocks is 12 KiB, all of it in blocks its
    inode names directly. It was 16 KiB.
  - A btrfs filesystem carries `big-metadata` whatever its node size. One with a 4 KiB node left it
    out.
- `btrfs::DEFAULT_INCOMPAT` holds `BIG_METADATA`, and a request that names the word beside a 4 KiB
  node is a filesystem, where it was refused as `GeometryError::FeatureIncoherent`.
- An APFS container is read at the checkpoint macOS mounts where the newest one reaches damage:
  - A checkpoint is passed over where the checksum fails for an object its mapping blocks name (the
    space manager, the reaper or a free queue), for its object map, or for the superblock of a
    volume it lists. A lenient open is at the newest one before it that has no such damage, and a
    strict one refuses. A read was refused where the object map or the volume was damaged, and was
    at the newest checkpoint where the rest was.
  - `Container::passed_over` names the checkpoint, and a scan reports it as damage.
  - Where no checkpoint is free of it, the newest is read, as before.
- A strict open of an APFS container refuses with `ReadError::CheckpointPassedOver` where a newer
  checkpoint was passed over for damage, for its space manager's queue limits, or where two whole
  checkpoints record one transaction. A lenient one reads the checkpoint that is left and has the
  other among its `passed_deviations`, so `extract` names both and exits 1. Either read said nothing
  of it, though the files of an older state are not those the container was left with. A checkpoint
  that a write did not finish is passed over as before, and a scan reports it.
- A lenient read of a btrfs file whose checksums' record does not read gives the file's data as it
  is stored, and says that nothing vouches for it. It gave zeros. One block of that record could
  empty every file whose checksums it held.
- A lenient read of a btrfs inode goes on past a tree block that holds some of its attributes and
  does not read, with the attributes that do, where the file was not given.
- An APFS `ModelError::SymlinkTarget` has a `fault`, and says which of the three it is: a target that
  is empty, holds a NUL, or is too long.
- `PassedDeviations` holds up to `MAX_BAD_RECORDS` records that lie in the reader's bad ranges beside
  its `MAX` other deviations. `bad_records` gives the first, `of_the_image` the others, and
  `has_more_bad_records` says where there were more.
- The READMEs, the guide and the crate documentation are rewritten in plainer English, and many of
  the guide's headings are different. `ferrosys-lzfse` 0.10.2 and `ferrosys-ucd` 0.9.1 are that
  change to their documentation, with the same code. `ferrosys-lzfse` 0.10.3 corrects one comment.

### Fixed

- A lenient read of btrfs finds a name that its directory lists and that is not found by its hash,
  and says so. `extract --cat` and `--stat` reported a file that `--list` showed as not there.
- Looking for many names that an APFS directory does not hold reads the directory once. It was read
  whole for each name.
- A file on a FAT or exFAT volume whose cluster chain breaks is read in time that grows with its
  length. A lenient read in windows followed the chain from its start for each window past the
  break, so a file of 16 MiB in clusters of 512 bytes took 13 seconds.
- The size an ext directory's inode records past the blocks it maps costs no name. A lenient walk
  counted a directory by that size, so one damaged size could use up what the walk allows for the
  whole filesystem and leave out directories that were sound.
- A scan of an APFS volume holds the uncompressed size in an inode to the flag that says it is
  recorded, as `fsck_apfs` does. A compressed file whose inode records none, as `hfs_convert`
  writes every one, is no finding, where it was reported as recording 0 bytes. A size held without
  the flag is reported on an inode of any kind.
- A read of part of a file from a FAT or exFAT image that is cut short gives zeros for what is past
  the end, or refuses under a strict policy, wherever in a cluster it begins. `read_into` on either
  reader, and `read_deleted_into` on FAT, panicked where the part began past the first byte of a
  cluster or a sector the image did not hold. Reading a whole file was right.
- A disk that fails a read is reported as that, and not as a fault in the filesystem or as no fault
  at all:
  - A lenient read of a btrfs tree block whose first copy is damaged, and whose second the source
    fails to read, is `ReadError::Io`. It was the first copy's checksum error, on which an open went
    on to an earlier transaction's superblock.
  - A scan of a FAT volume with one allocation table records a failed read of the part no chain
    reaches. The report was clean.
  - A scan of an ext filesystem holds a group's count of directories to nothing where an inode of
    the group could not be read. It reported the count as wrong.
  - A scan of an APFS container reports no block as unreached where a read of what reaches blocks
    failed.

## [0.10.1] - 2026-12-23

An ext filesystem whose first superblock is overwritten is read by one of the copies it holds.
Every call and option of 0.10.0 is unchanged, and so is the minimum supported Rust version, 1.88.
An APFS volume names the version that wrote it, `ferrosys (0.10.1)`, and what `format` writes is
otherwise the same. `ferrosys` and `ferrosys-cli` move to `0.10.1` together.

### Added

- `inspect` and `extract` take `--superblock N`, which opens an ext filesystem by the copy of its
  superblock at byte N of it. It reads one whose first superblock and descriptor table are
  overwritten, whatever is there instead. `extract` names the copy and exits 1, with `--strict`
  or without it. `inspect` says which superblock it read and what a copy does not record.
- `ext::OpenOptions::superblock` is the same in the library, and `Reader::superblock_copy`
  answers the `SuperblockCopy` that was used. `ReadError` gains `NoSuperblockCopy`, `ReadByCopy`
  and `JournalUnread`.

## [0.10.0] - 2026-12-23

A whole disk is read through its GPT, MBR or Apple partition map, and each partition by its
number. A manifest records every entry of an image or of what it was made from, with the SHA-256
of each file, and a later run can be held to it. The entries deleted from a FAT or exFAT volume
are listed, and read from the clusters they name. An ext, btrfs or APFS inode is read by its number,
and an ext filesystem as its disk stands, with its journal unreplayed.

An extraction reads on past damaged content unless it is told to be strict, names what it went
past, and says so in its exit status. An image cut short is refused by `inspect` and by every
strict read, and a lenient read goes on past what is missing and exits 1, or stops and gives the
strict read's refusal. The readers refuse or report what each family's own checker refuses, where
a strict read returned less than the image holds and said nothing.

A breaking release, and these are the changes a caller can see:

- `ferrosys extract` without `--strict` writes every file. Data that fails its checksum is written
  as the image holds it, and zeros stand for content the image cannot give. The run names each
  file and each deviation on the standard error, and exits 1. `--strict` stops at the first.
- Exit status 1 is a command carried out by reading the filesystem on past what `--strict`
  refuses. An extraction that fell back to a lenient read exited 0.
- The JSON documents the command writes are schema 4. A listing and a stat end with `lenient`,
  `deviations` and `more_deviations`.
- `open_as` answers `DetectError::NotClaimed` for an image the family named does not claim, and
  the commands that take `-t` exit 8 for one. `ferrosys identity -t` takes `ext` alone.
- `detect`, `detect_with`, `detect_all` and `open` answer a whole disk with
  `DetectError::Partitioned`, carrying its partition table, where they answered `Unrecognized`. An
  image a filesystem and a table both claim, or two tables, is `DetectError::Ambiguous`, whose
  `tables` lists each beside `families`. A GPT read with no MBR in sector 0, as a filesystem
  formatted over a whole partitioned disk leaves one, claims the image only where no filesystem
  does. A later copy of a btrfs superblock is asked only where no table claims the image either.
  `ferrosys detect` answers a whole disk with its table's scheme, `gpt`, `mbr` or `apm`, then a
  line for each partition: its number, offset and length, and what it holds. It exits 8. `--json`
  names it `partitioned`, lists the table among the `claims`, and holds it under `table`. A run
  reads at most 2 GiB of what one disk's partitions hold. A partition it had not answered by then
  is `unread`, in the listing and as its `family` in the JSON.
- A source that ends before its filesystem does is `TreeError::Malformed` in every family, and
  each reader names the place it ends at: `SourceEnds` in FAT, exFAT, btrfs and APFS.
- A strict open refuses a source shorter than the filesystem it holds, in every family: as
  `ReadError::SourceTooShort` in ext, FAT and exFAT, `btrfs::ReadError::ShortSource`, and
  `apfs::ReadError::SourceEnds` at the first block the source does not hold whole. A lenient open
  keeps it among the deviations it went past and reads every block the source holds. `extract`
  exits 4 under `--strict` and 1 without it for an image cut short, as `inspect` exits 4, and
  `identity` reports such an ext filesystem as `FilesystemPastEnd`.
- A sink's budget, and `Survey`, count the values of extended attributes beside file content.
- A lenient read keeps what it went past, in `FsTree::passed_deviations`. Each sink's
  `FidelityReport::read_past` names the entries it touched and each entry it reached by going on
  past a deviation: resolving a name names the entry, and listing a directory names the directory,
  the root's listing the root.
  `FidelityReport::is_faithful` is false wherever the reader went on past any deviation, one met
  opening the image or reaching a name the walk passed over among them, which no entry carries.
- An entry a lenient extraction went past a deviation for is named on the standard error as
  "read on past what --strict refuses", which holds whatever the read made of it. `--cat` names
  its file wherever the reader went past anything on the way to it, its open and its lookup
  included.
- Content a lenient read cannot give is taken again a block or a sector at a time, as the
  family's `FsTree::content_unit` says, so zeros stand for the units the image does not give and
  for none it does.
- A lenient read of a FAT or exFAT file names it whenever it read past a fault in it. A file with
  no chain, or one sharing its first cluster and its length with the file read before it, was
  written as zeros and named nowhere.
- An `ImageSource` read through a lenient reader names in `fidelity` each entry the walk reached
  past a deviation, and is not faithful where the reader went past any. A file whose content the
  reader gives only by going on past a deviation is a read error where a format places it, rather
  than written as the file's.
- A read of an ext filesystem holds each object it loads to its checksum, where the image carries
  checksums: the superblock at open and after a journal replay, each inode its bitmap marks in
  use, each extent node in a block of its own, each directory block in the role its index gives
  it, and each attribute block. A strict read refuses one that does not hold, as
  `ReadError::ChecksumMismatch`, and a lenient one keeps it among what it went past and reads the
  object as its bytes stand. `verify_checksums` and the scan are the whole-image passes they were.
- A strict read of an ext filesystem refuses what the pinned `e2fsck` refuses and this reader read
  past: a directory whose size is not the blocks it maps, a `.` or `..` entry out of its place or
  naming another inode, an entry naming an inode the format keeps for itself or recording another
  file type than the inode's, a link whose target does not end where its size says, a file whose
  size leaves out a block it maps, an extent leaf of no blocks, an extent node at another depth
  than the node above puts it at, and an attribute whose value lies over another's or does not
  begin on a four-byte word.
- **A journal of more than 10240000 blocks is refused before anything is written**, as
  `ext::FormatError::JournalTooLarge`. A format wrote one, and its own reader refused the image
  once it needed recovery. Reading, a longer journal on a filesystem that needs no recovery is
  sound, as the pinned `e2fsck` holds it, and one to be replayed is
  `ext::ReadError::JournalUnsupported`.
- An ext scan names more at the severities `inspect` exits 4 for: bitmaps that disagree with their
  counts, inodes in use that no entry names, link counts, indexes that are not one, an attribute
  block's count of the inodes sharing it, the filesystem's own structures placed over each other
  or mapped by a file, and an inode flag whose feature the filesystem does not have.
- `ferrosys extract --list` and `--stat` of an ext image take the walk an extraction takes. A
  lenient listing passes over a name leading to no kind of file and a link whose target does not
  read, as the extraction does, and names each on the standard error. A lookup holds the entry it
  follows as a walk does, to an inode that is some kind of file of the type the entry records, so
  `--cat` and `--stat` refuse strictly what `--list` refuses.
- A lenient read of an ext directory goes on past a block mapped past its size that holds no
  records, and lists the rest of the tree.
- A lenient read of ext attributes leaves out one that does not read, keeps why, and gives the
  rest: an entry that does not frame, a value lying where no value may, a value inode that does
  not hold its value, an ACL that does not decode, and an attribute block that is not one. A
  strict read refuses each.
- A lenient read of an ext file whose extent node holds an entry out of order maps the entries
  that are in order, so zeros stand only for the blocks the entry out of place maps.
- An ext file's size is held to its map once however many names reach it, and a map tail one
  file's size check reads is held to being no other inode's, as `ReadError::MappingBlockShared`.
  Many inodes rooted at one tree cost a walk or a scan the tree once. A scan's count of the
  entries naming each inode takes room only for the groups whose bitmaps it read.
- Only the inodes an ext filesystem's orphans name may keep blocks past their size: the list the
  superblock heads, and the orphan file's entries.
- An ext inode carrying the encrypt flag on a filesystem without `encrypt` is
  `ReadError::FlagWithoutFeature` where a walk or a lookup reaches it, and its bytes are read as
  they are leniently. On a filesystem with the feature, the shared walk refuses a file of
  ciphertext where it reaches it, before anything of it is written.
- `ReadError::BadLinkTarget` carries the link's inode, and says it.
- A ranged read of an ext file kept inline holds its size at the file's end, as one of a file in
  blocks does.
- `ext::FormatOptions::accepted_loss` drops what it names where ext refused it whatever it named:
  BSD flags, a birth time and the fraction of a second at a 128-byte inode, and every attribute
  under a feature set without `ext_attr`.
- An ext format refuses an attribute named `system.data`, as `ModelError::XattrNameReserved`. One
  that refuses an entry for a bound its directory index, its map or its block count has names the
  entry, as `FormatError::EntryNotHeld` with the bound in `source`.
- `ext::HashSignedness::from_flags` answers `Unsigned` where both flags are set.
- `ext::FormatOptions::policy_pin` is `ferrosys-policy-pin 2`. Its `accepted_loss` line names each
  of the four losses an ext format may be asked to accept, at every inode size, so the same
  options render differently from version 1 and a pin recorded under it is recorded again.
- `-O` refuses an ext feature this tool does not write, `bigalloc` and `inline_data` among them,
  as one, and a list that clears one builds the set it names. `inspect` names `sparse_super2` and
  the other `compat` features ext defines, where it reported an unknown bit.
- An ext format the growth reservation leaves out of room names `--grow`:
  `AllocError::OutOfSpace` and `FormatError::JournalDoesNotFit` carry `headroom`, the reserved
  descriptor blocks of every copy.
- A strict open of a btrfs refuses a filesystem where a subvolume is not where its records say, as
  `ReadError::BadSubvolume` or `ReadError::SubvolumeLinks`: its link held by one of the two copies
  its directory keeps of the entry and not the other, or by a copy that does not read; a root item
  counting no entry where one links the subvolume, or naming a directory of its tree other than
  the root; a tree holding no root directory; and subvolumes linked only from each other. Each
  opened, and the subvolume's files were missing from the read. A lenient open keeps each and
  reads on.
- A strict btrfs read refuses an entry recording one file type and naming an inode of another
  (`ReadError::EntryType`), an entry naming a subvolume that records another type than a
  directory, an entry naming one of the filesystem's own trees, checksums recorded under an extent
  that says it was never written, and a lookup of a name its hashed record holds twice.
- A strict btrfs read refuses a link target holding a NUL, as `btrfs::ReadError::BadLinkTarget`. A
  lenient read takes the target to end at the NUL, and goes on past a link with nothing before
  it.
- A strict btrfs read refuses an entry whose two copies disagree, as
  `btrfs::ReadError::EntryCopies`: one the directory lists and holds no copy of under its name's
  hash, one held there and not listed, and one naming two different things. A listing and a walk
  refuse each, and a lookup refuses one it finds that is not listed the same. A lenient read names
  it, lists what the listed copy says and looks up what the copy found by name says. `extract`
  exits 4 under `--strict` and 1 without it.
- A strict btrfs read refuses a file whose extent records do not hold the bytes its inode counts
  in extents, as `btrfs::ReadError::ExtentBytes`, and one with a run no record covers on a
  filesystem without `no-holes`, as `ReadError::BadExtent`. The missing run read as zeros and
  nothing said so. A lenient read still gives the zeros and names the file. A scan reports a count
  that disagrees at integrity and a run no record covers at structural.
- A strict `btrfs::Reader::inode` refuses an inode recording no file type, as
  `ReadError::BadInodeType`, so `--stat-inode` refuses what `--list` refuses.
- A btrfs scan reports a file that records no name of itself and is not recorded as being deleted,
  and an entry whose inode does not record its name. An APFS scan reports a file no entry names.
  Each is an integrity finding, so `inspect` exits 4.
- A btrfs chunk recording another number of stripes than its profile keeps copies is refused at
  open, as `ReadError::BadChunk`.
- `inspect` labels a btrfs subvolume no entry was found linking `<no entry found linking it>`.
- The btrfs chunk tree contradicting the superblock's bootstrap array is
  `ReadError::BootstrapConflict`, where it was `ReadError::BadChunk`.
- A btrfs built from a source records zero in its root directories' `nbytes`, as `mkfs.btrfs` does
  of one it fills, so an image differs from the one 0.9.0 wrote from the same inputs.
- An ext filesystem keeps every group it would keep with no growth reservation. Just past a group
  boundary, where a short last group has room for its own metadata and not for a whole copy of
  the default reservation, the reservation is what that group has room for, and the group is
  kept. Where copies that large would push a flex block group's packed tables past the
  filesystem's end, it is less. An image of such a size differs from the one 0.9.0 wrote from the
  same inputs, and holds more free blocks. `max` leaves a short group off only where keeping it
  leaves those tables no room whatever is reserved, a size `--grow none` refuses, and there the
  image is the one 0.9.0 wrote.
- `FormatPlan::fit` on btrfs can settle on a smaller size than 0.9.0 did for the same source.
- `FormatPlan::fit` on ext can settle on a smaller size than 0.9.0 did for the same source where
  the inode is as large as the block: one where the growth reservation is lowered to fit beside
  the filesystem's own structures, or to keep a short last group, to none at all where the room
  runs out. `--grow SIZE` names a reach the fit keeps.
- A lenient read of a FAT or exFAT file hands back the length its entry records, with zeros where
  the volume holds nothing. It was refused partway.
- A lenient open of an exFAT volume reads one whose root directory's chain breaks, whose root
  describes no allocation bitmap or no up-case table, or whose source ends inside the boot
  regions, the allocation table or the root. `FsTree::usage` is an error where no bitmap covers
  the volume.
- A strict read of a FAT or exFAT volume refuses an entry beginning at a cluster the volume does
  not have, as `ReadError::FirstClusterOutOfRange`.
- A strict read of a FAT volume refuses a volume label holding a control code or a reserved
  character, and a label entry recording a cluster or a length. One of an exFAT volume refuses a
  name with a unit after its last.
- A strict open of a FAT volume none of whose tables begins with the media entry refuses it, as
  `fat::ReadError::MediaEntryMissing`: the parameter block places its tables where none is. The
  pinned `fsck.fat` gives up on such a volume.
- A strict read of a FAT volume refuses an entry that records a first cluster and no length, as
  `fat::ReadError::AllocationWithoutSize`. A directory that has lost its attribute reads as one,
  and a strict read listed it as an empty file and its entries not at all.
- A FAT scan names a chain past its file's length at integrity, so `inspect` exits 4 for one, as
  the pinned `fsck.fat` truncates it. An exFAT scan names a chain past its stream's length, and a
  stream recording a first cluster and no length, at integrity as well, as the pinned
  `fsck.exfat` truncates both.
- A long-name entry in front of a FAT volume label is a cosmetic remark,
  `fat::ReadError::LongNameBeforeLabel`. The pinned `mlabel` writes one in front of an ordinary
  label.
- An exFAT volume recording an allocation-table count other than one or two is
  `TreeError::Malformed`, and the commands exit 4 for it rather than 8.
- A source ending in a FAT volume's data area is filed under `fat::Category::DataArea`, and in an
  exFAT volume's cluster heap under `exfat::Category::ClusterHeap`.
- `fat::VolumeLabel::from_bytes` refuses a byte above ASCII.
- `DosTimestamp::SECS_MAX` is 2107-12-31T23:59:59, the last second the encoding holds.
- An APFS directory listing two entries the volume compares as one name lists one name twice. Two
  spellings apart in case on a volume that folds it, or in normalization on any, are refused by a
  strict walk, listing and lookup. `apfs::ReadError::RepeatedName` carries both spellings.
- A lenient APFS read leaves out an attribute that does not read, keeps the deviation at the
  inode, and hands back the attributes that do; where the records listing them stop reading, the
  ones read before. A strict read refuses the node. An extraction writes the file and names it.
- An APFS attribute whose stream is longer than its container is `apfs::ReadError::BadRecord`,
  which a lenient read leaves out. It was `AttributeTooLarge`, the bound `--max-file-bytes`
  raises, which no setting of it read past.
- `apfs::Reader::xattrs` holds each value to the container it is in, and a description of a node
  reads it whatever its size: `extract --list --json` and `--stat` state an APFS attribute larger
  than `--max-file-bytes`, as every other family does. `FsTree::stat`, what an extraction writes,
  holds each value to `Limits::max_file_bytes` as it holds a file. `AttributeTooLarge::limit` is
  that cap, or the most this platform addresses in memory. A btrfs or APFS link target is held to
  a path's length alone.
- A lenient APFS walk, listing and lookup hand out a node whose mode names no file type, and a
  compressed file whose header does not read, as a file of no length, so an extraction writes and
  names it, and `--cat` and `--stat` of one exit 1. `extract --strict --stat` refuses a node of no
  file type.
- An APFS scan reads each snapshot's copy of the volume superblock, as a read of the snapshot
  does, and names one that does not read.
- An APFS file with a compressed chunk of a kind the decoder does not read is
  `apfs::ReadError::UnsupportedChunk` and `TreeError::Unsupported`, so the command exits 8 for it,
  as for a compression type this build does not decode. It was malformed, and exited 4.
- `inspect` of an APFS container that lists no volume reports on the container and exits 8. Where
  the snapshot `--snapshot` names does not open and its volume does, it reports on the volume as
  it is, says why the snapshot is not read, and exits as the refusal does.
- A lenient APFS read of a link target without its terminator, or holding a NUL before it,
  answers the bytes before the first NUL and keeps the deviation; a strict read refuses it, as
  ext's and btrfs's reads do.
- A tar member that a GNU long name and a PAX record name differently is refused, and a contiguous
  member whose name ends in `/` is a directory.
- `--list --json` and `--stat --json` carry `xattrs` for every entry of a family that records
  extended attributes, empty where a node has none, and no `xattrs` for a FAT or exFAT entry.
- A usage error names what the command line gave it escaped, as every name the tool prints is. An
  option name holding a control character is not an option.
- `ferrosys format` refuses a destination something already holds, and exits 8. `--force` replaces
  it. Every image is written beside its destination and takes its name last, once it is whole and
  its manifest and `--json` receipt are written, so a run that fails leaves the path as it was.
  The replacement is a new file: its mode comes from the umask, so an image kept at `0600` is
  replaced by one others may read where the umask lets them. Its directory has to be writable. A
  symbolic link at the path is replaced itself, and the file it leads to is left as it is, so a
  path that is a link to where images are kept names the link. `format --atomic` is gone: every
  format does what it asked for. A command that writes one image over another adds `--force`.
- In a user namespace, `--to-dir` names an ACL or a file capability that names an id the namespace
  does not map, as `HostError::Unprivileged`, and `--skip-privileged` leaves the attribute out and
  names it. Each stopped the extraction as an invalid argument with every option.
- An entry `--to-dir` writes without its access ACL has the group bits `setfacl -b` leaves: what the
  ACL gave the owning group, within its mask. It had the mask, which bounds everyone the ACL names,
  so a file that gave its group nothing could be written open to it.
- `detect` leaves the journal of an ext filesystem that needs recovery unread, and answers with the
  variant the superblock on disk states. It replayed the journal, which reads as much as the log
  holds. A log that turns an ext3 into an ext4 has `detect` say `ext3` and `inspect` say `ext4`.
- The file an image, or an archive under `--atomic`, is written to until it is whole is named
  `.ferrosys-`, sixteen random digits and `.tmp`, whatever the destination's name. It was the
  destination's name and the process's number, which two containers can share, and which left no
  room beside a long name. A run removes only the file it made. One a signal stops leaves it.
- `ferrosys format` refuses `--journal N` for a filesystem with no journal, and `--grow max` for
  one without `resize_inode`. Each was taken and decided nothing.
- `ferrosys extract` refuses `--max-file-bytes` beside `--stat`, and beside `--list` without
  `--digest`, which read no file. It refuses `--assume-owner` and `--assume-modes` beside `--cat`
  and `--cat-inode`, which write a file's bytes alone.
- `ferrosys format` refuses `-` as its output, which it wrote to a file of that name. `./-` names
  one.
- `ext::ondisk::SuperBlock` reads `mtime`, `wtime`, `lastcheck` and `mkfs_time` whole, as the
  forty bits the format gives each, so they are `u64`.
- `ferrosys-lzfse` 0.10.0: `decompress_lzvn` and `decompress_lzfse` return a `Decoded`, which
  holds the bytes of the input the stream took, `consumed`, beside the bytes it produced,
  `produced`. A caller reading the count alone reads `produced`. An LZFSE block whose tables are
  stored whole, opening with `bvx1`, is `Error::Unsupported`, where it was `Error::Malformed`.

### Added

- **`partition::locate` and `partition::locate_with`** read a whole disk's GPT, MBR or Apple
  partition map and list its partitions, each numbered by its table's own slot and given as the
  offset and length `DetectOptions` and `OpenOptions` take. A GPT is found at 512, 1024, 2048 or
  4096 bytes a block, and an Apple partition map in the block its first block records, as macOS's
  own tools write them. Each extended partition of an MBR is read through its chain of logical
  partitions, in slot order and numbered on, as the Linux kernel numbers them on every arrangement
  of an extended boot record, up to the 255th, which is the last the kernel makes a device of. One
  holding anything but a logical partition, then a link, is an anomaly of kind
  `AnomalyKind::ChainLayout`. A record of type 0 that counts sectors is listed with one of kind
  `Untyped`, and a record from sector 0 beside others, as a hybrid ISO image holds, with one of
  kind `OverTable`. Partitions that overlap are an anomaly in every scheme. What a table holds out
  of the ordinary, a GPT's damaged or misplaced backup header, a hybrid MBR or a stale GPT behind
  an MBR among it, is a `partition::Anomaly`. So is what a removed or hidden partition leaves in
  the table. An unused entry that is not empty is one of kind `ResidualEntry`, with the region it
  still names. Two sound copies of a GPT that differ are `HeadersDisagree`, with each partition the
  backup lists and the primary does not. A GPT partition with another's GUID is `DuplicateGuid`,
  and bytes in a GPT header's block where the specification has zeros are `ReservedBytes`. Two
  tables claiming one disk are `LocateError::Ambiguous`, each listed with its partitions. A
  `Table` and an `Anomaly` display as a message names them, and `AnomalyKind::as_str` and
  `Role::as_str` give their words.
- **`DetectOptions::block_size` and `partition::LogicalBlock`** name the logical block a GPT or an
  MBR counts in: 512, 1024, 2048 or 4096 bytes. Named, both are read in that block alone, as a
  device of that block is read; an MBR is otherwise counted in 512-byte sectors.
- **`--partition N`** on `ferrosys detect`, `inspect`, `extract` and `identity` reads the
  partition the table at the image's start numbers `N`, in place of `--offset` and `--length`. A
  number the table does not list is refused with the ones it does, and a manifest records the
  option and the partition's bytes. `detect --json` holds a whole disk's `table`: each partition's
  region, its type, name and the fields its scheme keeps, what it holds, and the table's
  anomalies. A region an anomaly lists has the same fields.
- **`--block-size N`** on the same four verbs names the logical block a GPT or an MBR in the image
  counts in, as a device of that block is read: an MBR that macOS's tools wrote on a device of
  4096 bytes a block reads with `--block-size 4096`. The hint names it where the command line gave
  it, and where a table is one only it finds. Every verb that meets a whole disk lists the table
  in the block named. The hint for a table met at `--offset`, `--length` or `--partition` names
  its partitions by their bytes, since `--partition` numbers those of the table at the start of
  the file.
- **`FsTree::passed_deviations` and `PassedDeviations`**: what a lenient read met and went on
  past, each place once and up to a bound. `FsTree::read_on_past` is how a sink asks a reader to.
- **`write_content`** writes one file at its whole length to any writer, as the sinks do.
- **`detect_as`** asks one family whether it claims an image.
- **`ArchiveSink::survey`** asks of a tree everything an archive asks before any of it is written.
- **`Survey::attribute_bytes` and `Survey::declared_bytes`.**
- **`Finding` displays as one line.**
- **`Property::BirthTime`**, which `--accept-loss birth-time` names.
- **`apfs::Container::scan`** scans what an APFS container keeps that no one volume does: its
  checkpoints, its object map, its superblock's account of itself, the volumes it cannot read,
  and its record of the blocks it uses.
- **A btrfs striped over one device is read.** `mkfs.btrfs -d raid0` on a single device writes a
  chunk of one stripe, which holds the whole run.
- **`FsTree::content_unit`**, the fewest bytes one read of a family's content gives or fails on.
  512 unless the family says otherwise; every family here says.
- **`AllocError::OutOfSpace::headroom` and `FormatError::JournalDoesNotFit::headroom`.**
- **`ext::compat_name`** names a `compat` bit, modelled or not, as `incompat_name` and
  `ro_compat_name` name theirs.
- **`ext::ondisk::Inode::number`**: the number a reader loaded the inode at, which a listing
  reports.
- **`apfs::Reader::kind`**: what the shared frame calls a node, which the walk, the listing, the
  lookup and the command line's descriptions ask, under the read's policy.
- **An ext scan holds each inode's block count to what the inode holds**, as
  `ext::ReadError::BlockCount`: its data, the blocks its map is kept in, its attribute block, and
  the attribute values kept in inodes of their own, in whole clusters under `bigalloc`. The
  journal's and the resize inode's counts are held too. `inspect` exits 4 for a count that is
  wrong, as `e2fsck` corrects one. It said nothing.
- **An ext scan reports the error a driver stopped the journal for**, as
  `ext::ReadError::JournalError`. It is cosmetic, as `ErrorsDetected` is, and `inspect` exits 0.
- **`ext::OpenOptions::recovery` and `ext::JournalRecovery`.** Under `JournalRecovery::AsOnDisk`,
  a filesystem that needs recovery is read with its journal unreplayed, each block as its home
  holds it. A strict open refuses such a filesystem as `ext::ReadError::NeedsRecovery`. A lenient
  one reads it, and a scan reports the unclean shutdown once, at conformance. The scan still holds
  the journal together: one that is missing or damaged is reported as it is under a replay.
- **An ext journal superblock is held to its own checksum and to the features the format defines**
  before a feature in it is called one the reader does not replay. A bit flipped there read as a
  feature. A flag nobody defines, or feature words that contradict each other, is
  `ReadError::JournalMalformed`, at rest as well.
- **`ext::Reader::inode_allocation`** answers whether an inode is in use, free, or free with its
  slot of the inode table never written, as `ext::InodeAllocation`. The group's descriptor and
  bitmap are held to their checksums first. A strict read refuses one that does not hold, and a
  lenient one answers `Unknown`.
- **`ext::journal::MAX_JOURNAL_BLOCKS`**: the largest journal a format takes, 10240000 blocks,
  which is what `mke2fs` documents.
- **`ferrosys extract --no-replay` and `ferrosys inspect --no-replay`** read an ext filesystem
  that way. A manifest of a read without it, held to by a read with it, names the files the
  journal's writes change. Every other family refuses the option.
- **`ferrosys extract --cat-inode N`, `--stat-inode N` and `--list-inode N`** read an ext, btrfs
  or APFS inode by its number, whether or not a name leads to it, and list each name that does. A
  btrfs numbers its inodes in each subvolume apart: `SUBVOLUME:N` names one, and `--stat` and
  `--list --json` report the `subvolume` beside the `inode`. An entry naming a subvolume the
  filesystem links elsewhere reports neither, since it has no inode of its own. On ext,
  `--stat-inode` says whether the inode is in use, as `In use:` and `in_use`, and when the file
  that last had it was deleted, as `Deleted:` and `dtime`. What a free inode's record names and
  the image no longer gives is `Not read:` and `not_read`. The blocks a free inode's record names
  may be another file's since, so `--cat-inode` of one names it on the standard error and exits 1,
  and under `--strict` writes nothing and exits 8.
- **`ferrosys inspect` reports what a volume records of its own use.** For ext: the last mount's
  time and path, the mount count, the last check, the KiB written over its life, and the count of
  errors a driver recorded with the first and the last. For btrfs: when each subvolume was
  created, changed, sent and received. For APFS: the programs that modified each volume, and when
  it was last modified and unmounted.
- **`ext::ondisk::ErrorRecord`**, and `SuperBlock::error_count`, `first_error` and `last_error`.
  **`btrfs::Subvolume` has `ctime`, `stime`, `rtime` and `received_uuid`.**
- **`btrfs::ondisk::objectid::ORPHAN`** is the object identifier of the records naming inodes
  being deleted.
- **`Manifest`, `ManifestCheck`, `ManifestDifferences`, `ManifestError` and
  `MANIFEST_SCHEMA_VERSION`.** A manifest records an image and what it was made from, one JSON
  object a line, to any writer. It holds every entry of a source with its metadata and its
  content's SHA-256, any run of bytes by its length and SHA-256, and lines of the caller's own.
  Each line is written as it is recorded. A `ManifestCheck` is a writer that holds a manifest to a
  recorded one line by line and names each line that differs, up to
  `ManifestDifferences::MAX_TEXT` bytes of them, counting the rest. `ManifestCheck::any_version`
  lets another version of the crate have recorded it.
- **`Manifest::tree`** records the tree an image holds, as an extraction writes it. Each file's
  SHA-256 is of what `write_content` gives. An entry names each property the read filled in, and
  says where the read went on past a deviation to reach or to read it. `Manifest::budget` bounds
  the content it reads and the lines it writes, as `Bound::TotalBytes`, and
  `Manifest::declared_bytes` answers what a tree comes to before any of it is read.
  `Manifest::tree_with` adds a caller's own fields to each entry's line.
- **`ferrosys format --manifest FILE`** writes a manifest of the image: the arguments as given,
  every entry of every source, the image that run wrote, and the receipt `--json` prints. It is
  written before the image takes its name. `-` writes the standard output, as `/dev/stdout` does.
  A file already at FILE is refused unless `--force` is given, and one that is the image, or that
  the run reads, is refused by any name. Where FILE is a link, the file it leads to is replaced
  and the link stays. A run that fails leaves the manifest that was there, as it does the image.
- **`ferrosys format --check-manifest FILE`** writes the image and holds the manifest this run
  would write to FILE. It exits 4 and names each line that differs.
- **`ferrosys extract --manifest FILE`** records an image and how it was read. It holds the
  arguments, the length and SHA-256 of the bytes the filesystem is read from, and every entry of
  its tree. Each file's SHA-256 is of what `--to-tar` writes of it. An entry a lenient read went
  on past a deviation for says so. The manifest is written as the tree is walked, in one amount of
  memory whatever the tree holds, and `--max-total-bytes` bounds its lines with the files it
  reads. `-` writes the standard output. A file already at FILE is refused unless `--force` is
  given, and one that is the image is refused by any name.
- **`ferrosys extract --check-manifest FILE`** reads the image as `--manifest` would and holds it
  to FILE. It exits 4 and names each line that differs, so two snapshots of a volume read this way
  name the entries that changed between them. The version of the tool that recorded FILE is named
  where it is another, and is no difference. A file that does not open as a manifest is refused,
  and exits 8.
- **`ferrosys extract --list --bodyfile`** lists a tree as the body file `mactime` and plaso build
  a timeline from. A time the image does not record, or that the read filled in, is `0`. One
  before 1970 is a negative number, which `mactime` leaves out of its timeline, so the standard
  error names each entry with one.
- **`Digest` and `DigestAlgorithm`** take the SHA-256, SHA-1 or MD5 of the bytes written to them,
  each written in the crate from its published specification. `Manifest::digests` records an MD5,
  a SHA-1 or both beside each SHA-256.
- **`--digest LIST`** on `ferrosys format` and `ferrosys extract` names what a manifest records
  beside each SHA-256: `md5`, `sha1` or both. With `extract --list --bodyfile`, `--digest md5`
  fills the body file's first field with each file's MD5.
- **`Property::key` and `Property::ALL`**: a property's name in a document, which
  `--accept-loss` reads, and every property there is.
- **`fat::Reader::deleted` and `fat::Reader::walk_deleted`, and the same on `exfat::Reader`.** The
  entries a FAT or exFAT directory holds for what was deleted from it: each one's name, its node
  as a live entry's is built, its slot, and its `DeletedRun`. A walk reads every live directory's,
  and each deleted directory's where its clusters are free. On FAT a deleted long-name run gives
  back the short name's first byte, through its checksum, and without one the byte is written `?`.
  `fat::Deleted::name_end_seen` says whether the long name's slots show its end, or a file created
  since may have taken the first of them. On exFAT, `exfat::Deleted::intact` says whether the
  set's checksum holds with its in-use bits set back.
- **`DeletedRun`**: the clusters a deleted entry names, whether its entry declares them or the
  reader presumes them contiguous, and how many are free now, which is `None` where a lenient read
  could not read what records them.
- **`DeletedWalk`** is what a walk reaches: its `entries`, each a `DeletedWalkEntry`, and the
  `directories` they were found in, each a `DeletedDirectory`. Each name is held once and a path
  is joined when asked for, so a walk of 250,000 entries under a path of 4,000 bytes holds their
  names. An entry says which live name begins at its first cluster, as the file does under the
  name it was renamed or moved to. A directory renamed and then deleted has two entries, and what
  was in it is read by the longest run they record and listed under one of them, which `contents`
  gives. `unread`, a `DeletedUnread`, is why a directory was not read, and `shared` is another
  deleted entry whose run holds one of the same clusters. `unlisted` counts the entries whose name
  no directory can hold.
- **`read_deleted_into`, `read_deleted_to` and `deleted_length`** on both readers read a deleted
  file's bytes from its run.
- **`ferrosys extract --deleted`** reads a FAT or exFAT volume's deleted entries in place of its
  live tree: `--list` as text, `--json` or `--bodyfile`, with ` (deleted)` after each name in the
  body file, and `--to-tar`, `--to-dir` and `--manifest` writing each deleted file as its clusters
  hold it now. A name its directory already holds is written with `~` and its slot after it. A
  file read from fewer bytes than its entry records, or from clusters not all known to be free, is
  named on the standard error and the run exits 1. Every other family refuses the option. A
  manifest's line for a deleted entry carries the `deleted` object a JSON listing gives it, and in
  both `partial` marks a file read from fewer bytes than its entry records or from clusters not
  all known to be free. `shared_with` names another deleted entry with some of a file's clusters,
  whose bytes they may hold, and `unread` says why a directory was not read.
- **`TreeError::not_found`**: what `FsTree::find` answers for a path that names nothing, for a
  tree implemented outside the crate.
- **`ferrosys_lzfse::Decoded::consumed`** is where a stream ends in its input, so a caller can
  hold a stream to the whole of its input. **`ferrosys_lzfse::Error::Unsupported`** names a part
  of an encoding the crate does not decode, apart from a stream that is not well formed.
- **What a `ferrosys-lzfse` decoder allocates is documented.** The LZVN decoder allocates
  nothing, and the LZFSE decoder holds at most 73,792 bytes at once on a 64-bit target.

### Changed

- **`printable` names a byte that is not UTF-8 as `\xNN`, and a C1 control as `\u{NNNN}`.** Two
  names that differ render differently, and every name reads back from its text as its bytes.
- **`extract --list --json` gives an entry's birth time as `crtime`**, as `--stat --json` does.
- **The `serde` feature's floor is serde 1.0.230.** The release below it, 1.0.229, is
  yanked from crates.io.
- **What ext loses is what you accept.** `--accept-loss` reaches every property an ext filesystem
  has no field for, and the receipt counts the entries that lost each.
- **An extraction to an archive finds what no archive holds before it writes anything**: a socket,
  a device number past the header's field, an attribute name no record spells, and an ACL that
  does not decode.
- **`inspect` exits 8 for an ext filesystem carrying a feature this build does not follow**, and
  prints its report. A scan that is not certain how to read a filesystem has no verdict on it.
- **`--max-total-bytes` holds `--list --json` too**, which writes every attribute's value, and is
  refused with a mode that writes neither a tree's content nor its attributes. The listing is
  held to what it writes for each entry's attributes, names, values and their framing, under
  every name of a node. A run past the budget names the bytes it had counted as a floor: "at
  least".
- **A lenient walk and listing of an ext, btrfs or APFS tree go on past a name that leads to no
  kind of file.** The first ended the read. ext goes on past a link whose target does not read,
  and btrfs past an inode its tree does not hold; a name a lenient btrfs walk leaves out is named
  by its path among the deviations it passed. APFS hands out a compressed file whose header does
  not read, and a node of no file type, as a file of no length.
- **A lenient btrfs read goes on past an attribute record that does not frame.** It hands back
  every attribute that frames, and keeps the fault.
- **The crate README says where an empty volume is the pinned formatter's, byte for byte**:
  FAT against `mkfs.fat --invariant` from dosfstools 4.2, exFAT against `mkfs.exfat` from
  exfatprogs 1.4.3, and APFS against `newfs_apfs`. It names the two places FAT differs on
  purpose, and the test that holds each claim.
- **The crate README has a Safety section.** It states that every crate a build is made of is
  Rust and that this workspace forbids `unsafe`. Its table gives the crates each feature adds
  and which of them use `unsafe`, and it says what the fuzz targets hold. `ci/readme-facts.sh`
  measures the table from the tree and fails where it drifts, or where a test a README cites
  is gone.
- **The crate README's opening says the APFS reader reads snapshots and compressed files.**
- **`Acl` states how ext and btrfs store an access control list**, and `TreeBuilder::xattr`
  points to it: a minimal access list is the mode alone, and a value with no entries states no
  list, so neither is stored as an attribute.
- **A lenient walk of an ext or APFS tree goes on past a name whose inode the filesystem does not
  hold.** The name is kept by its path among the deviations the read passed: an ext inode lying
  past the filesystem, and an APFS inode with no record or a record that does not parse. A strict
  walk refuses each, as it did.
- **A lenient btrfs listing goes on past a directory record that does not frame.** It hands back
  every entry that frames, and keeps the fault. The walk stopped at it.
- **Every entry reached through a btrfs tree block read from a later copy is named as read past
  it.** The block is held in a cache after its first read, and an entry the cache served it to
  was named nowhere.
- **A FAT short name marked lower case reads in lower case under `--charset`**, in each character
  above ASCII that the page holds a lower-case partner for. Its ASCII letters alone folded.
- **A lenient APFS read takes one entry of a name listed twice**, the one a lookup finds. A
  listing handed out the entry listed first, and a lookup the other.
- **`ferrosys-lzfse` and `ferrosys-ucd` state versions of their own**, which move with a change
  to the crate and with nothing else: `ferrosys-lzfse` 0.10.0 here, and `ferrosys-ucd` 0.9.0,
  the release that holds these tables. `ferrosys` requires each at exactly its version.
  `ferrosys-lzfse`'s description names the decoders and what they derive from.

### Fixed

- **An APFS file whose LZFSE or LZBITMAP chunk is kept as its content reads.** macOS's
  compressor stores a small file that does not shorten, and the short last chunk of a longer
  one, as the byte `0xFF` and the content, as it does for zlib. The reader took that form for
  zlib alone and refused every such file.
- **`--size auto` refuses a `--grow` target the filesystem cannot reach**, with the refusal a
  named size gives. The search climbed to a filesystem large enough to bring the target within
  reach, 32 GiB for a few files at a 1024-byte block. Contents that take a filesystem of such a
  size are sized as before.
- **A scan reports a damaged ext superblock the journal holds a sound copy of.** The replayed copy
  answered for the one on disk, so an image `e2fsck` refuses to open, or opens from a backup, was
  reported clean. What a recovery repairs, stale counts among it, is no finding. A journal inode
  that is damaged on disk and sound in the journal is reported the same way.
- **An ext journal too short to hold a log is damage**, as `ext::ReadError::JournalMalformed`: one
  of fewer than 1024 blocks, one whose fast-commit area leaves fewer than 1024, and one whose first
  log block leaves fewer than 1023. A Linux kernel refuses to mount each. The scan reports it, and
  a strict read refuses it where the filesystem needs recovery.
- **An ext journal file with no links, or one that does not map every block of its length, is
  damage**, as `e2fsck` holds it. Both were passed over.
- **An ext filesystem that grew and then lost power is recovered**, where the log alone holds the
  new length. The blocks it gained were called past the filesystem's end, and `--strict` refused it.
- An ext superblock naming a checksum algorithm the format does not define is a finding, as the
  pinned `e2fsck` refuses it.
- **A btrfs that lost power after a file was synchronized is not reported as damaged.** Linux
  records the log tree that holds such a file in the first copy of the superblock alone, until the
  next transaction. `inspect` called each later copy `diverged`, an integrity finding, and exited
  4 for an image `btrfs check` passes. The copies are `present`, the one finding is the log tree,
  and a strict read is refused for the log tree by name.
- **A strict ext read opens a filesystem whose journal inode is damaged and which needs no
  recovery**, and the scan reports the journal. A lenient read of one no longer counts it among
  the deviations of every file.
- **An ext filesystem is held to its length after recovery**, so one whose journal corrects a
  block count longer than the source opens under `--strict`.
- A byte count past 64 bits is refused as too large. It was refused as no byte count.
- `ferrosys identity` over an image ext and another family claim hints `-t ext`, the one family
  its `-t` takes.
- `ferrosys extract --to-tar FILE --atomic` names FILE in a failure to write it, rather than the
  temporary file beside it.
- **A refusal met after an image opened names the image**, as a refusal at the open does:
  `ferrosys: disk.img: malformed fat filesystem: ...` from `extract` and `inspect`.
- **`format -O ^has_journal` alone names the two ways to build without a journal** in a hint,
  `-t ext2` and `-O ^has_journal,^orphan_file`, as a format too small for a journal does.
- **An APFS container with one volume slot says "at most 1 volume"** in its refusal.
- **`extract --list` lists an image holding a file past the per-file cap.** A listing reads no
  file, and was refused for the length of one.
- **A bound met before anything is written names the option that raises it.**
- **`extract --list` and an image source read a node once however many names it has.** The cost
  grew with hard links times attributes.
- **A failed lenient retry leaves the strict refusal as the answer**, under its own exit status. A
  retry that cannot reach the path `--cat` or `--stat` names, or the volume an APFS read needs,
  gives the strict read's refusal and exits 4, and says what stopped the lenient one. A bound the
  retry reaches still names the option that raises it.
- **One failure is one exit status.** A stored ACL that does not decode exits 4 from `--to-dir` as
  from `--to-tar`, and one in the archive a format reads exits 8. `identity` exits 4 for a journal
  holding transactions its superblock does not ask to have recovered.
- **An archive whose destination refuses a write names the destination**, and the command's
  messages escape the paths they print.
- **`--charset` beside `--volume` or `--snapshot` is refused as each is alone**, and
  `--accept-loss all,ownership` is `all`.
- **The table of a tree's hard links holds each directory's path once.**
- **A directory whose size is wrong does not lose its names.** A strict read of a filesystem
  without checksums listed an ext directory to its recorded size, so one recording none was read
  as empty and extracted as that. A lenient read lists every block it maps.
- **A file renamed to `.` or `..` is not passed over in silence.** An ext directory's two dot
  entries are held to their places and to what they name.
- **An ext entry naming the journal is not the journal as a file.** An entry naming an inode below
  the first an ordinary file takes is refused, and a superblock recording that number out of range
  is too.
- **A damaged ext bitmap is reported**, with or without checksums, and so is a file no entry
  names.
- **Lookups find every name where an ext superblock records both hash signednesses.**
- **An ext link target is a path or a fault.** An empty target, one holding a NUL, and one its
  size cuts short are refused by a strict read and named by the scan.
- **The default growth reservation never refuses an empty ext filesystem that formats without
  one.** It takes the room the bitmaps, the inode tables and the filesystem's own directories
  leave, so a 1.9 TiB ext2 at a 1 KiB block formats. A tree that fills the image to within what
  the reservation costs is one to build with `--grow none`.
- **The default growth reservation costs at most one block in thirty-two.** It reserves up to a
  sixty-fourth of the filesystem for each copy of the descriptor table, and a copy sits beside
  the superblock and each backup, so it costs the reservation times the copies: 3.1% at 256 MiB
  and 2.0% at 1 GiB at a 4096-byte block. A short last group with room for its own metadata and
  not for a whole copy as well was left off the filesystem, which cost an ext2 or ext3 up to a
  seventh of its size. The reservation is lowered to what that group has room for instead, in
  every copy, and further where a flex block group's packed tables need the room, so the
  filesystem keeps the group, except where keeping it leaves those tables no room whatever is
  reserved. A named `--grow SIZE` reach is unchanged.
- **`ext::plan_layout` says its headroom is the most a format reserves.** A format reserves less
  where the structures every filesystem holds need the room, and `FormatPlan::layout` is the
  layout it writes.
- **The guide and the help say what each accepted loss builds on ext**: an attribute under
  `-O ^ext_attr`, a birth time and a fraction of a second at a 128-byte inode, and an attribute
  named `system.data`.
- **The guide says how to image a root file system provisioned in a user namespace**, whose files
  carry the host's ids outside it: from an archive `fcage --export-rootfs` writes, or with the
  walk run inside the namespace.
- **A hard link's own dropped attribute is in an ext format's receipt.**
- **An ext journal torn behind a long committed log is recovered.** A descriptor naming more
  copies than the journal holds ends the walk in its own transaction.
- **A clean ext3 under a version 1 journal superblock scans clean**, and takes a new UUID.
- **An ext reference past 2^63 bytes is the image's fault**, and exits 4.
- **`FormatPlan::fit` on ext answers a refusal every size shares with its cause.**
- **A lenient btrfs read takes mirrored file data from the copy that holds.** A sector whose first
  copy fails its checksum, or that the source ends before, is read from a later copy its checksum
  vouches for, as a tree block is. Each failing sector tries the chunk's copies, which its
  profile holds to at most four. It enters a subvolume whose link is damaged at the entry that
  names it, and reads one with no root directory as empty.
- **A btrfs subvolume is linked through the copy of its entry a walk reads.** An entry a walk
  reads naming another subvolume, beside one a lookup reads naming the right one, emptied the
  subvolume under either policy.
- **A btrfs entry naming a subvolume records a directory.** A file's entry retyped to name a
  subvolume by the file's own number read strictly as an empty directory, and scanned clean.
- **A btrfs subvolume whose root item counts no entry is being deleted only where no entry links
  it.** One an entry linked was read as empty with a cosmetic finding. A root item naming a
  directory of its tree other than the root is refused strictly and read from the root
  leniently, where it opened the subvolume at that directory.
- **`--list` and `--stat` read a btrfs link target under any `--max-file-bytes`.** A target is
  held to the longest path, and the cap is on the contents of files.
- **A scan of a btrfs names** a subvolume no entry is linked to, one with no root directory, the
  two records of a link disagreeing, and checksums under an extent recorded as never written.
- **The btrfs UUID tree is judged as the index it is.** An entry it lacks is a conformance finding
  and one that contradicts a root item an integrity one, where both were structural, and neither
  is asked of a tree the superblock records as behind.
- **Planning a btrfs costs its records and not its checksums.** A plan of a 100 GiB sparse file
  under sha256 holds 80 MB where 0.9.0 held 934 MB, and writing 8 GiB of file data holds 8 MB
  where 0.9.0 held 142 MB.
- **`btrfs::Mirror::generation` answers for a copy that diverged and for one whose trees do not
  read.**
- **A FAT entry beginning past the last cluster is found.** Where the allocation table's slack
  held an end-of-chain mark, a scan and a strict listing took the entry for a whole file.
- **A FAT scan grades a length past its chain as structural**, as the read that refuses it does.
- **A scan of an exFAT volume follows its bitmap's chain once**, where it followed it again for
  each chained file.
- **An exFAT directory recording more written than its length is structural**, as a file is.
- **An exFAT up-case table that cannot be read is reported once**, and no name's hash is judged by
  it. Names fold in the 128 characters whose mapping the format fixes.
- **Two names that are not well-formed UTF-16 and read as one text are reported**, as
  `ReadError::NamesReadAlike`, on FAT and exFAT. A walk yields the first.
- **`detect` names an exFAT volume whose regions do not fit together**, and the open says why.
- **A FAT time in the last second of 2107 is rounded down** where it was refused, and a root-entry
  count refused for what it rounds up to names the count asked for.
- **A scan of an APFS container takes time in proportion to its source.** Each chunk's bitmap is
  read once, and a container longer than its source has its chunks compared as far as the source
  runs.
- **Reading an APFS volume holds each tree node to its rules once for each read of its block.**
  Listing a directory of 60,000 files takes a ninth of the time at 4 KiB blocks and a fortieth at
  64 KiB.
- **A scan reports an APFS attribute stream that a second attribute or a file names**, and an
  inode whose mode names no file type.
- **`inspect` reports on an APFS container whose chosen volume does not open.** The report lists
  every volume, with why that one is not read, and the container's own findings. The run exits 4.
- **The published crate's tests pass from the package.** The ones that read the repository's fuzz
  seeds and scripts report that they did not run.

### Gates

- **A breaking API change comes with a breaking version.** `ci/semver.sh` compares each
  library crate with itself at the newest release tag, in CI and in `ci/preflight.sh`, and
  fails where the change is a breaking one and the version beside it is a compatible one.
  `cargo-semver-checks` is pinned by release and by its tarball's SHA-256.
- **The types a caller hands to another thread are `Send` and `Sync`.** A test holds each
  family's reader over a `File`, each format plan, the reports, and every error type to both.
- **The exFAT gates run against `exfatprogs` 1.4.3.**
- **The cross-target check builds for `wasm32-unknown-unknown`**, where a reader runs in a sandbox
  that reaches only the bytes it is handed.
- **A read leaves the image as it was.** Every option of `detect`, `inspect` and `extract` runs
  over each family, over volumes a kernel left as a crash does and over a partitioned disk, and
  the image keeps its bytes, its length and its times.
- **What a family's checker rejects of what a gate damages, a scan finds or a strict read
  refuses.** A sweep damages small ext, FAT, exFAT and btrfs filesystems and holds each one the
  pinned checker complains of to that. For FAT and exFAT the finding is one `inspect` exits 4
  for; a complaint of FAT's checker about a second record, a field nothing reads, a driver's
  state or clusters nothing reaches is held to the scan naming it, and the gate lists those
  complaints. The btrfs gate damages fourteen records a read goes by, among them each copy of the
  entry a subvolume is linked by, a file's entry retyped to name a subvolume, and a root item's
  count of its links and its root directory. What ext leaves to `e2fsck` is listed in the test
  with the reason.
- **A FAT and an exFAT volume are cut at every sector they use, and every family's image at nine
  lengths.** No read fails as an i/o error. `inspect` and every strict read of a cut image exit
  4, and a lenient one exits 1, or 4 with the strict read's refusal, under `--list`, `--to-tar`,
  `--cat` and `--stat` alike.
- **The workflow is held to every key it is written with.** `ci/workflow-parity.py` reports a
  condition, a forgiven failure, a timeout, a shell, a trigger or a permission it does not know.
  It holds a step that no local gate mirrors to the digest of its script. A variable the
  workflow gives a step is compared with its gate's whatever its name, and a job variable named
  as a pin is one the run pins or a step held by its digest reads. Each run makes thirty-four
  edits that switch something off, and fails where one goes unreported.
- **The provenance gate reads every tracked file, and its path.** A page that is not UTF-8 is
  read a byte to a character. A file holding a zero byte is read as its printable text, a byte
  to a character and two bytes to a character, which is how a UTF-16 page and a FAT or exFAT
  long name are written. A name in a string literal or a comment accounts for nothing, and a
  file's name defines only the test or fuzz target it is.
- **The API snapshot holds a trait implemented for another crate's type**, as
  `Source for Vec<SourceEntry>` is.
- **Each integration test target is held to the tests in its own file**, beside the floor its tier
  is held to. A test that returned without asserting is taken off its target's count, and a
  gate the run did not ask for off what the target holds. A tier that runs the targets fails
  where it prints no line for one.
- **A fuzz target drives what a caller reaches before a family's reader**: classification, the
  root's open, a survey, an image as a source, and the ext identity rewrite. Each target is built
  and run over its seeds on every push. The dispatch target drains an archive sink, and holds a
  tree read past a deviation to not being called faithful.
- **A read of an ext filesystem is held to each checksum where it loads the object.** A test
  damages each of six objects in an image the pinned `mke2fs` wrote, holds the pinned `e2fsck` to
  refusing each, and a strict read to refusing it where it reads it.
- **A crate with a version of its own moves it with its first change after its last release.**
  Each publication of such a crate is tagged `<crate>-vX.Y.Z`, and its last release is whichever
  of its newest such tag and the newest `vX.Y.Z` holds it at the higher version. `ci/semver.sh`
  fails where a file of the crate differs from that release and its version is not past the one
  it stated there, and where a crate's tag names a tree stating another version. The manifest's
  version line is not such a difference. The crate's API is compared with the same release.
- **An integration target that runs as a program of its own is held to having run.** A target
  declared `harness = false` prints no summary, and its exit status is its verdict.
  `ci/test-floor.sh` holds it to cargo's line naming it, and fails a file that holds tests and
  printed no summary of them.
- **What an LZFSE decode allocates is measured** against the bound `ferrosys-lzfse` documents,
  by a test that counts the heap a decode holds at its peak. It runs as a program of its own, on
  one thread, so nothing else allocates while it counts.

## [0.9.0] - 2026-12-03

A host tree is read with its extended attributes whichever release of rustix a build resolves,
where 0.8.0 built against 1.1.6 read none. POSIX ACLs pass between ferrosys and GNU tar in both
directions, and an image carries the mode and the lists a Linux kernel would have left. A btrfs
is written in any of the four checksum algorithms. A crafted size costs a refusal where it cost
an allocation, and an archive holds a file past 8 GiB in the form every reader frames. An image
two families claim is named as both. An extraction reads what it will read before it writes,
and holds its files to a budget between them.

A breaking release, and these are the changes a caller can see:

- `Acl::decode` returns `Result<Option<Acl>, AclError>`. `Ok(None)` is a value with no
  entries, the version header alone or no bytes at all, which states that the entry has no
  list, as `setxattr` reads it.
- An ext or btrfs image built from an entry with an access list carries the list's bits in
  its mode, and a minimal list as the mode alone. An image can differ from the one 0.8.0
  wrote from the same inputs, under a fixed feature set as well.
- A default list on anything but a directory is refused when the format is planned, as
  `AclError::DefaultOnNonDirectory` inside the family's `ModelError::Acl`. `ArchiveSource`
  reads such a member.
- A strict read of a btrfs refuses a block of a system tree that records another tree as its
  owner. A lenient read reads it, and a scan names it under either policy.
- An extraction to a directory reports a default ACL on a regular file as
  `HostError::UnsupportedAttribute`, which `skip_unsupported` leaves out, where it was
  `HostError::Unprivileged`.
- The LZFSE decoder refuses a block whose literals want more bits than their payload holds.
- `CompressedFile::fork` is an `Option<FileContent>`, and `CompressedFile::new` takes one.
  `FsTree::darwin` is `FsTree::compressed_form` and `FsTree::read_fork`.
- `rewrite_identity` refuses a new UUID on an ext filesystem with `stable_inodes`, and on one
  with `uninit_bg` and without `metadata_csum`.
- An extraction writes an ext filesystem's `/lost+found` where it holds anything, and an ext
  format takes a source's `/lost+found`.
- An extraction to a directory closes the destination to every other user until the tree is
  written, and removes the POSIX ACLs and `user` attributes the destination already had.
- A path ending in `/` or `/.` resolves to a directory or to nothing.
- `FormatPlan::fit` on ext can settle on a smaller size than 0.8.0 did for the same source.
- `btrfs::ondisk::ChecksumType` is an enum of the four algorithms the format defines.
  `SuperBlock::csum_type` is the value on disk, and `SuperBlock::checksum_type` is the
  algorithm it names, where it names one.
- `btrfs::ondisk::seal` is `ChecksumType::seal`, which names the algorithm.
- `detect` and `detect_with` refuse an image more than one family claims, as
  `DetectError::Ambiguous` naming them. `detect_all` lists every claim, and `open_as` opens
  the family a caller names.
- `OpenError::Refused` carries the family reader's refusal as a `TreeError` in `reason`,
  where it carried the text in `message`.
- A walk yields the entry a directory lists first under a name it lists twice. A strict ext,
  btrfs or APFS read refuses the second, as `ReadError::RepeatedName`.
- A read of a btrfs file holds every sector to the checksum recorded for it. A strict read
  stops at one that does not match, and a lenient one lists it in `Reader::unverified_data`.
  A strict read of a btrfs holding a log tree is refused as `ReadError::LiveLogTree`.
- A FAT or exFAT volume longer than its source opens under either policy where the source holds
  everything an open reads, up to the first cluster of the root directory. A scan says how far
  short the source is, as `ReadError::SourceTooShort`.
- A FAT short name that loses more than the case of its letters takes a numeric tail, as
  `mcopy` gives one. A FAT image can differ from the one 0.8.0 wrote from the same tree.
- An ext image is as long as the size asked for, its last partial block zeros.
- An ext format refuses an extended attribute named outside `user.`, `trusted.`, `security.`
  and `system.`, as `ModelError::XattrNamespaceNotHeld`. `FormatOptions::accepted_loss`
  drops it instead.
- A btrfs format refuses a feature list its records would not match, as
  `GeometryError::FeatureRequired` and `FormatError::LinksNeedExtref`.
- `ext::HashSignedness::from_flags` returns an `Option`, `None` where neither flag is set.
- `ext::IdentityError::BackupPastEnd` is `FilesystemPastEnd`, refused for any filesystem
  longer than the region it is rewritten in.
- A read verb exits 4 for an image whose family refuses it as damaged, and 8 for one this
  build does not follow.

To migrate: a caller of `Acl::decode` handles `Ok(None)` as an entry with no list. A
`CompressedFile` is given its fork as a `FileContent`, which a `Vec<u8>` converts into. A caller
of `FsTree::darwin` reads the flags from `FsTree::bsd_flags` and the stored form from
`FsTree::compressed_form`, or calls `apfs::Reader::darwin`. `seal(object)` is
`ChecksumType::Crc32c.seal(object)`.

A caller of `ChecksumType` writes `CRC32C`, `XXHASH64`, `SHA256` and `BLAKE2B` as `Crc32c`,
`Xxhash64`, `Sha256` and `Blake2b`, `value` as `to_u16`, and `name` as `as_str`, which returns
the word. `from_value` is `from_u16`, which returns `None` for a value the format does not
define. `digest_len` and `field` return what they returned inside an `Option`. The algorithm
an open filesystem is checksummed in is `Volume::checksum_type`.

A caller of `detect` handles `DetectError::Ambiguous`, whose `families` lists every claim, and
opens the one it means with `open_as`. A caller that read `OpenError::Refused`'s `message`
takes the error's display, or matches on `reason`. `HashSignedness::from_flags` returns `None`
for a filesystem recording neither flag, and `IdentityError::BackupPastEnd` is matched as
`FilesystemPastEnd`.

### Added

- **`AccountNames`**, and `ArchiveSource::from_reader_with_names` and
  `ArchiveSource::from_path_with_names`. A `SCHILY.acl.*` text record that names a user or
  group by name resolves through the caller's table, then through the archive's own
  `etc/passwd` and `etc/group`, wherever the archive holds them. A name neither defines is
  `ArchiveError::AclNameUnresolved`, naming the member and the account. A fourth-field id is
  the entry's id whenever the record carries one.
- **`ArchiveSink` writes each list twice**: as the binary `SCHILY.xattr.system.posix_acl_*`
  record and as `SCHILY.acl.access` or `SCHILY.acl.default` text naming every user and group
  by number. GNU tar applies the text form when it extracts with `--acls`, so an archive
  ferrosys writes extracts there with its lists.
- **A btrfs is written in any of the four checksum algorithms the format defines**: crc32c,
  which is the default, xxhash64, SHA-256 and BLAKE2b. `PlanRequest::checksum` names it and
  `BtrfsLayout::checksum` carries it. The planner bounds the checksum tree by the digest's
  width, so a volume that holds a tree under crc32c can be refused under SHA-256.
  `FormatPlan::fit` sizes for the one named. `format -t btrfs --checksum` takes the same four
  names, the format's receipt records the choice, and `inspect` prints the algorithm of any
  btrfs.
- **`ChecksumType::seal`**, its `NamedChoice` implementation, and `Serialize` for the type.
- **`btrfs::Volume::checksum_type`** and **`btrfs::ondisk::SuperBlock::checksum_type`**.
- **`btrfs::FormatOptions::features`** replaces the two feature words in one call.
- **`btrfs::ModelError::Acl`**: a btrfs format holds each list to the same rules as ext.
- **`FsTree::compressed_form` and `FsTree::read_fork`**, and `apfs::Reader` methods of the same
  names: a compressed file's header and its resource fork's length, and the fork read in parts.
- **`ext::IdentityError::UuidIsStable` and `UuidWouldInvalidateDescriptors`**, the two refusals
  of a new UUID above. A label changes on either filesystem, and so does rewriting the UUID it
  already carries.
- **`btrfs::Mirror::Unverifiable`**: a copy of the superblock that names a checksum algorithm
  the format does not define.
- **`detect_all` and `open_as`.** Detection asks every family and lists each one that claims
  the image, and a reader opens as the family a caller names. The read verbs take
  `-t FAMILY`, and `detect` answers `ambiguous` and lists every claim in its JSON. `identity`
  writes nothing to an image another family claims unless `-t ext` names it.
- **`survey`** asks of every entry of a tree what an extraction asks of it before reading a
  file's bytes. It writes nothing, and returns the bytes the tree's files declare.
- **`ArchiveSink::budget` and `DirectorySink::budget`**, the most file content one
  extraction writes, summed over its files, as `Bound::TotalBytes`. `extract` holds both to
  `--max-total-bytes`, sixteen times the filesystem's length by default, and sums the
  declared lengths before anything is written.
- **`extract --charset PAGE`** and `inspect --charset PAGE` read a FAT volume's short names
  in the code page named.
- **`inspect --data`** reads every file of a btrfs and holds its bytes to their checksums,
  and `btrfs::Reader::scan_with_data` is its library form.
- **`--accept-loss extended-attributes`** on an ext format drops each attribute named
  outside ext's namespaces, and the summary counts the entries that lost one. An ext format's
  summary and receipt report fidelity as every other family's do.
- **btrfs reads a root item of the format's first, 239-byte form**, and an entry naming a
  subvolume since deleted as an empty directory. A lenient read takes a tree block whose first
  copy lies past the image's end through the next copy. It opens a filesystem whose newest
  superblock copy names trees that do not read through the next newest copy.
- **A deterministic sweep of damaged btrfs and APFS images** in the suite, as the other
  families have.
- **`CompressedForm`**, the type `FsTree::compressed_form` returns.
- **`btrfs::DEFAULT_CHECKSUM`**, the algorithm a btrfs format takes where none is named.

### Changed

- **The `dir` feature's floor is rustix 1.1.6**, the release RUSTSEC-2026-0486 names.
- **`btrfs::FormatOptions` documents the smallest volume each replication takes**, `format` that
  it returns the image's bytes, and `ondisk::name_hash` the register it returns.
- **A FAT directory read costs what the directory's chain holds.** Each one allocated a bit
  for every cluster of the volume, up to 32 MiB. FAT and exFAT share one sparse set.
- **LZVN, LZFSE and LZO copy a match in block moves**, which shortens the decode of a long run
  most.
- **A `ustar` header ferrosys writes holds octal in every field.** A size past 8 GiB has a PAX
  `size` record, and a number its field cannot hold is in a record whole: the field holds the
  largest it can for an owner, a group or a time, and zero for a size.
- **An `ImageSource` of an APFS volume holds no compressed file's resource fork.** Each is read
  when its file is placed, as the content of every other file is.
- **A FAT short name's numeric tail is found where the last search left off.** A directory of
  names that shorten alike asked after every tail again for each name, which grew with the
  square of the names. The names written are the same.
- **A member whose name or link target is not UTF-8 opens its PAX records with
  `hdrcharset=BINARY`.** A reader that converts names from UTF-8 refused such a member.
- **`FormatPlan::fit` documents one guarantee in every family**: the size it returns formats,
  and one allocation unit less does not.
- **`extract` reads what the mode will read before it writes.** A strict read is first held
  to every entry's metadata, or to the one path asked for. A deviation met there reopens the
  image leniently and is named before anything is written. An archive on the standard output
  then holds one reading of the image.
- **A listing is written as the walk reaches each name**, in text and in JSON alike.
- **A walk's pending names share their directory's path**, joined where each is visited. A
  deep directory of many names cost the names times the path. An 8 MiB FAT16 that `fsck.fat`
  calls clean took 1.56 GB to list, and takes 103 MB.
- **A FAT or exFAT volume is claimed by its header agreeing with itself**, and a damaged ext
  superblock by its own header, so a filesystem cut short or damaged is detected as what it
  is. A btrfs whose first superblock is gone is detected by a later copy where nothing else
  claims the image.
- **An all-zero FAT or exFAT time field is remarked on as never set**, and stops no strict
  read: both checkers accept it.
- **A btrfs root item's embedded inode is written as `mkfs.btrfs` writes it.**
- **A btrfs format's trees are assembled when it is planned**, so a plan that exists writes
  and a dry run answers as a write does. The reservation sums each kind of record at its own
  size and allows each subvolume its own tree.
- **An extraction to a directory writes a run of zeros as a hole.**
- **A tar member of a directory, link, device or FIFO type is a header alone**, whatever its
  size field says, as GNU tar and bsdtar read one, and a member of type `0` or NUL whose name
  ends in `/` is a directory.
- **Set-user-ID and set-group-ID bits are written by the superuser alone** where the
  recorded owner was set, and recorded as dropped otherwise.
- **A firmlink list naming one directory twice is refused**, as
  `apfs::FormatError::FirmlinkRepeated`. Two paths are one directory where the volume compares
  their names as equal, so `/Users` and `/users` are one on a volume that ignores case.
- **An APFS firmlink list is indexed.** Each line was compared with every entry and every
  earlier line.
- **An ACL's repeated ids are found in one pass over its sorted entries.**
- **`apfs::ChunkGeometry::of` refuses a block size that holds no chunk-info entry** with a
  message naming the bound. A size of 41 to 71 bytes divided by zero.

### Fixed

- **A host tree is read with every extended attribute it holds.** Built against rustix 1.1.6,
  0.8.0 asked for the attributes' size with a call that answers zero, and read a file as having
  none. `format --from-dir` and `DirectorySource` wrote a tree without its ACLs, file
  capabilities and `user` attributes, and reported nothing. A build that resolved its
  dependencies on or after 2026-10-27 has that release of rustix. A build from the lockfile
  0.8.0 was published with does not.
- **An ext UUID change leaves every group descriptor's checksum valid, or is refused.** Under
  `uninit_bg` without `metadata_csum` each descriptor's checksum covers the UUID, and the change
  was made without them.
- **An ext UUID change leaves a filesystem with `stable_inodes` as it is.** The feature says the
  UUID does not change.
- **An ext UUID change patches a journal superblock or nothing.** Where the journal's map led to
  a block of something else, sixteen bytes of it were overwritten. The image is refused
  untouched. `identity` exits 4 for a damaged journal superblock, as for a damaged superblock,
  where it exited 8.
- **An ext superblock whose block count wraps its inode total is refused.** The total is held
  to the inodes per group times the groups, and the product was taken in 64 bits without a
  check. A crafted block count panicked a build with overflow checks, and a build without them
  opened the filesystem where the product wrapped onto its total.
- **An extraction changes the node it made and not what holds its name.** A special node's mode
  was set through its name, which a process able to write into the destination could replace
  with a symbolic link. Each link and special node is held from the moment it is made and
  changed through that handle, and a name already replaced is `HostError::Replaced`.
- **An archive, a host tree and an image source hold what an ext `/lost+found` holds.** The
  directory was left out with everything in it.
- **How many findings a report may hold does not decide whether a strict exFAT open accepts a
  volume.** A deviation past `Limits::max_findings` was dropped before the policy saw it. At a
  cap of zero a volume whose boot checksum fails opened, and one with a second up-case table
  opened with none.
- **An extraction into an existing directory leaves nothing of what it held.** A `user`
  attribute the image does not record stayed, and so did an access ACL with no default ACL
  beside it.
- **A FAT lookup matches a long name in any case of its letters**, as the writer and a scan
  compare two. It matched the ASCII letters alone, so `/CAFÉ.TXT` did not find `/Café.txt`.
- **A path ending in a separator names a directory.** `/etc/hostname/` and `/etc/hostname/.`
  resolved to the file, and a symbolic link followed by a separator was not followed where the
  last component was asked for as it is.
- **`FormatPlan::fit` on ext finds a size below a step in the filesystem's own structures.** The
  size one block below a larger journal, another block group or another row of inode-table
  blocks leaves more free than the one after it, and a request it met could be answered with a
  size up to 16 MiB larger.
- **A btrfs whose checksum algorithm the format does not define is
  `ReadError::UnsupportedChecksum`.** It was reported as damaged, its checksum never having been
  computed. A refusal names the copy of the superblock it is about, where it named the first.
- **An archive GNU tar writes with `--acls --xattrs` reads.** A member carrying both forms
  of a list reads as its binary record, wherever the two sit among its records, and the text
  beside it is not read. A member whose list named an account the writing host could name
  (`user:root:r--`) was refused.
- **An empty `SCHILY.acl.*` record states no list.** GNU tar writes an empty
  `SCHILY.acl.default` for a directory that has an access list and no default list, and such
  a member was refused.
- **The text grammar is libacl's.** An empty permission field (`o::`) is refused. Whitespace
  inside an entry is refused, and whitespace around a separator is accepted. A `#` comment
  runs to the end of its line, so a comma-separated record holding one reads the entries
  libacl and GNU tar read. A mask or other entry naming somebody, a fifth field, and an id
  past thirty-two bits, signed or prefixed are refused.
- **A binary list's tags are in the kernel's order.** A value whose tags are out of the
  order `setxattr` requires is `AclError::Malformed`, where it was sorted and accepted. Named
  ids within their run may arrive in any order, and are written in ascending order.
- **A btrfs format refuses a `system.posix_acl_*` value that is not a list**, where it was
  stored as given.
- **`HostError::Acl` says what an undefined id means.** A host tree read inside a user
  namespace hands back a list naming an id the namespace does not map with the reserved
  undefined id, and the message says so.
- **A whole-file read is held to what it is a read of.** `btrfs::Reader::read_data` of a
  directory allocated the size its inode records, and `link_target` of a link whatever length
  its inode gives; a directory has no contents, and a target longer than any path is refused.
  Where the allocator has no room for a file, ext, btrfs and APFS return an I/O error of kind
  `OutOfMemory`, and the process goes on.
- **`btrfs::Reader::verify_data` refuses a record whose end no sector can hold.** Rounding it
  up left the address space, which panicked in a build that checks arithmetic.
- **An LZFSE command payload is read to its last bit.** A block whose last commands were read
  from bits already held was refused.
- **A zstd frame declaring the window of a whole 128 KiB run is read**, whatever it decodes
  into, as a writer that streams declares one. A btrfs extent holding such a frame was refused.
- **`extract` reads a block device under its default cap.** The default `--max-file-bytes` is a
  multiple of the image's length, which came from metadata and is zero for a block device, so
  every file with contents was refused.
- **An extraction makes a device node, a FIFO and a socket for its own process alone**, and
  gives each its recorded mode once its owner is set.
- **A PAX record of a one-byte key and an empty value is read**, where it was refused as
  malformed.
- **`Civil::to_secs` answers for every date.** One past the instants an `i64` counts is the
  last of them, where the arithmetic overflowed, and a year before 0 is written to four digits
  after its sign.
- **The command line prints every path in a failure escaped**: one the filesystem does not
  hold, and one that is not a regular file, were printed as their bytes.
- **An extraction's files are held to a budget between them.** Each file was held to the
  per-file cap alone, so a 4 MiB exFAT of a thousand files each claiming the heap extracted
  2.1 GB under `--strict`.
- **`extract` reads a volume its own checker accepts.** A FAT, exFAT or btrfs deviation met
  past the open exited 4 with no way to ask for a lenient read.
- **A name a directory lists twice is one path.** A strict extraction of a btrfs listing a
  link and a directory under one name archived both, and a file below the directory.
- **`inspect` reports a broken FAT or exFAT directory graph**: a loop, a directory named
  twice, and a directory with no cluster. A file whose chain loops is refused rather than
  read round the loop, and a scan costs a bit per cluster rather than fifteen bytes.
- **A lenient FAT or exFAT read keeps the entries of a directory whose chain breaks**, and a
  walk reads each directory cluster once, where cross-linked directories made it quadratic.
- **A FAT name beside one differing only in what a short name loses is written**, where
  `document (1).pdf` beside `document.pdf` was refused as differing only in case. A label is
  ASCII, which `fsck.fat` holds it to.
- **An ext format refuses what no write can honor.** An attribute name outside the four
  namespaces was stored under index 0. An ext2 or ext3 geometry's inode tables ran past their
  groups.
- **`inspect` names what an ext strict read refuses** on an image without metadata
  checksums. It names a zeroed inode table block, an entry naming a free inode and an
  attribute block without its magic. It names a directory block its index omits, a name held
  twice and a mapping block two inodes name.
- **An ext journal whose last, uncommitted transaction is damaged is recovered** up to it.
  A journal holding transactions on a filesystem not asking for recovery is reported, and a
  strict read and `identity` refuse it.
- **An ext inline file longer than its stored bytes reads at its full length**, and an
  indexed directory on a filesystem recording no hash signedness is read entry by entry.
- **`identity --length` refuses a filesystem longer than the region**, and exits 8 for a
  filesystem whose feature this build does not follow.
- **A btrfs `-O ^skinny-metadata` format is refused**, where it wrote an image
  `btrfs check` rejects.
- **A btrfs format's reservation holds at write time** what `--dry-run` said it would, and an
  inline-sized value charges its own record rather than every record.
- **A btrfs scan holds files and directories to each other**, and names a live log tree as
  a conformance finding.
- **A btrfs checksum field is held to its digest**, and an extent record of an undefined
  kind at address zero is not a hole.
- **An APFS scan is bounded by the blocks the source holds**, where a 4 MiB crafted image
  made it allocate without bound, and a hard link's attributes are read once.
- **A tar archive's later members are read** after a member whose type carries no body but
  whose size field says otherwise.
- **`extract` names the file a write or a read failed at**, takes a tar archive from a pipe,
  and leaves a destination it writes in place flushed.
- **An APFS format takes the earliest instant an inode records**, -9223372037 seconds and
  145224192 nanoseconds. It was refused as out of range.

## [0.8.0] - 2026-11-10

The library's default build compiles this project's code under MIT OR Apache-2.0 alone, and
APFS is a feature a build names. The Unicode tables and the LZVN and LZFSE decoders APFS uses
are crates of their own, `ferrosys-ucd` and `ferrosys-lzfse`, each under its own license. The
ext reader reads filesystems with `encrypt`, `inline_data`, `ea_inode`, `casefold`,
`large_dir`, `mmp` and `bigalloc`. The btrfs reader verifies every checksum algorithm the
format defines, and `--size auto` sizes every family to its contents. `FsTree` answers `find`,
`list` and `usage` on every family, and `serde` covers every family.

A breaking release, and these are the changes a caller can see:

- The default features are `ext`, `fat`, `exfat`, `btrfs`, `zlib`, `lzo` and `zstd`. A build
  reading APFS names `apfs`, `lzvn`, `lzfse` and `lzbitmap`, and `detect` names an APFS
  container in such a build. The `ferrosys` binary carries every family.
- `ferrosys` and `ferrosys-cli` are licensed `MIT OR Apache-2.0`. The `apfs` feature compiles
  `ferrosys-ucd`, licensed `Unicode-3.0`, and `lzvn` and `lzfse` compile `ferrosys-lzfse`,
  licensed `BSD-3-Clause`.
- `FsTree` has three required methods: `find`, `list` and `usage`.
- `fat::Times::access` is an `Option`. `exfat::MIN_VOLUME_SECTORS` is
  `exfat::MIN_VOLUME_BYTES`, and `btrfs::Pool::name` is `btrfs::Pool::as_str`.
- `btrfs::Node` has a `stub` field. `fat::VolumeLabel::new("")` is `LabelError::Empty`.
- Under `serde`, `fat::FatType`, `btrfs::Profile` and `btrfs::Pool` serialize as the words the
  crate prints for them.
- A walk past a 4,096-byte path is `TreeError::LimitExceeded` in every family. `extract` exits
  8 for it, and for a read this build does not carry out, where it exited 4.
- An image can differ from the one 0.7.0 wrote from the same inputs, under a fixed feature set
  as well. Changed lists each difference.

To migrate: a type implementing `FsTree` implements `find`, `list` and `usage`. A build that
wants the 0.7 default names `features = ["apfs", "lzvn", "lzfse", "lzbitmap"]` beside the
default ones. A read of `fat::Times::access` takes `None` as a date the entry leaves zero, and
a `btrfs::Node` written out in full sets `stub: false`. `MIN_VOLUME_SECTORS` is
`MIN_VOLUME_BYTES` over the sector size, and `Pool::name` is `Pool::as_str`. A reader of the
`serde` output reads each closed set's word, as `"fat32"`, where it read the Rust variant name.

### Added

- **The ext reader reads a filesystem with encrypted directories** (`encrypt`). A strict
  open accepts it, and everything stored in the clear reads and scans as on any other
  filesystem. What is ciphertext is refused by name with `ext::ReadError::Encrypted`: an
  encrypted file's data through `read_data`, `read_into` and `read_data_to`, an encrypted
  directory's names through `read_dir`, `lookup` and a walk, and an encrypted link's target
  through `read_symlink`. The shared surface reports the refusal as `TreeError::Unsupported`.
  An encrypted inode's encryption context is not one of its attributes.
- **The ext reader reads four more features a Linux kernel writes.** `inline_data`: a file or
  directory kept in its inode reads from its block area and its `system.data` attribute,
  which is the file's content and not one of its attributes. `ea_inode`: an attribute value
  kept in an inode of its own reads from that inode, up to the 64 KiB an attribute value holds.
  The inode is held to the flag that marks one and to the length the entry declares.
  `casefold`: a case-folded directory is read through its blocks and a name matches as it is
  stored, since folding a name needs Unicode tables. `large_dir`: a directory index may have
  two interior levels, and a directory's size takes its high word. Each is followed by a
  strict open and checked by a scan; the new `ext::ReadError::BadInlineData` and
  `ext::ReadError::BadValueInode` name what does not hold together.
- **The ext reader reads a filesystem with multiple-mount protection** (`mmp`). Its block is
  held to its magic and its checksum, as `ext::ReadError::BadMmpBlock` and a checksum mismatch.
  A scan reports a record a host or a running checker left as `ext::ReadError::MmpInUse`, at
  cosmetic severity, and `ext::ondisk::SuperBlock` carries `mmp_block` and
  `mmp_update_interval`.
- **`ext::ro_compat_name`** names the `ro_compat` bits `dumpe2fs` names, modelled or not.
  `inspect` lists `orphan_present`, which a driver leaves set on a filesystem it did not
  unmount cleanly, and the other named bits among the features rather than as unknown.
- **`ext::ondisk::InodeFlags::ENCRYPT`**.
- **`FsTree::find`, `FsTree::list` and `FsTree::usage`** answer one request at a time on
  every family, through the shared surface. `find` resolves a path to a `Child` — its name,
  its kind and its node — following symbolic links as each family's own `lookup` does.
  `list` gives a directory's names in byte order without `.` and `..`, refusing a name a walk
  would refuse. `usage` reports the room as a `Usage`: the allocation unit, the total, and
  the count free, read from each format's own account — ext's group descriptors, FAT's table,
  exFAT's allocation bitmap, btrfs's superblock, and APFS's space manager. A path that names
  nothing is the new `TreeError::NotFound`, which the CLI reports as no such path. The three
  are required methods, so an implementor of `FsTree` outside the crate implements them.
- **The btrfs reader verifies every checksum algorithm the format defines**: crc32c,
  xxhash64, SHA-256, and BLAKE2b, in metadata and in file data alike, where it read crc32c
  alone. Each digest is written in safe Rust from its specification, with no path that
  depends on the processor. `btrfs::ondisk::ChecksumType::field` computes the checksum field
  an algorithm writes for a run of bytes, and `ChecksumType::holds` holds an object to its
  own. `btrfs::ReadError::UnsupportedChecksum` names a value the format does not define.
- **`fat::FormatOptions::disk_geometry`** records a stated sectors per track and heads in the
  boot sector, as `fat::DiskGeometry::Exactly`, beside `hidden_sectors` for a volume written into
  a partition. `DiskGeometry::Auto`, the default, derives both from the volume's size. A stated
  geometry writes the bytes `mkfs.fat -g` writes.
- **`--size auto` sizes an exFAT volume and a btrfs to their contents,** as it does the other
  three families, through `exfat::FormatPlan::fit` and `btrfs::FormatPlan::fit`. An exFAT
  search takes each band of one conventional cluster size in turn, so a tree that fits below
  a step in the cluster size is fitted there. A btrfs counts its slack as room for file data,
  as `df` reports it. `exfat::FormatError` and `btrfs::FormatError` gain `SlackShareTooLarge`
  and `DoesNotFit`.
- **`TreeError::LimitExceeded` says which bound stopped the read** in its `bound` field, a
  `Bound`: `FileBytes` for `Limits::max_file_bytes`, `Entries` for `Limits::max_walk_entries`
  and the names an image has room to describe, and `PathBytes` for the longest path a walk
  builds, 4,096 bytes.
- **`serde` covers every family.** `btrfs::BtrfsLayout` and `apfs::ApfsLayout`, with the types
  they hold, and the btrfs and APFS scan reports serialize, as ext's, FAT's and exFAT's do. A
  feature word and a block group's flags serialize as the on-disk words they wrap.

### Fixed

- **An ext inode whose attribute entries fill its body to within a header of its end reads.**
  The entry list ends at a four-byte zero word, which such a region has room for and a
  sixteen-byte header does not; the parse asked for the header first and refused the inode's
  attributes.
- **A btrfs file a Linux kernel compressed and stored inline reads back.** The kernel
  compresses a small file together with the rest of the sector it occupies, so the stream of
  an inline record expands to the whole sector and the record's `ram_bytes` is the file's
  share of it. Every such file of every algorithm — zlib, LZO and zstd — was refused as a
  stream expanding past its record, which on a volume mounted with compression is every file
  small enough to be stored inline. An inline record's stream is undone into a sector's room,
  and the file is its first `ram_bytes`.
- **A btrfs file `mkfs.btrfs --compress` wrote reads back at every length.** The tool
  compresses a file's last extent from the file's own bytes and records a whole number of
  sectors, so the stream stops at the file's end. A regular extent's stream is held to every
  byte the file reads from it, and the rest is zeros the file never reads.
- **A btrfs snapshot of a subvolume holding nested ones reads as its snapshot.** An entry
  naming a subvolume crosses into it only where the subvolume's backref names that directory
  and name. Any other is an empty directory, `btrfs::Node::stub`, where a lookup and a walk
  read the nested subvolume's files before.
- **Opening an ext filesystem that needs recovery is bounded by its image.** The journal spans
  at most the blocks the image holds, and a revoke block the log reaches many times revokes
  each block once.
- **An ext scan of directories sharing their blocks finishes in time proportional to the
  image.** An index leaf is hashed once however many directories name it. Past the point where
  directories claim more blocks than the image has, the scan reports it once as
  `ext::ReadError::DirectoryBlocksShared` and walks no more directories' content.
- **An ext read and an ext scan agree about an extent tree.** Every node is held to the
  logical range its parent's entry gives it, so a whole-file read and a windowed one answer
  each block one way, and a scan reports a node one tree reaches twice.
- **An ext group descriptor's uninitialized flags mean something only under `uninit_bg` or
  `metadata_csum`.** Without either they are reported as
  `ext::ReadError::UninitFlagWithoutFeature` and the group is read as any other. Under
  `uninit_bg` the crc16 descriptor checksum is verified, and an in-use inode in a group marked
  as holding none is `ext::ReadError::InodeInUninitGroup`.
- **An ext filesystem with `bigalloc` reads.** A group's blocks are its bitmap's clusters times
  the blocks a cluster holds, and `FsTree::usage` reports clusters. At a 1 KiB block, where the
  first data block is 0, the layout is refused by name as `ext::ReadError::UnsupportedLayout`,
  and detection names it ext4.
- **An ext format that cannot succeed fails before its destination opens.** A plan places its
  model, so a source too large for the size is refused by `FormatPlan::new` and by a dry run.
  `resize_inode` without `sparse_super` is refused, as `mke2fs` refuses it.
- **An ext symbolic link reads as its target wherever the format keeps the target in the
  inode.** A target shorter than sixty bytes is the inode's block area, as the format states,
  however many blocks the link is charged for. A `bigalloc` filesystem charges a whole cluster
  for a link's attribute block, and `ea_inode` charges the blocks of a value kept in an inode
  of its own; either made a short link read its target as a block map.
- **An ext attribute's hash reads its name's bytes as unsigned under either directory-hash
  signedness,** as `mke2fs` writes it on every host. A name with a byte at or above `0x80`
  hashed sign-extended where `hash_signedness` was `Signed`.
- **An ext journal is the size `mke2fs` gives it at every size.** `mke2fs` holds it at 16,384
  blocks from 2^19 blocks to 2^22 and doubles it at each power of two to 2^25. Between 2^21
  and 2^25 blocks the writer grew it with the block count instead, matching only at each
  power of two, so a 10 GiB filesystem of 4 KiB blocks has a 16,384-block journal where it
  had 20,480.
- **An ext backup superblock past group 65,535 records 65,535 as its group,** as `mke2fs`
  writes it, where it recorded the group's low sixteen bits.
- **Smaller ext fixes.** One inode per block at a 1 KiB block fills each group's bitmap rather
  than overflowing it. `s_overhead_clusters` matches `mke2fs` at every block size, on ext3,
  and where the journal takes more than four extents.
  A fit stops at a refusal no size changes. A hard link named under `/lost+found` is refused.
  A filesystem needing recovery with no journal is malformed.
- **A layer replacing one name of a file with two leaves the other name its file.**
  `LayeredSource` replaces a name, so a hard link to the replaced entry goes on naming the
  file it named rather than the replacement.
- **An archive refuses a file whose storage yields fewer bytes than its length.** The member
  would be shorter than its header, and every member after it read out of step. It is
  `ArchiveError::ShortRead`, the refusal a directory extraction gives the same file.
- **An extraction that could not set a recorded owner writes no set-user-ID or set-group-ID
  bit on a file.** Those bits would make the program run as whoever extracted it. The drop is
  recorded as special bits in the report's fidelity, and a directory keeps its set-group-ID.
- **An extraction sets a node's attributes before its mode.** A `user.*` attribute needs write
  permission on the node, so a node recorded as `0444` or `0555` took none of them. The ACLs
  are set after the mode, which rewrites an access ACL's mask.
- **An extraction removes the ACLs a destination passes down where the image records none,**
  and finishes every node it cannot open without following a link.
- **A GNU tar time before 1970 reads as that time.** GNU tar writes one in the binary
  two's-complement form, which was refused as past the range ext4 stores.
- **A btrfs filesystem's superblock copies compete only within their filesystem.** Where the
  primary verifies, a copy of another filesystem is `btrfs::Mirror::Foreign` and is not
  chosen however late its generation, as a filesystem written over a used device leaves them.
- **Smaller btrfs fixes.** Data checksums are held over the sectors an uncompressed record
  reads. A subvolume being deleted is not walked. A tree block above level 7 is refused. The
  free count `usage` reports is the superblock's logical one, and is documented as such.
- **The btrfs writer refuses what `btrfs check` refuses.** A link target that is empty, a sector
  or longer, or holding a NUL; an attribute name past 255 bytes; a name holding a NUL; device
  numbers wider than the field; and names sharing a hash past what one record joins, which
  were refused only once the destination was open. The device it records is a whole number of
  sectors.
- **A FAT label may not begin with a space.** The writer refuses one, as `mkfs.fat` does, and
  the reader reports a label entry led by a space and reads one of padding as no label.
- **A FAT directory is held to the 2 MiB the format lets one be.** That is 65,536 entries of 32
  bytes, long-name entries, `.`, `..` and the label included. The writer refuses a larger one
  with `fat::ModelError::DirectoryTooLarge`, whatever the volume's size. The reader reads one
  whole, as a Linux kernel does, and reports it as `fat::ReadError::DirectoryTooLong`, which
  a strict read refuses. The bound is `fat::MAX_DIRECTORY_BYTES`, beside
  `fat::MAX_DIRECTORY_ENTRIES`.
- **The smallest exFAT volume is a mebibyte whatever its sectors.** A 1 MiB volume of
  4096-byte sectors is 256 sectors, which the reader, detection and the planner refused.
- **A read of an exFAT or btrfs file on a 32-bit target is not cut short by its length.** A
  64-bit length narrows without truncating.
- **An APFS read of part of a stream refuses a block two of its extents use,** as a read of
  the whole stream does, wherever the two lie.
- **APFS scans and formats stay in proportion to what they read.** A scan reads a checkpoint
  object only once its place is judged apart from every other, checks its header first, and
  stops when its findings are full. Names that compare equal are found by looking up each
  name's form, so names chosen to share a hash cost no more than others.
- **The command line classifies exits by whose fault they are.** A symbolic-link loop is no
  such path, a read a cap stopped exits 8 without calling the filesystem malformed, and a short
  file exits 4. A closed standard error ends no command early.
- **A tree nested past the longest path a walk builds reads as the well-formed tree it is, in
  every family.** A walk stops at the first path longer than 4,096 bytes as
  `TreeError::LimitExceeded`, where btrfs and APFS reported `TreeError::Malformed`; a btrfs walk
  past `Limits::max_walk_entries` is a limit as well. `extract` exits 8 on such a tree rather
  than 4, through `--list`, `--to-tar` and `--to-dir` alike.
- **An APFS scan reads a tree of any depth whole.** It reported the first path past 4,096 bytes
  as structural damage and checked no link count in the volume. The APFS, FAT and exFAT scans
  name what they find by a label of at most 4,096 bytes: the path, and past that bound an
  ellipsis and the path's last components.
- **`extract` names `--max-file-bytes` only when the file-size cap stopped the read.** It named
  the option for every limit, a path too long included.

### Changed

- **An image can differ from the one 0.7.0 wrote from the same inputs, under a fixed feature
  set as well.** For ext: the journal's size between 2^21 and 2^25 blocks, everywhere but at
  each power of two; the overhead the superblock records at a 1 KiB block size, with a
  block-mapped journal, and from 2^25 blocks, where the journal takes more than four extents;
  a backup superblock's group past group 65,535; and an attribute block's entry hash for a
  name with a byte at or above `0x80` under `Signed` hash signedness. For btrfs: the device
  size recorded for a size that is not a whole number of sectors, which is rounded down to
  one. Each is described under Fixed.
- **APFS is a feature a build names, and the library's default build compiles this project's
  code under MIT OR Apache-2.0 alone.** The default carries `ext`, `fat`, `exfat` and `btrfs`
  with `zlib`, `lzo` and `zstd`, and a build reading APFS names `apfs`, `lzvn`, `lzfse` and
  `lzbitmap`. The `ferrosys` and `ferrosys-cli` crates are licensed `MIT OR Apache-2.0`. The
  Unicode Character Database tables APFS names are compared with are the `ferrosys-ucd`
  crate, licensed `Unicode-3.0`, which `apfs` depends on; the LZVN and LZFSE decoders are the
  `ferrosys-lzfse` crate, licensed `BSD-3-Clause`, which `lzvn` and `lzfse` depend on. Each is
  released with this workspace's version and required at exactly that version. The `ferrosys`
  binary carries every family and every decoder.
- **An unrecognized image's refusal names each family the build leaves out.**
  `DetectError::Unrecognized` ends its message with the Cargo feature that compiles each
  family absent from the build, as "the `apfs` feature compiles APFS".
- **A read that stops for want of a decoder names the Cargo feature that compiles it.** A
  btrfs filesystem whose feature word records LZO or zstd extents, a btrfs file compressed
  with zlib, LZO or zstd, and an APFS file of a decmpfs type this build does not decode are
  each refused with a message ending "the `zstd` feature compiles its decoder", naming the
  algorithm's own feature.
- **`fat::Times::access` is an `Option`,** `None` for an access date the entry leaves zero,
  which is how the format records a date not kept. Read as a date, zero was 1979-11-30.
- **`exfat::MIN_VOLUME_SECTORS` is `exfat::MIN_VOLUME_BYTES`,** one mebibyte, since the floor
  the specification states is in bytes and the sectors it spans follow from their size.
- **`fat::VolumeLabel::new("")` is `LabelError::Empty`.** A volume without a label is one
  whose `FormatOptions::label` is unset, and `format --label ""` formats one.
- **`btrfs::Node` has a `stub` field,** true for the empty directory a snapshot holds in place
  of a nested subvolume.
- **An in-memory format refuses an image no allocator will provide** as
  `ImageTooLargeInMemory`, in every family, where it aborted the process.
- **The CLI reports a read beyond this build as a command it could not carry out.** A
  feature, an encoding, or content the build does not read is no verdict about the
  filesystem, so `extract` reports it as itself, without "the filesystem is malformed", and
  exits 8 rather than 4 — through `--cat`, `--list`, `--to-tar` and `--to-dir` alike.
- **A closed set serializes as the word the crate prints for it, in every family.**
  `fat::FatType` serializes as `"fat32"`, and `btrfs::Profile` and `btrfs::Pool` as `"dup"`
  and `"system"`, where each serialized as its Rust variant name.
- **`btrfs::Pool::name` is `btrfs::Pool::as_str`,** as every other closed set's word is.

### Gates

- **The public API snapshot pins `ferrosys-ucd` and `ferrosys-lzfse`** beside the library's
  eight configurations, and the default configuration's snapshot is the surface without APFS.
- **The ext reader's fuzz target holds two answers to each other.** A file read whole and
  streamed reads the same bytes, and a read refused for the image's bytes is a read of an image
  the scan does not call clean.
- **New oracle gates.** `mke2fs` images with `uninit_bg` and with `bigalloc` read clean, and
  `s_overhead_clusters` matches `mke2fs` for every profile and block size. Files
  `mkfs.btrfs --compress zlib` wrote read back at lengths around a sector. A 1 MiB exFAT volume
  of 4096-byte sectors reads, and one this crate writes passes `fsck.exfat`.
- **macOS 15, 26 and 27 accept APFS trees whose root has one child.** Seven more containers
  in the set macOS judges hold one-byte files at the counts where the writer gives the
  file-system tree or the object map a root over one leaf or one index node, and at the next
  count, where the root has two.
- **The CI workflow's token reads the repository and writes nothing.**
- **`cargo deny` allows `Unicode-3.0` and `BSD-3-Clause` for the crates that carry them
  alone,** so a third-party crate under either still fails.
- **The cross-target check builds for `riscv64gc-unknown-linux-gnu`**, a third 64-bit
  instruction set beside the x86_64 and aarch64 the runners are, the crate and its test
  targets alike.
- **The `serde` gate holds every family.** Each family's scan report, planned layout and
  closed sets are serialized in a module that runs with that family alone.

## [0.7.0] - 2026-10-29

A fifth family: APFS, read and written. ferrosys reads an APFS container and every volume in
it, each as it is and as its snapshots keep it. It writes one laid out as `newfs_apfs` lays one
out on macOS 14, 15, 26 and 27, its volumes filled from any source with what a Mac records of a
file, BSD flags and compressed forms included; a volume can root from a snapshot of itself, and
a System and a Data volume can form a group with firmlinks. `ImageSource` gives any image's
tree as a source, so one family's image formats another's, and every family writes a birth
time. Every reader holds a filesystem to its partition, and a scan holds a read its source
failed apart from its findings.

A breaking release, and these are the changes a caller can see:

- The default features add `apfs`, `lzvn`, `lzfse` and `lzbitmap`. In a default build `detect`
  and `open` name an APFS container.
- The license expression is `(MIT OR Apache-2.0) AND Unicode-3.0 AND BSD-3-Clause`. A build
  without `apfs`, `lzvn` and `lzfse` compiles code under MIT OR Apache-2.0 alone.
- `Deviation` has a required method, `is_source_failure`.
- A scan holds a read its source failed in `source_failures`, apart from its findings: it
  counts towards neither `worst_severity` nor `has_fatal`, and a report holding one is not
  clean. The findings document is schema 3, and `inspect` exits 8 for a source that failed.
- `ext::rewrite_identity_at` takes the region's length, and
  `ext::ondisk::time_is_representable` the inode size.
- `ExtractReport::dropped_xattrs` names each attribute an extraction left out, in place of the
  `xattrs_dropped` flag.
- `fat::Times::create` is an `Option`, `None` for a creation field the format leaves zero.
- A strict walk refuses a directory the tree reaches twice, and strict FAT and exFAT reads
  refuse more of what each format fixes. `identity` exits 4 for a filesystem whose groups lie
  past its image, and `extract --to-tar` exits 4 for a damaged image, as `inspect` does.
- An extraction writes a FAT, exFAT or btrfs volume's `/lost+found` like any other directory.

To migrate: a type implementing `Deviation` answers `is_source_failure` with whether it
records a read the source failed for a reason other than ending. `rewrite_identity_at` takes
`None` as its fourth argument for the rest of the image, and `time_is_representable` the inode
size. A test of `xattrs_dropped` reads `!dropped_xattrs.is_empty()`. A reader of the findings
document reads schema 3 and its `source_failures`. A build that wants the 0.6 default names it,
with `default-features = false, features = ["ext", "fat", "exfat", "btrfs", "zlib", "lzo",
"zstd"]`.

### Added

- **`OpenOptions::len` and `DetectOptions::len` hold a filesystem to its partition.** Every
  family's reader, and detection, read through the region from `base` on for `len` bytes,
  and a read past its end fails as one past a short source does. `ext::OpenOptions::len` and
  `fat::OpenOptions::len` set it through the shared options. `inspect`, `detect`, `extract`
  and `identity` take `--length` beside `--offset`.
- **An ext scan reports a filesystem longer than its source**, as
  `ext::ReadError::SourceTooShort` at `Severity::Structural`, and a btrfs scan reports a
  device longer than its source at the same severity. `btrfs::Volume::source_bytes` is what
  the second is measured against.
- **`fat::ReadError::DotEntryTarget`, `fat::ReadError::ReservedCharacter` and
  `fat::ReadError::IndistinguishableNames`.**
- **`fat::ReadError::LargeCluster`, `DirectoryWithSize`, `LabelWithDirectoryAttribute`,
  `SecondVolumeLabel`, `FreeCountStale`, `FreeCountOutOfRange` and `LongNamePadding`.**
- **`exfat::ReadError::ReservedCharacter`, `IndistinguishableNames`, `DirectoryValidLength`,
  `ChainPastLength` and `VolumeGuidWithSecondaries`.**
- **`ScanReport::source_failures` and `FindingReport::source_failures`.** A read the source
  failed for a reason other than ending is recorded there, under each family's
  `Category::Source`, rather than as a finding. `Deviation::is_source_failure` says which
  record is one, and `FindingReport::with_source_failures` builds a report holding them.
- **The `apfs` feature, and with it the APFS family**: the filesystem of macOS, and of the
  disk images a Mac makes. It reads one: a container and every volume in it, each as it is and
  as its snapshots keep it. On by default, with no dependencies of its own.

  An APFS partition holds a container rather than a filesystem. The container keeps its
  checkpoints in a ring, an object map that turns a virtual object's identifier at a
  transaction into a block, and up to a hundred volumes, each a filesystem with its own object
  map and its own tree of records. Every object carries a checksum and records its type, its
  identifier and the transaction that wrote it, and every read holds an object to what led to
  it.

  - **`apfs::Container`** opens the live checkpoint: the newest whole one in the descriptor
    area, belonging to the container block zero names, with block zero held to it and
    reported as a `BlockZero`. It lists the volumes, and `unreadable_volumes` the ones whose
    superblock cannot be read, which a read refuses only where it chooses one.
  - **`apfs::Reader`** reads one volume, chosen by `OpenOptions::volume` by slot, name or
    identifier, or one of its snapshots by `OpenOptions::snapshot`: `lookup`,
    `lookup_no_follow`, `walk`, `read_dir`, `xattrs`, `link_target`, `read_data`,
    `read_data_to` and `read_into`. A name is found the way the volume compares names, its
    case folded where the volume folds it and its normalization always, under Unicode 17.0's
    tables. A compressed file reads through its compression header, its content kept as zlib,
    LZVN, LZFSE, LZBITMAP or stored bytes, after the header or in its resource fork. Content
    kept after the header as itself at another length than the header states is read to the
    header's size by a lenient read, cut there or followed by zeros as macOS reads it, and
    refused by a strict one; a scan reports it at `Severity::Conformance`.
  - **`apfs::Reader::scan`** reads the whole volume and reports every deviation it meets, in
    APFS's own categories. Every node of both object maps and of every tree is read and held
    to its root's counts, every record to what a read of it refuses, the volume's and the
    container's own counts to what they hold, and every block's reference count to the
    streams using it.
  - **`apfs::ondisk`** is the byte-exact layer: the object header and its checksum, the
    container and volume superblocks, the object map, a B-tree node, and every record of a
    volume's tree.
  - **`apfs::plan_layout`** places every object of a newly formatted container, from its
    size, its block size and how many volumes it begins with: the checkpoint areas, the space
    manager and its internal pool, and each of the two checkpoints' objects. For one volume,
    each is at the block `newfs_apfs` puts it when it formats a file of that size.
  - **`apfs::format`, `apfs::format_to` and `apfs::FormatPlan`** write the container a plan
    places, its first volume populated from a `Source` and every other volume holding its
    root directory and its private directory. A volume holds every property a source states:
    owners, modes, four times to the nanosecond, hard links, device nodes, pipes, sockets and
    extended attributes. A name is held to what macOS creates under the release's Unicode
    version, and two names a directory compares as one are refused (`ModelError`). An entry
    naming one attribute twice is refused, as is an attribute name longer than the 127 bytes
    `setxattr` sets on macOS (`MAX_XATTR_NAME`). Identifiers
    are taken in a depth-first walk in record order, as `hdiutil create -srcfolder` takes them
    on a volume of the same kind. Each node carries what macOS gives one of its kind: a pipe,
    a socket or a device node its protection class, and an inode holding
    `com.apple.system.Security` the flag saying so. With nothing in it, for one volume every
    block is the one
    `newfs_apfs` writes into a file of the same size, at the same block size, on macOS 14, 15,
    26 or 27 as `ReleaseProfile` names, apart from the identifiers, the times, the program the
    volume records as its formatter, and two values written as zero: the container's counters
    and the newest version to have mounted it. The identifiers and the one instant are
    `FormatOptions` inputs, and each volume's name, `NameKind` and root owner are
    `VolumeRequest` options. `format_to` writes only the blocks the container occupies, a file
    a window at a time.
  - **A volume holds an entry's BSD flags, and a compressed file in the form a source gives
    it.** Both arrive as the entry's `Darwin` part. A compressed file's header and resource
    fork are written as given, under the flags macOS gives a compressed file, `UF_COMPRESSED`
    set from the form whatever the part's flags say, and read back as its content; a form whose header contradicts the file is refused as
    `ModelError::CompressedForm`, naming the `CompressedFault`. `apfs::Reader::darwin` reads
    both back.
  - **`apfs::FormatPlan::fit`** plans the smallest container that holds a source with the
    room a `Slack` asks for. It plans candidate sizes and places every volume's content into
    each, and the size it returns places where the block below it does not. The room is
    `ApfsLayout::writable_blocks`: the free blocks less what macOS keeps free before a write of
    up to a mebibyte by any user, and the room it gives a growing file ahead of it, so a slack
    of 8 MiB is 8 MiB macOS takes written that way, however its files grow. A share past the limit is `FormatError::SlackShareTooLarge`, and room no
    container leaves is `FormatError::DoesNotFit`.
  - **`apfs::RootSnapshot`: a volume formatted with a snapshot of itself, which it roots
    from.** `VolumeRequest::root_snapshot` gives a volume one, by name and identifier. The
    snapshot keeps the whole tree as it is written, and the volume's root-to transaction names
    it. Its records, its copy of the superblock, the object holding its identifier and the
    object map's tree of snapshots are laid out as macOS lays out the ones it writes when it
    takes a snapshot. The volume's extent-reference tree goes with the snapshot, and the
    volume starts an empty one. `ondisk::SnapshotMeta::to_record`,
    `ondisk::snapshot_name_record` and `ondisk::SnapshotExtension::write_to` write the layouts
    the reader reads. A scan reports a volume whose root-to transaction names no snapshot it
    holds, at `Severity::Conformance`.
  - **`apfs::VolumeGroup`: a System volume and a Data volume joined as macOS joins the two it
    boots from.** `FormatOptions::volume_group` names their slots. Each records its role, both
    record the Data volume's identifier as the group's and the compatible feature bit 0x10,
    and the System volume numbers the objects of its tree from `0x0FFF_FFFF_0000_0010` and
    records 0 where every other volume records 16 past the superblock's laid-out fields. Every
    object is where it is in the same container without the group, and a System volume's root
    snapshot carries the group in its copy of the superblock. A group naming a slot that holds
    no volume is `FormatError::GroupSlot`, and one naming one slot twice
    `FormatError::GroupOneSlot`.
  - **`VolumeRequest::contents`: a volume after the first holds a source of its own**, modelled
    as the first volume's is. Contents given to the first volume, which holds the format's
    source, are `FormatError::ContentsOnFirstVolume`.
  - **`apfs::Firmlinks`: the directories of a group's System volume that macOS joins to a path
    in its Data volume.** `Firmlinks::parse` reads a list of lines, each a directory's absolute
    path, a tab and the target's relative path, ending in a newline, and refuses any other line
    as a `FirmlinksError` naming it. `VolumeRequest::firmlinks` gives the list to the group's
    System volume: each listed directory it holds gets `FIRMLINK_FLAG` beside its own flags and
    the attribute `FIRMLINK_XATTR` holding its target and a NUL, and `FormatPlan::firmlinked`
    counts them. A list given to any other volume is `FormatError::FirmlinksOutsideGroup`, a
    line naming an entry that is not a directory `FormatError::FirmlinkNotDirectory`, and a
    directory already holding the attribute with another value
    `FormatError::FirmlinkAttributeHeld`.
  - **`NameKind` and `ReleaseProfile` are named choices**, with `as_str`, `from_name` and
    `NAMES`: `case-insensitive` and `case-sensitive`, and `macos14` to `macos27`.
    `NameKind::of_volume` reads the kind a volume superblock records, and `BlockSize::new`
    the block size of a byte count. A `FormatError` names an identifier by what it belongs to:
    the container, the volume in a slot, or that volume's root snapshot.

  A volume macOS encrypted and has since decrypted reads like any other. What it refuses, each
  by name: an encrypted volume or one whose encryption is being changed, a sealed volume, a volume with a revert pending, a Fusion container, and an incompatible
  feature it does not read. A compressed file of a type this build does not decode is refused
  naming the type.
- **`ImageSource`: a tree this crate reads, as a `Source`.** It walks any family's reader
  and gives each entry as the `SourceEntry` that writes it again, so one image's tree formats
  another family's image. A regular file's content is an `ImageFile`, read from the image when
  a format places it, so a source holds its entries' records and none of their bytes. A second
  name for a node is a hard link to the first, and each property the reader filled from a
  `Synthesis` is a record of `ImageSource::fidelity`. `FileContent::Image` and
  `exfat::Piece::Image` carry such a file.
- **`SourceEntry::darwin`: what a Darwin filesystem records of an entry.** A `Darwin` holds
  the entry's BSD flags and, for a compressed file, its stored form as a `CompressedFile`.
  `FsTree::darwin` reads it back from an image, `ImageSource` carries it, and APFS writes it.
  Every other family names the flags as `Property::BsdFlags`, which a FAT or exFAT volume
  writes without under `accepted_loss` and an ext or btrfs volume refuses as
  `ModelError::BsdFlagsNotHeld`; clearing the entry's `darwin` writes the tree without them.
  A compressed form is how a file is stored, and every family writes the file's content.
  `FsTree::bsd_flags` reads the flags alone. An extraction carries none: `ArchiveSink`
  records each entry's as `Direction::Dropped` in its report, and `DirectorySink` refuses them
  as `HostError::FlagsNotHeld` or, under `skip_unsupported`, records them the same way.
  `extract --stat` shows them, and `--to-tar` and `--to-dir` count them as `Not kept:`.
- **`Metadata::btime`: a birth time, on every family.** A source states when an entry was
  created with `Metadata::with_birth_time`, and every family writes it: ext as `crtime`, FAT
  and exFAT in the creation field to ten milliseconds, btrfs as `otime`, APFS as the inode's
  creation time. Where a source states none, each writes the modification time there, and APFS
  the format's instant where the modification time is before 1970 or after it. Every
  family's `FsTree::stat` reports the one its format records, so `ImageSource` carries birth
  times from one image to another. A birth time an ext inode of 128 bytes has no field for is
  `ModelError::BirthTimeNotHeld`, one before 1970 on APFS is
  `ModelError::BirthTimeBeforeEpoch`, and one outside FAT's or exFAT's range names
  `TimeField::Birth`. `ext::Reader::metadata`, `btrfs::Node::metadata` and
  `apfs::Node::metadata` give a node's metadata without its attributes. `ferrosys extract
  --stat` reports the birth time `stat` reports.
- **`LayeredSource::remove`: a path taken out of a composed source.** The path goes with
  everything beneath it, and a later layer may place it again. A path nothing composed holds
  is `RemovalError::NotHeld`, so a misspelled removal is an error rather than a step that did
  nothing, and the root directory is `RemovalError::Root`.
- **The `lzvn`, `lzfse` and `lzbitmap` features**: three of the encodings a Mac keeps a
  compressed file's content in, each decoded in safe Rust with no dependency. `lzfse` carries
  `lzvn`, whose blocks a stream of it holds.
- **`apfs::ReadError::AmbiguousVolume`.** A name more than one volume of a container carries
  selects none of them, and `VolumeSelector::Name` refuses it naming the slots, as `--volume`
  does. A volume is then chosen by its slot or its identifier.
- **`apfs::Category::Source`**, under which an APFS scan holds a read its source failed apart
  from its findings, as every family's scan does.
- **`Family::Apfs`, `Filesystem::Apfs` and `FsReader::Apfs`.** `detect` and `open` name an
  APFS container, and `open` reads the volume in its first occupied slot.
- **`ferrosys inspect` and `ferrosys extract` read APFS.** `--volume` chooses a volume by name
  or by slot, and `--snapshot` one of its snapshots. Without `--volume` both read the first
  volume the tool reads, passing over a Mac's sealed system volume and saying so on the
  standard error. `ferrosys detect` prints `apfs`.
- **`ferrosys format -t apfs` writes an APFS container.** `--container-uuid` is the
  container's identifier, and each `--volume [KIND:]UUID:NAME` a volume in the next slot, the
  first holding the contents. `KIND` is `case-insensitive` or `case-sensitive`, the words
  `inspect` prints. `--block-size`, `--profile` and `--formatted-by` set the rest, and
  `--size auto` finds the smallest container that holds the contents with `--slack` left for
  any user to write, and the summary reports its writable blocks beside its free ones.
  `--label` belongs to the four families that record one name for the whole filesystem, and
  is refused for APFS. `--root-snapshot UUID:NAME` gives the first volume a root snapshot,
  and `inspect` reports the transaction a volume roots from. `--volume-from-dir SLOT:DIR`
  fills a later volume from a directory tree, `--volume-group SYSTEM:DATA` joins two volumes
  as a group and `--firmlinks FILE` gives its System volume a firmlink list; the summary
  reports the group and how many listed directories it marked, and `inspect` reports each
  volume's group.
- **`DirectorySink::skip_unsupported` and `ferrosys extract --skip-unsupported` write what
  the destination will hold.** A name longer than the destination takes leaves out its entry,
  a directory with everything under it, and names it in `ExtractReport::skipped`. An extended
  attribute the destination will not hold is not set, and is named once in
  `ExtractReport::dropped_xattrs`. Each limit is the destination's own, so an entry or an
  attribute is left out only after the destination has refused it.
- **`HostError::NameTooLong`.** A name longer than the destination takes stops an extraction
  as this, naming the entry. A format storing a name as up to 255 UTF-16 units holds names of
  as many as 765 bytes of UTF-8, and a Linux filesystem takes 255 bytes.
- **`DirectorySink` reads every node's access and modification times back once set.** A time
  the destination holds as another — before the earliest it keeps, past the latest, or finer
  than its fraction — stops an extraction as `HostError::TimeNotHeld`, naming the entry, the
  time recorded and the time held. Under `skip_unsupported` the entry keeps the time the
  destination holds and is named in `ExtractReport::times_not_held`, and `extract
  --skip-unsupported` names it as `Time not held:`.
- **`DirectorySink` reads a device node back once made.** One the host made as another device,
  from a number wider than its own, is removed and stops the extraction as
  `HostError::UnrepresentableDevice`, or under `skip_unsupported` is left out and named in
  `ExtractReport::skipped`.
- **`ArchiveError::DeviceUnrepresentable`.** A device number past what eight octal digits hold
  has no spelling in a tar header, and stops `ArchiveSink::write_tree` as this before anything
  of its member is written.
- **`ReadError::RepeatedDirectory` in every family's reader, APFS's included.** A directory
  entry naming a directory the walk already reaches — one of its own ancestors, or a second
  name for one directory — is integrity damage, which a strict read refuses.

### Changed

- **The LZO decoder ends a stream where an instruction of the 16 to 31 row carries a distance of
  16384, whatever its length field holds**, the rule the format's documentation states. An end
  spelled with a length field other than one was refused.
- **The license expression is `(MIT OR Apache-2.0) AND Unicode-3.0 AND BSD-3-Clause`.** The
  crates' own code is under MIT OR Apache-2.0. The `apfs` feature compiles the Unicode
  character tables APFS names are held to, data from the Unicode Character Database under the
  Unicode License v3, whose notice each crate carries as `LICENSE-UNICODE`. The `lzvn` and
  `lzfse` features compile decoders derived from Apple's lzfse project, under BSD-3-Clause, and
  the LZBITMAP decoder reads the layout libzbitmap decodes; each crate carries both notices as
  `THIRD-PARTY-NOTICES`. A build without those three features compiles code under MIT OR
  Apache-2.0 alone.
- **A scan holds a read its source failed apart from its findings.** None counts towards
  `worst_severity` or `has_fatal`, and a report holding one is not clean. The findings
  document carries them as `source_failures`, and `FINDINGS_SCHEMA_VERSION` is 3; every
  document `ferrosys` emits declares schema 3. A SARIF log carries each as an error-level
  notification of an invocation that did not succeed. `inspect` exits 8 when its source
  failed, whatever `--fail-on` says.
- **`Deviation` has a required method, `is_source_failure`.**
- **A FAT read holds a subdirectory's `.` and `..` to the format.** Each read holds the first
  two slots to the two names, the directory attribute, and `.` to the directory's own cluster,
  and reports a dot entry anywhere else as `fat::ReadError::BadDotEntry`. A walk and a scan
  also hold `..` to the parent they came from, as `fat::ReadError::DotEntryTarget` at
  integrity, FAT32's high half included. A strict walk refuses each.
- **A FAT read reports a name carrying a character the format reserves**, as
  `fat::ReadError::ReservedCharacter` at conformance: in a long name, the set the writer
  refuses; in a short name, that set, `+ , . ; = [ ]` and 0x7F, or a leading space.
- **A FAT read says more of what the format sets out.** A cluster past 32 KiB, a directory
  entry recording a length, and a long name padded otherwise than the format pads one are
  remarked on. A second volume label, and an entry carrying the volume-label and directory
  attributes together, are conformance findings: a label is one entry, and the root's first.
  A scan holds the information sector's free count to the clusters the table marks free, and
  a stale count is a remark. A count past the volume's clusters is a conformance finding, as
  exFAT grades an impossible fullness.
- **The FAT writer refuses a long name holding U+FFFF**, the unit the format pads a name with.
- **An exFAT read follows the generic template for a benign entry it does not interpret.** A
  benign primary heads a set: its secondaries are its own rather than strays, and its
  checksum is held to its bytes. A scan claims what a benign entry allocates, in its own set
  or in a file's, so its clusters are neither lost nor free to another stream. A volume GUID
  entry is held to the root and to having no secondaries.
- **An exFAT read reports a name carrying a character the format reserves**, as
  `exfat::ReadError::ReservedCharacter` at conformance, and a directory read whole reports
  two names its up-case table folds to one, as `exfat::ReadError::IndistinguishableNames` at
  integrity.
- **An exFAT directory whose written length is not its length is reported** as
  `exfat::ReadError::DirectoryValidLength` at conformance, and is read to its length.
- **An exFAT scan holds a chained stream's table to its length**, claiming the clusters past it
  and reporting `exfat::ReadError::ChainPastLength`.
- **A FAT directory read whole reports two names a lookup cannot tell apart**, as
  `fat::ReadError::IndistinguishableNames` at integrity: equal once case is folded, whether
  two long names, two short names, or one entry's long name and another's short name.
- **`ext::rewrite_identity_at` takes the region's length** as its fourth argument, `None`
  for the rest of the image.
- **`identity` exits 4 for a filesystem whose groups lie past the end of its image**, the
  code `inspect` gives the same image.
- **A file that loses one name in a `LayeredSource` keeps its others.** Where a hard link
  names a file whose own name a removal, or a layer replacing a directory, takes away, the
  first of its remaining names in path order holds the file whole and the rest link to that
  one. A link to a file beneath a replaced directory named nothing before.
- **The default features carry `apfs`, `lzvn`, `lzfse` and `lzbitmap`.** A default build reads
  an APFS container and a Mac's compressed files, and `detect` and `open` name a container.
- **A strict walk refuses a directory the tree reaches twice.** No ext, FAT, exFAT or btrfs
  filesystem holds one when it is sound, and a strict walk, and so an extraction that names no
  policy, stops at it as `ReadError::RepeatedDirectory`. A lenient walk passes it over and
  does not descend into it again.
- **`btrfs::Reader::read_data_to` is held to `Limits::max_file_bytes`**, as the ext, FAT and
  exFAT readers' streams are, and `extract --cat` of a btrfs file refuses past the cap before
  writing a byte.
- **`/lost+found` is left out of an extraction on an ext filesystem alone.** It is the
  directory the ext format makes for itself. On a FAT, exFAT or btrfs volume a directory of
  that name is the volume's own, and `ArchiveSink` and `DirectorySink` write it out like any
  other.
- **`ExtractReport::dropped_xattrs` names each attribute an extraction left out, once.** It
  replaces the `xattrs_dropped` flag, and `ExtractReport::more_dropped_xattrs` says when the
  list stops at `ExtractReport::MAX_DROPPED_XATTRS` names.
- **A `user` attribute on a symbolic link or a device node is left out under
  `skip_unsupported`.** No privilege lets a destination hold one, so `skip_privileged` stops
  at it as the destination's refusal. `HostError::UnsupportedAttribute` carries `why`, the
  rule the destination applied.

### Fixed

- **A btrfs entry with an attribute named by nothing, or by a name holding a NUL, was
  written.** A host and an archive take the name as a C string, so the second is another
  attribute's name to them. Both are refused as `btrfs::ModelError::XattrName`, as ext and APFS
  refuse them.
- **A tar archive named an attribute by a keyword a reader could take as another's.** An
  attribute name holding a NUL, which a reader taking the keyword as a C string ends at, and an
  empty name, are refused as `ArchiveError::XattrNameUnrepresentable`, as a name holding `=` or
  a newline is.
- **A filesystem fitted with `Slack::Share` could be up to one allocation unit short of the
  share.** The units a share asks for are rounded up, so `--slack 20%` leaves at least a fifth
  free on every family that searches for its size.
- **A strict exFAT read refused a volume carrying a vendor's benign entry set**, reading the
  secondaries behind an unrecognized benign primary as strays.
- **A vendor allocation entry's clusters were reported as lost by an exFAT scan.**
- **An exFAT directory recording less written than its length passed a strict walk**, with the
  remark a file draws for the same fields.
- **An exFAT file whose chain ran on past its length scanned clean**, and the clusters past it
  went unclaimed.
- **A FAT long name padded with no terminator was read with U+FFFF characters at its end.**
  Either value ends the name.
- **The FAT writer kept 0x7F in the short name it derived**, which `fsck.fat` refuses. It
  takes an underscore there, and the long name keeps it.
- **A FAT subdirectory whose `..` named the wrong cluster scanned clean.** Only the names of
  the dot entries were checked, and only by a scan.
- **A filesystem inside a partition was read on into the partition after it.** A reader had
  no end to hold it to but the end of the source, so a filesystem longer than its partition
  scanned clean, and its file data past the partition was read from the next one. With
  `OpenOptions::len` or `--length`, that filesystem is reported as truncated: FAT and exFAT
  refuse its boot sector, and ext and btrfs report it from a scan. `identity` refuses one
  whose groups begin past the partition, and writes nothing.
- **`inspect` exited 4, "a filesystem was read and it is bad", for a disk that failed a
  read.** An I/O failure other than the source ending was a structural finding. It is a
  source failure, and the run exits 8, as `extract` does for the same failure.
- **A FAT or exFAT scan whose source failed a read reported clusters nothing reaches.** The
  clusters behind the failed read were not reached, and were counted as lost. A scan whose
  source failed asks no question only the whole volume answers.
- **`ferrosys extract --stat` reported an ext inode of 128 bytes as created in 1970.** Such
  an inode records no creation time, and `--stat` reports none for it.
- **A FAT entry whose creation field is zero reported a creation time.** The format records a
  time not kept as a zero field, and `fat::Times::create` is `None` for one.
- **A 128-byte ext inode was written times it does not hold.** Such an inode records a
  signed 32-bit second and no fraction of one, and was held to a larger inode's range: a
  second past 2038 was written as an instant before 1970, and a fraction of a second was
  dropped. Each is refused, a second as `ModelError::TimestampOutOfRange` and a fraction as
  `ModelError::FractionNotHeld`, the format's own instant among them. `ext::ondisk::time_is_representable` takes the inode size, and
  `ext::ondisk::Inode::has_crtime` says whether an inode records a creation time.
- **A btrfs entry naming one extended attribute twice was written with both.** An inode holds
  one value under each name, and a read handed back two attributes of one name. It is refused
  as `btrfs::ModelError::XattrRepeated`, as ext refuses it.
- **A btrfs time whose fraction of a second was a second or more was written as given.** The
  format's own instant, stamped on every root, is refused as
  `btrfs::FormatError::TimeOutOfRange`, and an entry's time as
  `btrfs::ModelError::TimeOutOfRange`.
- **`FsTree::stat` on a btrfs node reported the mode with its file-type bits.** It reports the
  twelve bits `Metadata::mode` holds, as every other family does, so a btrfs entry's metadata
  writes another image unchanged.
- **A zstd extent of a few kilobytes in a btrfs image could make the reader allocate
  gigabytes, and then panic.** Zstandard bounds what one block expands to by the frame's
  window, and the reader clamps that window to the size the record declares, but the decoder
  held a block to neither: a frame of long matches expanded inside it before the declared size
  was compared. The `ruzstd` floor is 0.9.1, above every release RUSTSEC-2026-0344 covers,
  which holds each block to the window, and a block that expands past it is refused as a
  stream that does not decode.
- **An extended attribute in no namespace the host knows stopped `--to-dir` as an I/O
  error.** It stops the run as `HostError::UnsupportedAttribute`, naming the entry and the
  attribute, and `--skip-unsupported` leaves it out.
- **A name longer than the destination takes stopped `--to-dir` as an I/O error.** It stops
  the run as `HostError::NameTooLong`, naming the entry, and `--skip-unsupported` leaves it
  out.
- **An extended attribute larger than the destination holds stopped `--to-dir` as an I/O
  error.** `setxattr` answering E2BIG, ENOSPC or ERANGE stops the run as
  `HostError::UnsupportedAttribute`, and `--skip-unsupported` leaves the attribute out.
- **An owner a user namespace maps to no id stopped `--to-dir` as an I/O error.** Root in
  the namespace holds `CAP_CHOWN` and the kernel answers EINVAL. It stops the run as
  `HostError::Unprivileged`, naming the entry, and `--skip-privileged` leaves the tree owned
  by the process that wrote it.
- **A device number past seven octal digits was written into a tar header as another
  number.** The header's field keeps the low seven digits of a number set through it, so a
  Mac's twenty-four-bit minor number named another device in the archive. `ArchiveSink`
  writes such a number as eight digits filling the field, the form bsdtar writes and GNU tar
  reads.
- **`ArchiveSource` read a device number from the header past a `SCHILY.devmajor` or
  `SCHILY.devminor` record.** The record is read over the header field it shadows, as every
  other record is.
- **A file the image could not yield stopped `ArchiveSink::write_tree` as
  `ArchiveError::Io`.** It stops it as `ArchiveError::Read` with the reader's own error, and
  `extract --to-tar` exits 4 for a damaged image, as `--to-dir` and `--cat` do, where it
  exited 8.
- **`FsTree::read_bytes` on an ext directory or slow symbolic link yielded its blocks.** It
  yields nothing for a node that is not a regular file, as the trait states and every other
  family answers.
- **A btrfs lookup could answer from the block before the one that held the answer.** A node
  key above the first item of the block it leads to steered `btrfs` `find_at_or_before` past
  that block and answered with the last item of the block before. Such an answer is held to
  the item after it, through every guard a descent applies, and the wrong key is refused.
- **A btrfs range of exactly `Limits::max_walk_entries` items was refused** for the item read
  to find its end. That item is not counted.
- **`extract --cat` named a standard output that refused its bytes as the image.** A closed
  pipe or a full device read as "reading the image". It is named as the standard output.
- **The refusal of an option a family does not answer read "a exfat filesystem".** The
  family's word takes the article its sound does.

### Gates

- **The LZVN, LZFSE and LZBITMAP decoders are held to their reference implementations.**
  `ci/build-codec-reference.sh` builds Apple's lzfse project and libzbitmap, each pinned by its
  tarball's SHA-256, into one command line. The optimized test run has both sides decode about
  169,000 streams. Wherever a decoder here returns bytes, the reference returns the same bytes.

## [0.6.0] - 2026-10-05

The ext reader reads what a used filesystem holds. It replays a journal left needing
recovery, looks a name up through its directory's hash index, and reads a filesystem whose
descriptors a kernel split into meta-groups as it grew it. Every family reports a filesystem
left mounted, in one sentence. A default build carries all four families. Every writer
places a file a mebibyte at a time, and an exFAT format writes over whatever its destination
held, in ordered stages a caller doing its own I/O can apply.

A breaking release, and these are the changes a caller can see:

- The default features are `ext`, `fat`, `exfat`, `btrfs`, `zlib`, `lzo` and `zstd`. In a
  default build `detect` and `open` name FAT, exFAT and btrfs images, and `miniz_oxide` and
  `ruzstd` join the dependency graph.
- `Metadata`, `SourceEntry` and `ReadPolicy` are `#[non_exhaustive]`.
- `fat::ondisk::VolumeInfo` has a `reserved` field.
- `ext::IdentityError::ChecksumSeedPointless` carries no field.
- A scan of a filesystem left mounted reports one cosmetic finding where it reported none,
  and a FAT volume whose table records that state is cosmetic rather than a conformance
  finding.
- A FAT or exFAT lookup no longer answers to `Limits::max_walk_entries`.
- A strict read refuses more ext, exFAT and btrfs filesystems whose fields break what the
  format fixes, and an ext superblock whose inode total disagrees with its groups is refused
  under either policy. `exfat::VolumeLabel::new` refuses the characters a file name may not
  hold.

To migrate: a build that wants ext alone, as the 0.5 default was, names it, with
`default-features = false, features = ["ext"]`. A `Metadata` is built with `Metadata::new`
and its builders, and a `SourceEntry` with `SourceEntry::new` and `with_xattrs`. A `match`
over `ReadPolicy` gains a wildcard arm. A `VolumeInfo` literal names `reserved: 0`, and a
pattern on `ChecksumSeedPointless` drops its field.

### Added

- **The ext reader replays a journal that needs recovery, in memory.** A filesystem carrying
  `needs_recovery` is read as a mount presents it, under the strict policy as under the
  lenient one, and the image is not written. Recovery applies the rules e2fsprogs's recovery
  applies, and a test holds every block the reader presents to e2fsprogs's own recovery
  across the six journal tag layouts. `Reader::journal_replay` reports what was applied,
  `Reader::needs_recovery` whether the filesystem needed it, and `Reader::read_block` returns
  any block as the reader presents it.
- **Three `ext::ReadError` variants for a journal that cannot be replayed.**
  `JournalUnsupported` names what the reader does not replay: a journal on another device,
  fast commits, asynchronous commits, and the version 1 commit checksum.
  `JournalMalformed` names a log that does not describe one, and `JournalCopyChecksum` a
  copy whose checksum fails, which recovery skips. A strict open refuses all three. A lenient
  one reads what recovery can apply, and a scan reports the rest.
- **The ext reader looks a name up through its directory's hash index.** A lookup hashes the
  name with the algorithm the index records and reads the root, any interior node, and the
  leaf the hash leads to, and the leaves after it while a run of names sharing the hash
  continues. In a directory of 800 names it reads three of its two hundred blocks. A name
  whose hash lands at the end of the hash space is found whether its writer moved that
  hash, as a Linux kernel and this crate do, or left it, as e2fsprogs does. A directory
  without an index this reader follows is read whole, with the same answer. A gate holds
  the lookup to a two-level index a Linux kernel built, with a run of names sharing one
  hash across a split.
- **`ext::ReadError::IndexMisplacesName`, and a scan that reports it.** A lookup trusts the
  index as a mount does, so `ext::Reader::scan` holds every name of an indexed directory to
  the leaf its hash leads to and reports one that sits elsewhere.
- **A lenient btrfs read takes a mirrored tree block's next copy where its first fails its
  checks.** `btrfs::Reader::scan` names each block read that way, and which copy served it.
  A strict read refuses the block, as it refuses a damaged copy of the superblock. This reads
  the images 0.5.0 and 0.5.1 wrote with one damaged copy of a tree block, and says which.
- **The ext reader reads a filesystem with `meta_bg`**, under the strict policy as under the
  lenient one. Its group descriptors are found in each meta-group's own first group, after
  the superblock copy where that group carries one, and the meta-groups before
  `s_first_meta_bg` keep the contiguous table. That is the layout `mke2fs` writes from
  800 GiB at 1 KiB blocks, or wherever it is asked to, and the layout a Linux kernel
  converts a filesystem to when it grows it online past its reserved descriptor blocks. A
  gate holds every group's descriptor to what `dumpe2fs` reads over six `mke2fs` layouts
  and one filesystem a kernel converted. `ext::rewrite_identity` re-identifies one, since
  its superblock copies sit where they always do. The writer still never produces
  `meta_bg`. `ferrosys inspect` prints `First meta block group` where `dumpe2fs` does.
- **`ext::ondisk::SuperBlock::backup_bgs`**, the two groups `sparse_super2` keeps
  superblock copies in. The reader and `ext::rewrite_identity` find the copies of a
  filesystem with that feature where its superblock says they are, so a `meta_bg`
  filesystem with it reads every descriptor, and a re-identification reaches every copy
  rather than refusing the filesystem.
- **`SourceEntry::new` and `SourceEntry::with_xattrs`.** A `Source` written outside the
  crate builds its entries with them: `new` takes the path, the kind and the metadata, and
  `with_xattrs` sets the extended attributes.
- **Every family reports a filesystem a driver had mounted and did not unmount cleanly, in the
  same words.** A scan gives one cosmetic finding, "the filesystem was not cleanly unmounted,
  so its metadata may not describe its contents", and a strict read and a verdict drawn at the
  conformance line are unaffected by it. ext reports it as
  `ext::ReadError::NotCleanlyUnmounted`, whether a driver recorded it as `needs_recovery` on a
  filesystem with a journal or by clearing the clean bit of the superblock's state on one
  without, and reports a driver's record that it found errors as
  `ext::ReadError::ErrorsDetected`. `ext::Reader::state_on_disk` returns the state word as the
  last driver left it, and `ext::ondisk::STATE_CLEAN` and `STATE_ERRORS` name its two bits.
  FAT reports it as `fat::ReadError::VolumeDirty`, and a medium failure recorded in table
  entry 1 as `fat::ReadError::MediaFailure`, with `fat::Reader::volume_dirty` and
  `media_failure` beside them. exFAT and btrfs already reported it, and say it in the same
  words.
- **`fat::ondisk::VolumeInfo::reserved`**, the boot sector byte a Linux driver marks a mounted
  volume in, with `fat::ondisk::VOLUME_DIRTY` naming the bit it sets.
  `fat::ondisk::BootSectorTail::volume` and `volume_offset` give the volume information record
  and its place whichever type the tail is, and `fat::table::status_bits` the two status bits
  of table entry 1.
- **`ferrosys inspect` says how every filesystem was left.** FAT gains the `Volume state` line
  exFAT has, and btrfs a `Filesystem state` line, in the same words, with `volume_dirty`,
  `media_failure` and `log_root` in the JSON report. ext's `Filesystem state` line adds
  ` with errors` where a driver recorded errors, as `dumpe2fs` does, and its JSON report gains
  `errors` beside `clean`.
- **`ext::incompat_name`** gives the name `dumpe2fs` prints for any `incompat` bit ext4
  defines, whether or not this crate models it.
- **`ferrosys inspect` reports journal recovery.** A `Journal recovery:` line, and a
  `journal_recovery` object in the JSON report, say what was replayed. The features line names
  every `incompat` bit ext4 defines, `needs_recovery` among them, and counts only the bits it
  does not define as unknown.
- **A gate holding every tracked file to naming no other implementation's internals.**
  `ci/provenance.sh` fails on a routine, a source path, or an internal macro of another
  implementation of these formats. The structure names the formats' own documentation uses
  pass, each recorded with the page that names it.
- **`HostError::Replaced`**, for a name in a walked tree that holds something else by the
  time the walk opens it.
- **A `Vec<SourceEntry>` is a `Source`.** A caller that takes another source's entries to
  look at them, or to change some, hands the list on to a format as it stands.
- **`btrfs::ReadError::WrongGeneration`**, for a tree block written by another transaction
  than the root item or the parent's pointer that leads to it records.
- **`btrfs::Mirror::Diverged`**, for a copy of the superblock at the live generation that
  differs from the live copy outside its checksum and its own location.
- **`btrfs::TreeBlock::key_at` and `btrfs::TreeBlock::check_keys`**: an entry's key in either
  kind of block, and the ordering and placement rule every block a tree reaches is held to.
- **Five `exfat::ReadError` variants for fields the format fixes.**
  `NoFatChainWithoutAllocation` names a stream that addresses no cluster and declares its
  clusters contiguous. `SecondBitmap` names an allocation bitmap entry calling itself the
  second bitmap on a volume with one allocation table, and `BitmapReservedFlags` the
  reserved bits of that entry. `UpcaseMandatoryMapping` names an up-case table folding one
  of the first 128 characters otherwise than the format fixes, and
  `LabelForbiddenCharacter` a volume label carrying a character a name may not hold.
- **`exfat::LabelError::ForbiddenCharacter`**, **`exfat::ondisk::BITMAP_IDENTIFIER`**, and
  **`exfat::ondisk::UpcaseTable::mandatory_deviation`**, which names the first of the 128
  fixed mappings a table breaks.
- **`FileContent::read_at` and `FileRange::read_at`**: a file's contents read from an
  offset into a buffer the caller sizes, so a large file is copied without being held.
- **`exfat::FormatPlan::stages`**, a format handed back as five ordered stages of pieces for
  a caller that writes the destination itself: bytes, zeros, a range of a host file, or a
  file declared by its length alone. Every piece starts on a sector boundary, no two pieces
  of one stage share a sector, and a byte no piece covers is never read. `exfat::Stage`,
  `exfat::StageKind`, `exfat::Piece` and `exfat::Pieces` are its types.
- **`FileContent::Declared`**, a file declared by its length and a key the caller chose,
  whose bytes the caller supplies. exFAT's stages place one, and
  `exfat::FormatError::ContentsNotHeld` refuses a plan holding one in `write_to`. The ext,
  FAT and btrfs plans refuse one with `ModelError::ContentsNotHeld`, naming the path.

### Changed

- **The btrfs reader holds the tree blocks it returns to.** A volume keeps the 1 MiB of tree
  blocks it read most recently, verified, so a search passes through the top of a tree it
  has already read without reading or checksumming it again. Listing a btrfs image of
  24,000 files asks the source for about 1,900 blocks where it asked for about 78,000, and
  takes 0.05 s, about what the same tree takes as ext4. What a read returns, and how a read
  of a damaged image fails, are unchanged.
- **The directory-name hashes are stated from published and permissively licensed sources.**
  MD4's functions and constants are RFC 1320's, the TEA round is Wheeler and Needham's,
  and how each applies to a name follows ext4-view and FreeBSD's ext2fs, as the module
  documentation records. Every hash is unchanged, and a gate holds all six variants to
  e2fsprogs's `dx_hash` over generated names under a run of seeds.
- **`crc32c` folds eight bytes a step.** Every checksum an ext4 or btrfs filesystem carries
  is computed through it, and the values are unchanged. Listing a btrfs image of 24,000
  files takes about a quarter of the time it took, formatting one about half, and an image
  formatted either way is the same bytes.
- **The ext reader reads a file's adjacent blocks in one request, and holds the table blocks
  a walk returns to.** Streaming a contiguous file asks the source once per 256 KiB rather
  than once per block. A walk asks for each group descriptor and inode table block once
  rather than twice per inode, and a reader holds at most 256 KiB of them. What a read
  returns, and how a read of a damaged or truncated image fails, are unchanged.
- **The archive sink reads a member's body up to a mebibyte at a time**, the window the
  directory sink reads through, rather than in the few kilobytes `tar` copies at once.
- **`ferrosys extract --to-tar` and `--cat` gather up to a mebibyte of output before
  writing it.** Over a tree of 24,000 files, a tar stream that took about 470,000 system
  calls takes about 52,000, with byte-identical output.
- **The default build carries all four families and the three decoders**: `ext`, `fat`,
  `exfat`, `btrfs`, `zlib`, `lzo` and `zstd`. A default build reads what a Linux kernel
  mounts, a btrfs whose files are compressed with Zstandard included. The change itself
  breaks no code, but in a default build `detect` and `open` name FAT, exFAT and btrfs
  images they reported as unrecognized, and `miniz_oxide` and `ruzstd` join the dependency
  graph. A build that wants ext alone, as the 0.5 default was, names it:
  `default-features = false, features = ["ext"]`. `tar`, `dir` and `serde` stay off by
  default. The command line carries every family already, so its behaviour is unchanged.
- **`fat::ondisk::VolumeInfo` has a `reserved` field.** A `VolumeInfo` written as a literal
  names it, and a formatter writes zero there.
- **A FAT volume whose table entry 1 has its clean-shutdown or hard-error bit cleared is
  reported as the state that bit records**, `VolumeDirty` or `MediaFailure` at the cosmetic
  severity, rather than as `BadReservedEntry` at the conformance severity. `BadReservedEntry`
  is for the rest of the entry.
- **The exFAT and btrfs unclean-shutdown findings say "the filesystem" rather than "this
  volume"**, in the sentence every family uses.
- **`Metadata`, `SourceEntry` and `ReadPolicy` are `#[non_exhaustive]`.** A field either
  struct gains, or a policy the enum gains, is then an addition rather than a break. Outside
  the crate a `Metadata` is built with `Metadata::new` and its builders, a `SourceEntry` with
  `SourceEntry::new`, and a `match` over a `ReadPolicy` carries a wildcard arm. Both
  structs' fields stay public, to read and to assign.
- **A FAT or exFAT lookup reads each directory only as far as the name**, as an ext lookup
  does. It gathers nothing, so `Limits::max_walk_entries` no longer governs it and a
  directory longer than the cap still resolves every name, and an entry past the name is
  not read, so under the strict policy a malformed one there no longer refuses the lookup.
  A name matched only without regard to case reads on to the directory's end, since an
  exact match further on is the one returned. The entries are assembled by the same parser
  a listing and a scan use.
- **`ext::rewrite_identity` refuses a filesystem needing recovery**, with
  `IdentityError::NeedsRecovery`. A recovery at the next mount writes any journaled copy of
  the superblock home over the new identity.
- **`ext::IdentityError::ChecksumSeedPointless` carries no field, and is raised only for a
  filesystem without `metadata_csum`.** Asking for the checksum seed on a filesystem that
  records one already sets nothing new, and the rewrite goes ahead.
- **Every family places a file named by range a mebibyte at a time.** A writer read a
  file's whole contents before placing them, so a format from an archive or a walked tree
  held the largest file in it in memory, gigabytes for a disk image. A file costs one
  mebibyte while it is placed, whatever its size.
- **An exFAT format writes every byte a reader or a prober consults, so what the destination
  held does not matter.** A directory's clusters past its last entry, and the allocation
  bitmap past its last set bit, were left to the destination. Over an earlier volume, that
  brought the earlier volume's entries back as live files sharing clusters with the new
  ones, and left stale bits marking free clusters in use. Every byte before the cluster heap
  is zeroed, which clears another format's signature from the gap before the allocation
  table, and so are the free clusters in the volume's last mebibyte. The zeros go down
  first, invalidating any earlier boot regions, and the main boot sector last, so once the
  zeros are down an interruption leaves the whole volume or nothing a driver mounts.
  `write_to` flushes its sink between the stages.

### Fixed

- **A FAT volume a Linux kernel had mounted and did not unmount cleanly was reported as
  clean, or as a stale backup.** The Linux driver records the state in the boot sector's
  reserved byte and not in the allocation table, so a FAT12 or FAT16 volume pulled out of a
  Linux machine scanned clean. On FAT32 the driver marks only the primary boot sector, so the
  scan reported the backup as not a copy of sector 0, at the conformance severity, and
  `ferrosys inspect --fail-on conformance` failed the volume. Both report the unclean
  shutdown, and the backup is compared with that bit set aside.
- **An ext filesystem a driver had not unmounted cleanly scanned clean.** It reports the
  unclean shutdown, and the errors a driver recorded.
- **`ferrosys inspect` reported an ext filesystem whose driver had recorded errors as
  `clean`.** The state line reads the errors bit as `dumpe2fs` does.
- **A rewrite of an ext filesystem's identity cut short after its primary superblock was
  written could not be finished.** Run again with `set_checksum_seed`, the rewrite refused
  the image, because its primary already carried `metadata_csum_seed`. Its backups were
  left without the seed their checksums need. Every copy whose UUID moves takes the
  primary's recorded seed, so a second run of the same change reaches the bytes of an
  uninterrupted one, whichever of the writes reached the image.
- **`ferrosys identity` reported success before its writes were on the disk.** It
  synchronizes the image before it reports.
- **A walked tree's file could be read from outside the tree.** `DirectorySource` named
  each file by its host path, and the format opened that path when it placed the file,
  refusing a symbolic link at the last name alone. A directory above the file replaced
  with a link between the walk and the format put the file at the link's destination into
  the image. The walk lists every directory through a handle opened beneath its parent's
  and reads each name through a handle to the name itself, following no link below the
  root. A file's bytes are read from the tree root's handle one name at a time, following
  no link, and only from the file the walk recorded: a file replaced under its name after
  the walk is an error rather than either file's bytes. One descriptor, the root's, is held
  from the walk to the format. The extended attributes of a symbolic link, a device node, a
  FIFO, a socket, or a file the process cannot open are read through
  `/proc/self/fd/<n>/<name>`, as `DirectorySink` writes them.
- **Ranges sharing one descriptor could read each other's bytes.** `FileRange::read`
  moved the shared file's cursor and then read from it, and a duplicated handle moves the
  same cursor, so two ranges of one archive read at once on two threads could each return
  the other's bytes, without an error. Every read names its own offset and moves no cursor.
- **`ferrosys format` could write its image over the files it was reading.** An archive
  named by path and a walked tree are read a file at a time as each file is placed, after
  the destination is opened and truncated. A destination that was the archive itself, a
  link to it, or a file already inside the tree was emptied before it was read, and the
  image carried zeros or its own bytes in place of the source's, with the command exiting
  zero. A destination written in place that is a file the run reads is refused before it
  changes, with exit code 8, and the file is judged by device and inode rather than by
  name. `--atomic` writes a new file and renames it into place after everything is read,
  so it carries the same command out. `ferrosys extract --to-tar` refuses an archive
  written in place over the image it reads, the same way.
- **A btrfs tree block from another transaction was read as the committed one.** A root
  item and a parent's pointer each record the transaction that wrote the block they lead
  to, and the reader held neither against the block, so a block at the right address with
  a valid checksum and another transaction's header was read and scanned clean. A strict
  read refuses it. A lenient read takes a mirrored block's next copy, as it does for a copy
  whose checksum fails, and the scan names the block.
- **A btrfs node key that did not lead where it said scanned clean and hid files from a
  lookup.** A search steered by a node's keys, and nothing held those keys to the blocks
  they lead to. A walk of every block in order met every item and found nothing wrong,
  while a lookup through a misplaced key missed files the filesystem holds. Every block a
  tree reaches has its keys held against each other, a node's as well as a leaf's, and
  against its parent's: its first key is the parent's key for it, and its last is below
  the parent's key for the block after it.
- **The btrfs chunk tree's record of a chunk the bootstrap array also maps was skipped by
  its start and length alone.** A record placing the chunk's copies elsewhere was neither
  validated nor compared. It is validated as every chunk record is, and held to describe
  the bootstrap's mapping: a strict read refuses one that does not, and a lenient read keeps
  the bootstrap's mapping, which is the one that read the chunk tree, and the scan names the
  chunk.
- **A btrfs superblock copy at the live generation was taken for a copy of the live one by
  its generation alone.** A copy naming another filesystem, with its checksum recomputed,
  opened strictly and scanned clean. Every copy a transaction writes is the live record but
  for its checksum and its own location, and a copy at the live generation is held to that;
  one that differs anywhere else is `Mirror::Diverged`, refused by a strict read and named
  by a lenient scan.
- **An ext directory whose records did not frame scanned clean.** A listing refuses a
  directory at a record whose length does not fit it, and the scan stepped past the same
  record without a word, as it did past a directory block it could not read. On a
  filesystem without checksums nothing else reads a directory's records, so the verdict was
  clean for a directory the same reader could not list. The scan names the first such
  record in each directory, and a directory block it cannot read wherever no checksum pass
  reads the block already.
- **An ext superblock whose inode total disagreed with its groups opened.** The total is
  the per-group count times the group count, and reaches the root's inode. A total of zero
  hid every inode and scanned clean; a smaller one hid the inodes past it, and a larger
  one named inodes no group holds. A superblock whose total is anything else is refused at
  open, under the lenient policy as under the strict one, as the family's own library
  refuses it.
- **A FAT lookup could not resolve a name's 8.3 alias.** A listing shows the short name
  beside the long one, and a lookup matched the long name alone, so a file listed with the
  alias `LONGFILE.TXT` was not found under it, nor was a directory under its own. A lookup
  matches either name, exactly and then case-folded, an exact match ahead of a folded one
  and a long name ahead of an alias.
- **An exFAT empty file's stream flags were not judged.** `AllocationPossible` is required
  on every stream extension and `NoFatChain` describes an allocation, and the reader held a
  stream to them only where it addressed clusters. An empty stream with no flags, or with
  `NoFatChain` set, opened strictly and scanned clean. Both are judged on every stream, as
  the writer sets them.
- **An exFAT allocation bitmap entry naming the second bitmap read as the volume's one.**
  The identifier picks one of two bitmaps, and a volume with one allocation table has one.
  An entry naming the second, or setting the bits above the identifier, opened strictly and
  scanned clean; each is now its own deviation.
- **An exFAT up-case table that folded ASCII otherwise than the format fixes opened
  strictly.** A volume may fold every character but the first 128 its own way, and those
  128 fold `a` through `z` to `A` through `Z` and every other one to itself. A table with a
  checksum that held was taken whatever it said of them. A strict open refuses a table that
  breaks one, naming it. A lenient one folds through the volume's own table, as it does for
  any table, and the scan reports it.
- **The exFAT writer wrote a volume label a name could not be.** A label reserves the
  characters a file name does, and `VolumeLabel::new` refused only `U+0000`, so `A/B` made a
  volume whose label the format forbids. `VolumeLabel::new` refuses the control codes and
  the nine reserved characters, and the reader reports one in a label it reads.
- **An exFAT open held every duplicate resident entry it met.** A root directory filled
  with copies of the allocation bitmap's entry made an open hold one deviation per copy,
  whatever `Limits::max_findings` said, and a scan cloned all of them before applying its
  cap. What an open holds is bounded by `max_findings`, with reaching the bound recorded and
  carried into the scan's report, and a strict open stops at the first duplicate.

## [0.5.2] - 2026-10-04

A btrfs writer fix. The public API, the command line's options, and the minimum supported
Rust version, 1.88, are unchanged. Both crates move to `0.5.2` together.

### Fixed

- **A btrfs image could hold a tree block or file data where a superblock copy is
  written.** The copies sit at fixed device offsets, 64 MiB and, on a volume that large,
  256 GiB. A block group whose chunk covers one handed out the addresses that map there,
  and the copy, written last, replaced 4 KiB of what was allocated. Under the default
  `dup` metadata profile this takes more than about 27 MiB of tree blocks, and it damages
  one copy of one tree block. The kernel and `btrfs check` read the other copy, and this
  crate's reader refused the image. Under the `single` metadata profile the bytes replaced
  were a tree block with no other copy, or 4 KiB of a file, which a verified read of that
  file reports as a checksum failure. A block group that covers a copy leaves the 64 KiB
  stripe holding it unallocated and records that stripe as free space, as `mkfs.btrfs`
  does, and the planner counts the stripe out of the room it plans. `btrfs check
  --check-data-csum` reports the damage in an image 0.5.0 or 0.5.1 wrote, and formatting
  the tree again writes the image without it.
- **The btrfs gates read every line `btrfs check` prints, as well as its exit status.**
  The checker reports a damaged copy of a mirrored tree block, reads the other copy, and
  exits zero, which is how the image above passed them. A gate accepts the checker's
  verdict only when each line is one a clean check prints.

## [0.5.1] - 2026-10-03

A dependency release. The public API, the command line's behaviour, and the minimum
supported Rust version, 1.88, are unchanged. Both crates move to `0.5.1` together.

### Changed

- **Each dependency requirement's floor is a release the crate is built and tested
  against.** The floors are thiserror 2.0.21, tar 0.4.46, rustix 1.1.5, serde 1.0.229,
  miniz_oxide 0.9.1, and ruzstd 0.9.0. A project whose own lockfile holds an older
  release is moved up to one of these when it adds the crate. `ci/minimal-versions.sh`
  resolves every requirement to its floor and checks the crate there, so each floor stays
  one the crate compiles against.
- **The `tar` floor is above every release RUSTSEC-2026-0067 and RUSTSEC-2026-0068
  cover.** Neither advisory reaches the archive source, which frames the stream itself and
  applies a PAX `size` record unconditionally. A requirement that admits an affected
  release is still one an audit of a dependent's graph reports.
- **The `zlib` feature takes `miniz_oxide` with no features of its own.** The decoder
  writes into a caller's buffer, which needs no allocator. A build carrying `zlib`
  compiles neither the encoder nor the allocating helpers that `with-alloc` adds.

### Fixed

- **The `0.5.0` requirements admitted releases the crate does not compile against.**
  `serde = "1"` reached serde 1.0.0, which predates what the `serde` feature's derives
  emit. `tar = "0.4"` reached tar 0.4.0, which lacks `EntryType` constants the archive
  source names. A project whose lockfile already held such a release was given it. The
  floors above close this.
- **`exfat::ondisk::write_checksum_sector` panics for a sector that is not a whole number
  of four-byte words, as its documentation states.** It filled the whole words and left
  the remainder as it found it. Every sector size the format defines is a multiple of
  four, so no volume this crate writes reaches the panic.

## [0.5.0] - 2026-08-18

Two filesystem families, and one crate rearranged to hold four. ferrosys writes and reads
exFAT volumes and btrfs filesystems beside the ext and FAT families it already had, each
behind a feature of its own, and every concept the four share is answered once rather than
per family.

One home per concept. The shapes every family needs — a bounded findings accumulator, a
depth-first walk, a path resolution, a scan report, a JSON writer, a calendar, a checksum
recipe, a padded on-disk field, a flag newtype, the list of names an option accepts — are each
written once, with each family supplying only what genuinely differs. Nothing an image holds changes: the
bytes this crate writes are the bytes it wrote, and the oracle gates that pin them are
unchanged.

The same move reaches the layer below: what a path is made of and which of its components a
directory can hold are one rule each rather than three; the arithmetic that turns a block or
a sector number into a byte offset is checked in one place rather than five; reading exactly
`len` bytes at an offset is one function; a deviation's projection into a `Finding` is one
function each family passes its own coordinates to; and the conversion that records an i/o
failure is written by a macro rather than transcribed per error type. Two of those closed
real gaps rather than only duplication — see **Fixed**.

Two behaviours the shared shapes settle. A FAT scan run with `Limits::max_findings` set to
zero reported a clean volume, because reaching the cap without meeting a deviation was not
recorded as having stopped; it reports a truncated one, as an ext scan does — an absence of
findings from a scan that never looked is not a verdict. And an ext scan bounds what it holds
by the cap it will report under, rather than collecting past it and trimming at the end.

To migrate: `ext::ScanReport` and `fat::ScanReport` are now aliases for `ScanReport<A>` at
the crate root, with the same methods and the same behaviour; `ext::Profile::name` and
`ext::HashVersion::name` become `as_str`, as every other named choice already spelled it; and
`ext::OpenOptions` and `fat::OpenOptions` hold the crate's `OpenOptions` in a `common` field
in place of their `base`, `policy`, and `limits` fields — `OpenOptions::new().base(..)` and
the other two builders are unchanged, so only a caller that read or wrote those fields
directly is affected. `ext::ondisk::InodeFlags` and `fat::ondisk::Attributes` no longer expose
their inner word as a public tuple field; `bits()` reads it and `from_bits()` wraps one, as
the feature words always did.

### Added

- **The `btrfs` feature**, and with it the btrfs family: the default root filesystem on Fedora
  and openSUSE, the storage layer under a large share of network storage appliances, and the
  format image-based Linux tooling increasingly assumes. Off by default like `fat` and `exfat`,
  with no dependencies of its own. It reads one in full and writes one from a source tree,
  subvolumes included.

  btrfs is a different shape of format from the other three, and the module's shape follows.
  The others address storage directly — a block number or a cluster number is arithmetic away
  from a byte offset. **Every address in a btrfs is logical**, and a chunk tree maps that space
  onto the device, so a tree root, a child pointer, and a file's extents are all addresses in a
  space that exists only because something translates it. That leaves a bootstrap problem the
  format solves in the superblock, and `ChunkMap` is what comes out of solving it.

  - **`btrfs::Volume`** opens a filesystem over any `Read + Seek` source: it reads every
    superblock copy the device holds, chooses the one at the highest generation, refuses what
    it cannot read by a name saying what it would take, loads the bootstrap chunk array,
    and reads the chunk tree through it — after which the map covers the whole address space.
    `superblock`, `chunk_map`, `mirrors`, `tree_roots`, and `read_block` are what it offers.
  - **`btrfs::Tree`** is one tree, searched by the key tuple or iterated in key order.
    `for_each_item`, `for_each_item_from`, `for_each_block`, `find_first`, `find_exact`, and
    `count_items`; every block is fetched through the one chunk map and its checksum verified
    before a caller sees it.
  - **`btrfs::ondisk`** is the byte-exact layer: the 17-byte key and the item type that says
    what a record is, a tree block's header and the two things one may hold, the superblock
    and its three feature words, a chunk and its stripes, a device item, a root item, and the
    checksum recipe that covers a superblock and a tree block alike — the format gives them the
    same first field, so it is one recipe.
  - **`btrfs::Mirror`** says what was found at each of the three superblock locations, and it
    has more states than "there" and "not there". A copy records its own location, and that
    field is inside what its checksum covers — so a copy written somewhere other than where it
    belongs verifies perfectly and says the wrong thing about itself, which is what an image
    carved out of a disk at the wrong offset looks like. `Misplaced` is that, and it is a
    different thing from `Damaged`. Under `ReadPolicy::Strict` a copy the device has room for
    that is not the live one is a refusal; under `ReadPolicy::Lenient` the volume opens through
    the surviving copy and every state is reported.

  What it refuses to read at all, each by name rather than by an unexpected value: an
  `incompat` feature bit outside `btrfs::SUPPORTED_INCOMPAT`, a checksum algorithm this crate
  does not compute, a filesystem spanning more than one device, and a chunk whose copies are
  pieces rather than whole. Each of those is a filesystem that is entirely well-formed and
  beyond this reader, and the message says what it would take. An unrecognized *item type* is
  the opposite contract and gets the opposite answer: it keeps its byte and has no name, since
  a reader that refused what it could not name would refuse every filesystem that has been
  used.

  A walk over an image that was crafted rather than formatted is bounded on six things: a
  count larger than the block holds, an item whose data escapes its leaf, a leaf whose data is
  not packed, a block reached twice, a child that is not exactly one level below its parent,
  and keys out of order. The third of those is the one worth naming — data moved within a leaf
  with the offsets moved to match leaves every item inside the block and every item pointing at
  bytes that are not its own, so a bound on each element is not a bound on the arrangement.

  - **`btrfs::Reader`** is the filesystem view built on that address space, and the two are
    separate entry points because the format has two layers. It reads inodes, both forms of
    name record, the directory records the format keys three ways, extended attributes, and
    file extents inline and addressed alike; `lookup` and `lookup_no_follow` resolve a path,
    following a symbolic link in the last component or not, as they do in `ext`; `walk`
    crosses a subvolume boundary rather than stopping at it, so what it yields is the
    filesystem and not one tree; `subvolumes` enumerates them; `verify_data` holds a file's
    bytes against the checksum tree, per file rather than per filesystem, that being a
    different order of cost from a scan.
  - **`btrfs::Reader::scan`** walks every tree and reports rather than stopping. Two of its
    findings are this family's alone: a filesystem still pointing at a log tree, whose message
    says the committed trees are stale rather than naming the field; and an item type this
    reader has no opinion about, counted and named one finding per type rather than one per
    record.
  - **`btrfs::plan_layout`** decides, as a pure function, where every chunk of a btrfs of a
    given shape sits — every chunk in ascending logical order with the device offset of each
    copy, which superblock locations the device has room for, and a bound on the metadata the
    filesystem may spend. `minimum_volume_bytes` answers whether a device can hold one at all.
    A layout carries the reader's own `MappedChunk`, so a plan is a map the reader would have
    built. It refuses a sector or node size the format does not define, a volume too small for
    the profiles asked of it, content too large for the volume, a feature this crate does not
    write, and — unlike the format's own tooling, which drops it and exits zero — a feature
    whose prerequisites were not asked for.

  - **`btrfs::format`** writes a filesystem from any `Source` and hands back the bytes;
    `btrfs::format_to` streams one into any seekable destination, touching only the blocks it
    occupies and never reading back — so a volume far larger than memory becomes a file that
    stays sparse, and an empty btrfs costs a few hundred kibibytes of writing whatever the
    volume's size. Ten trees come out of it, and one more per subvolume: the chunk, device,
    extent, root, filesystem, checksum, UUID, free-space, block-group, and data-relocation
    trees, every block checksummed, every allocated block recorded in the extent tree with the
    tree that owns it, a crc32c beside every sector of file data, and every superblock copy the
    device has room for written last.

    **A tree goes in whole.** btrfs has a field for every property a `SourceEntry` carries — an
    owner, a group, a full mode, a link count, a device number, four timestamps each to the
    nanosecond, as many names per object as a caller states, and an extended attribute as a
    record of its own — so `Image::fidelity` is empty on every build. It is the one family here
    for which that is true, and it answers rather than being absent so that a caller writing one
    build step against four families asks all four the same question.

    **Subvolumes are named by path.** `FormatOptions::subvolume` says which of the source's
    directories becomes the root of a tree of its own, and `default_subvolume` says where a
    mount that names none lands — which is the `@`/`@home` layout every distribution that
    defaults to btrfs expects. A subvolume root is still a directory; a hard link cannot span
    two of them, so a source that names one is refused rather than silently written as a copy.

    A filesystem written here is at `btrfs::GENERATION` and stops. There is no history: nothing
    is rewritten and no block is freed, so every block group is filled from its start and left
    with one run of free space, and every tree is packed full in key order rather than grown by
    insertion. An empty one carries the same trees, the same records, and the same number of
    tree blocks as the format's own tooling produces; a populated one carries the same objects,
    with the same fields, as the same tooling writes from the same directory.

    Reproducible by construction, and more so than the format's own tooling: every value a
    formatter would conventionally take from the clock or from a random source is a
    `btrfs::FormatOptions` input, and objects are numbered in sorted path order — where
    `mkfs.btrfs -r` numbers them in the order the host's `readdir` happened to return names. Two
    formats of one tree at one parameter set are the same bytes.

    **A name, and five identifiers.** `FormatOptions::label` is the name the superblock
    records, up to 255 bytes taken as they come — the field states no encoding, so what a
    caller supplies is what every reader of the image sees. Beside it are the filesystem's own
    id, the id every tree block carries where it is to differ from that, the chunk tree's, the
    device's, and the top-level subvolume's: five, where the other three families record one,
    and every one of them an input.

    `btrfs::FormatPlan` is the plan-then-write split the other three families already have —
    everything a format can fail on but I/O happens when the plan is built, so what a
    filesystem will be, and whether it can be built at all, is answerable before a destination
    is opened.

  The family is reachable without naming it: `detect` claims a btrfs, the root's `open` hands
  back its reader, and the shipping binary writes, reads, describes, and extracts one under
  `format -t btrfs`, `detect`, `inspect`, and `extract`.

- **`format -t btrfs`**, with this family's own inputs. `--fsid` is its identity, and the four
  other identifiers a btrfs records — `--metadata-uuid`, `--chunk-tree-uuid`, `--device-uuid`,
  `--subvolume-uuid` — are each their own option, because a filesystem whose bytes you can
  reproduce is one that states all of them and a value this tool invented would be one you
  could not state. `--label` is the name, `--sector-size`, `--node-size`,
  `--metadata-profile`, and `--data-profile` are the geometry, and `--subvol [ro:]UUID:PATH`
  with `--default-subvol PATH` is the `@`/`@home` layout a distribution root needs — repeatable,
  keyed by path, and refused by name when two of them share an identifier. `--size auto` is
  refused for this family, the search behind it being one this family does not have.

- **The `exfat` feature**, and with it the exFAT family: the interchange format for large
  removable media, the one SDXC cards specify, and the one every current desktop operating
  system reads as it ships. It shares a name with FAT and no bytes — a different boot region,
  a different directory entry format, a different name encoding, and an allocation bitmap FAT
  has no concept of — so it is a family of its own behind a feature of its own, off by
  default like `fat`.

  - **`exfat::format`** writes a volume from a `Source` and hands back the bytes;
    **`exfat::format_to`** writes the same bytes to any seekable destination without ever
    holding them all, so a volume far larger than memory can be created into a file that stays
    sparse. `TreeBuilder::new()` places nothing, which is what an empty volume is. Both boot
    regions go out with their own computed checksum sectors, the allocation table gets the two
    entries the format reserves and a chain for each resident, and the cluster heap gets the
    allocation bitmap, the up-case table, and every directory and file. `Image`,
    `FormatOptions`, `VolumeLabel`, `LabelError`, `ModelError`, `NameError`, `TimeField`, and
    `FormatError` are its vocabulary.

    The images are byte-reproducible, and one input is the whole of what that costs:
    `FormatOptions::volume_serial`. The times an entry records come from the source that named
    it, and its creation time is derived from its modification time rather than read from a
    clock.

    A volume with no name carries a label entry with a character count of zero rather than no
    entry, and the root's second slot is a volume GUID entry with its in-use bit cleared. That
    slot is not the end of the directory: an exFAT directory ends at a zero type byte and
    nowhere else, and the two entries a driver most needs are behind it.

    Three things about a populated volume are worth stating, because each is a place exFAT
    differs from the format it shares a name with. A **name is stored whole** — up to 255
    UTF-16 code units, in the case it was given, with no second shortened name to derive; one
    the format cannot hold is a typed refusal naming the path, never a truncation. **Every
    stream is contiguous and says so**, setting `NoFatChain`, so the allocation table holds
    chains for three things only and the allocation bitmap is what records that a cluster is in
    use. And **a modification time survives to ten milliseconds**, because the creation and
    modification fields each carry a hundredths byte; the access field has none and is granular
    to two seconds. Each of the three records a zone offset, and a volume this crate writes
    says its times are UTC rather than leaving a reader to guess a locality.

    Two names one directory cannot hold are refused before a byte is written. exFAT compares
    names through the volume's own up-case table, so `README` and `readme` in one directory are
    one name to every driver that reads the volume — and the fold this crate checks is that
    same table rather than a host locale's idea of case, which would refuse pairs a driver
    tells apart and, worse, accept pairs it will not.
  - **`exfat::FormatPlan`**, a format decided but not yet performed. Everything a format can
    fail on but I/O happens when the plan is built, so a destination is never truncated for a
    build that then fails on its source — and `FormatPlan::fidelity` is where a caller reads
    what putting a tree on the volume will cost before it costs it. A hard link is written as a
    second copy of its file, and the plan is where the size that takes is a number to read
    rather than to discover.

    An exFAT volume records a name, five attribute bits, three times, and two lengths, and has
    no field for an owner, a mode, a symbolic link, a device node, or an extended attribute. A
    build that would lose one of those is **refused** until `FormatOptions::accepted_loss`
    names it, and what each then cost comes back as a `FidelityReport`. A property counts as
    lost only when the value a read hands back is not the value stated, so a root-owned
    `0644`/`0755` tree goes in and comes back out unchanged — read-only is the one permission
    bit the format carries, and a `0444` file survives too.
  - **`exfat::MAX_DIRECTORY_BYTES`** and **`MAX_DIRECTORY_ENTRIES`**, the one capacity limit
    exFAT puts on the shape of a tree. Every directory has it, the root included: unlike its
    FAT counterpart, exFAT's root is an ordinary cluster chain rather than a fixed region. A
    file has no limit of its own — the length field is 64 bits wide, so what bounds a file is
    the volume.
  - **`exfat::ondisk::RECOMMENDED_UPCASE_TABLE`**, the case-folding mapping the format
    recommends, with `write_upcase_table` to lay it down and `RECOMMENDED_UPCASE_CHECKSUM` to
    recognize it by. The checksum is a value written down rather than derived from the table:
    a table checked against arithmetic over its own bytes checks out however badly it was
    transcribed.
  - **`exfat::plan_layout`** derives every field the format records from a volume size, a
    sector size, and an allocation unit: where the allocation table begins and how long it
    is, where the cluster heap begins and how many clusters it holds, and which of those the
    allocation bitmap, the up-case table, and the root directory occupy. Pure, so a caller
    can ask what a volume would look like without writing one. `PlanRequest`, `ClusterSize`,
    `BoundaryAlign`, `ExfatLayout` and `GeometryError` are its vocabulary.
  - **`exfat::ondisk`** holds the byte-exact structures — `MainBootSector`, the sector-sized
    members of a boot region, `DirEntry` and its `EntryType`, the three entries a format writes
    into a root directory (`VolumeLabelEntry`, `AllocationBitmapEntry`, `UpcaseTableEntry`) and
    the three a file's set is made of (`FileEntry`, `StreamExtensionEntry`, `FileNameEntry`)
    with their `FileAttributes` — the values an allocation table entry takes, and the format's
    four checksums as pure functions: `boot_checksum`, `upcase_checksum`, `entry_set_checksum`,
    and `name_hash`. `BOOT_CHECKSUM_SKIPS` names the two fields a mounted driver rewrites in
    place, which the boot region's checksum steps over rather than sums. `pack_timestamp`,
    `unpack_timestamp`, and `utc_offset_minutes` are how an instant reaches an entry: the two
    packed words in one 32-bit field, and the zone offset beside them.
  - **`exfat::ondisk::UpcaseTable`**, the case folding a volume's up-case table defines,
    decoded from the run-compressed form the heap stores it in. It is a value built from a
    table rather than a function, because every comparison exFAT makes goes through the table
    *the volume carries* — a writer builds it from what it is about to lay down, and a reader
    will build it from what it found.
  - **`Filesystem::ExFat`**, which `detect` answers for such a volume. It carries nothing,
    because the family has nothing to sub-classify. The claim is the format's magic *and* the
    53 bytes it requires to be zero: that magic shares an offset with a FAT boot sector's
    arbitrary OEM text, so a FAT volume can spell it exactly, and claiming that volume would
    mean FAT is never tried.
  - **`exfat::Reader`** reads any conformant exFAT volume, whatever wrote it, and
    **`FsReader::ExFat`** is what `open` hands back for one. Opening parses both boot regions
    and verifies each against its own checksum, compares the backup to the main one by field
    rather than by byte — the two a mounted driver rewrites are excluded, so a volume that has
    been written to is not reported as one whose backup drifted — and reads the allocation
    bitmap and the up-case table out of the root directory, which is where the format records
    them and nowhere else. A volume describing neither is refused by name rather than answered
    with an empty tree.

    Both of the format's run shapes are followed and reach one answer: a stream declaring
    `NoFatChain` is read as consecutive clusters *without consulting the allocation table*,
    which is what the flag means, and one that does not is followed through the table. Every
    entry set's checksum and every name's hash are recomputed. A wrong hash is the failure a
    reader is uniquely placed to name — it costs no data and makes the file invisible to every
    driver that trusts the field, and the set's own checksum is satisfied by a hash and a name
    that disagree.

    **Names are compared through the table the volume carries.** It is read out of the cluster
    heap at open, verified against the checksum its describing entry advertises, and its run
    compression decoded; every lookup and every hash check goes through it. A reader folding
    through a copy of its own would resolve names a driver does not and miss names a driver
    finds. Every name it hands back is one a directory can hold: `.`, `..`, an empty name, a
    separator, or a NUL is a refusal rather than an entry.

    Two states a driver leaves behind are reported and are not faults, so a strict read of a
    card somebody pulled out of a reader still succeeds: a volume that was not cleanly
    unmounted, and a stream whose written length trails its allocated one. Reads yield zeros
    between the two lengths, as every driver does — that region is allocated and nothing wrote
    it, so what is on the medium there is whatever it last held. A volume recording two
    allocation tables is the transaction-safe variant and is refused by name under either
    policy; which of the two is live is a flag rather than a convention.

    `Reader::scan` reports every deviation rather than stopping at the first, and holds every
    cluster the tree occupies against the allocation bitmap in both directions — including the
    disagreement no checker reaches, since `fsck.exfat` objects only about a cluster a file
    *chains through* and a contiguous stream chains through nothing. `Node`, `Storage`,
    `Times`, `Entry`, `WalkEntry`, `ReadError`, `Anomaly`, `Category`, `Location` and
    `ScanReport` are its vocabulary, and `FsTree` is what an extraction drains it through
    without naming the family. It takes the crate's own `OpenOptions` and mints none of its
    own: this family has no knob beyond where a volume begins, how strictly it is read, and
    what one read may allocate.
- **`ferrosys format -t exfat`, and the command line's third family throughout.** The binary
  carries every family the library has, so `detect` names an exFAT volume, `inspect` describes
  one through the same envelope the other two get, and `extract` reads one back — over volumes
  this tool wrote and over volumes it did not.

  - **`--volume-serial HEX`** is this family's identity, taken as eight hex digits bare or
    dashed. A third option rather than a reuse of `--volume-id`: it is a different field of a
    different format, and the two being the same width is a coincidence of the lineage.
  - **`--label`** goes through this family's own rules — up to eleven UTF-16 code units, which
    is eleven characters rather than eleven bytes outside ASCII, and text rather than bytes,
    since the format stores code units and there is no encoding to guess for bytes that are
    not text.
  - **`--accept-loss`, `--assume-owner` and `--assume-modes` reach two families now.** exFAT
    and FAT record a name, a few attribute bits and some times and have nowhere to put
    anything else, so they lose the same six properties for the same reason; an option about
    that belongs to the pair rather than to either, and the refusal for a family outside it
    names both. What differs is time: exFAT keeps a creation and a modification time to ten
    milliseconds and each of its three times with a UTC offset, so a host tree loses far less
    precision than it does on FAT — and still loses some, because its access time is
    two-second granular.
  - **`--size auto` is refused for this family, by name, while the command line is read.** The
    search plans candidate sizes and places the contents into each until the smallest one that
    holds them is found, and that search is a family's own; this one has none. The refusal
    happens before a source is opened, so nothing is walked to say so.
  - **`inspect` reports four fields no boot sector holds** — where the allocation bitmap and
    the up-case table begin and how long each is, which the format records only as directory
    entries — and the two flags a mounted driver writes. A volume that was not cleanly
    unmounted is reported and is not a fault.
- **`ScanReport<A>`** at the crate root, with `Deviation` — the two things everything above a
  family needs of a typed deviation, its severity and its projection into a `Finding`. Each
  family's `ScanReport` is this over its own anomaly, so the report, its cap, what truncation
  means, and the `to_report` projection are one implementation.
- **`ferrosys::json`**, the JSON writer every document this crate emits is built through:
  `Object`, `Array`, and the value kinds a report carries. Public for a caller wrapping a
  findings report in a document of its own — and so that comma placement, key quoting, and
  string escaping are decided in one place for both documents rather than two.
- **`hex`**, the rendering that loses nothing, beside `printable` and `push_json_string`. It
  is what a document puts beside a name it could not render, and what a value that is an
  identifier rather than text — a UUID, a hash seed — is written as.
- **`Civil`** and **`Timestamp::civil`**: the civil date and time of day an instant reads as,
  computed arithmetically in the proleptic Gregorian calendar and always UTC. It is the
  calendar the FAT writer encodes a date with, so what a tool prints and what an image stores
  are read off the same arithmetic. `Civil::to_secs` is the inverse, and `Display` renders
  `YYYY-MM-DDTHH:MM:SSZ`.
- **`NamedChoice`**, and `NAMES` / `as_str` / `from_name` on every closed set of names a
  caller names: `Severity`, `ext::Profile`, `ext::HashVersion`, `ext::HashSignedness`,
  `ext::ErrorBehavior`, and `fat::FatType`. One table serves both directions, so a name a
  report prints is a name whatever accepts one takes, and a message offering the choice
  offers exactly the words it accepts.
- **`ext::ondisk::unpadded` and `fat::ondisk::unpadded`**, each stating where its format's
  padding of a fixed-width text field stops — NULs for ext's `s_volume_name`, trailing spaces
  for every FAT name field.
- **`ext::ondisk::superblock_checksum`**, the one statement of the superblock's crc32c: over
  the record up to its own field, seeded from `!0` rather than through the checksum seam. The
  writer stamping a copy, the reader verifying one, and a re-identification recomputing one
  all call it.
- **`ext::ondisk::SuperBlock::{MAGIC,FEATURE_INCOMPAT,UUID,VOLUME_NAME,CHECKSUM_SEED,CHECKSUM}_OFFSET`**,
  the offsets something outside the on-disk layer addresses by number.
- **`ext::Location::or`, `at_inode`, and `at_group`**, so stamping a walk's coordinates onto a
  deviation keeps the more specific of the two — the merge FAT's `Location` already had.
- **`is_empty`, `without`, `from_bits`, and `BitOrAssign`** on `ext::ondisk::InodeFlags` and
  `fat::ondisk::Attributes`. Every flag newtype in the crate now carries the same set
  operations; three of them were each missing a different part of it.
- **`FsTree::family` and `FsTree::max_file_bytes`**, which is what lets `check_file_size` be
  one default body rather than an identical one per family.
- **`From<std::io::Error> for DetectError`**, which the family readers' `ReadError` already
  carried. Detection's own i/o failures were reached through a private constructor, so a
  caller composing detection into a function of its own could not use `?` where the two
  readers allowed it.
- **`btrfs::Reader::lookup_no_follow`**, and `lookup` now resolves symbolic links — see
  **Fixed**, since the reader could not read a distribution's root filesystem without it.
  The pair means the same thing here as on the ext side: `lookup` expands a link in the last
  component and `lookup_no_follow` stops at it, and both expand the ones before it.
- **`btrfs::MAX_SYMLINK_HOPS`**, the number of links a path resolution follows before calling
  it a loop, matching `ext::MAX_SYMLINK_HOPS` because it is the same number: a root filesystem
  is laid out the same way whichever format holds it.
- **`btrfs::tree_name`**, the name a tree is reported under — the format's own where it has
  one, and its id where the tree is a subvolume. It is what a finding about a tree already
  named it, and now what anything listing them can use, so a report and a finding about one
  filesystem cannot end up with two vocabularies.
- **`btrfs::ReadError::SymlinkLoop`**, for a chain of links that does not end.
- **`btrfs::ReadError::BadCompressedExtent`**, for a file whose bytes are compressed with an
  algorithm this build decodes and are not a well-formed stream of it. Apart from
  `UnsupportedCompression`, because the two say opposite things about the filesystem: that one
  is a filesystem that is entirely sound and beyond this build, and this one is a filesystem
  whose bytes do not hold what they say they hold.
- **The command line reads btrfs.** `ferrosys detect` answers `btrfs`; `ferrosys inspect`
  renders a body of that family's own — the superblock, which of the three superblock
  locations hold what, how much of the address space the chunk tree maps, every tree with its
  root and height, and the subvolumes with their ids and which one is the default; and
  `ferrosys extract` reads the contents back out in all five of its modes, crossing a
  subvolume boundary the way it crosses a directory.

- **The `zlib`, `lzo` and `zstd` features**, and with them a file whose bytes a filesystem
  stored compressed. Every distribution defaulting to btrfs compresses at least part of its
  tree, so this is the difference between reading a root filesystem and reading most of one.
  Each is off by default and each is named for the algorithm rather than for a family, an
  encoding being a property of a run of bytes and not of the format around it.

  What a build carries decides two different things, and the difference is the format's:

  - **A file** stored with an algorithm this build cannot decode is refused by name, and every
    other file on the filesystem reads.
  - **A filesystem** advertising LZO or Zstandard in its `incompat` word cannot be opened at
    all without that decoder, because that word is the format saying in advance that a reader
    without it will misread what follows. DEFLATE sets no such bit, so a filesystem using it
    opens either way.

  Verification takes none of them: the checksums a filesystem records cover the bytes it
  stored, so `btrfs::Reader::verify_data` checks a compressed extent without expanding it.

  `lzo` takes no dependency — the decoder is in this crate, in safe Rust, as `crc32c` and the
  directory hashes are — and the other two take `miniz_oxide` and `ruzstd`, which decode and
  are reached by nothing else. A record's declared expansion is a number the image supplied and
  it sizes a buffer, so it is held to what the format compresses in before a byte is allocated
  for it.

- **`format -O` reads btrfs's feature words**, in that family's own vocabulary — the words its
  tooling takes and `inspect` prints back. The grammar is the one ext's `-O` already had: a
  bare word sets a feature, `^` clears one, `none` starts from nothing, and a list applies left
  to right. The vocabularies are disjoint, so a word belonging to the other family is refused
  by name rather than quietly ignored. The case it exists for is `-O ^block-group-tree`, which
  is how to write a filesystem a kernel older than 6.1 can mount.

- **`inspect` reports a btrfs filesystem's features**, as one list across the three words the
  superblock carries and in the words `-O` takes, with the bits no feature covers reported on
  their own line whether or not there are any. A feature read off a report is one that can be
  typed straight into a format.

### Changed

- **A closed set serializes as the word this crate writes it as.** Under the `serde`
  feature, `Property`, `Direction`, `Category`, `Profile`, `Severity`, and `Family` emitted
  their Rust variant names — `"ChangeTime"`, `"ExFat"`, `"GroupDescriptor"` — which is a
  second vocabulary for a set the crate already spells one way everywhere else. They now
  serialize as `as_str` writes them: `"change time"`, `"exfat"`, `"group descriptor"`. A
  consumer embedding one of these in its own document reads the word this crate prints.
- **`inspect --json` carries the offset the filesystem was found at.** `detect --json`
  already did, so a caller scanning a whole-disk image and then describing what it found had
  the coordinate in one document and not the other. Additive: the field is `offset`, spelled
  as `detect` spells it, and the schema version is unchanged.
- **`format -t exfat` refuses `--time`, which it required and ignored.** An exFAT volume
  records no instant of its own anywhere — every time on it belongs to an entry and comes from
  the source that named it — so the flag is refused for this family the way every option of a
  family that was not named is, and the command line without it is complete. The other three
  families still require it (or `SOURCE_DATE_EPOCH`).
- **`identity` classifies a sound foreign volume as what it is.** Pointed at a FAT, exFAT, or
  btrfs volume it answered "a filesystem was read and it is bad" (exit 4); it now detects
  first and refuses with the verdict every verb gives a request it cannot carry out (exit 8),
  naming what the image holds in the word `detect` prints. It also takes `--offset`, as every
  other image-reading verb does, reaching a filesystem inside a whole-disk image through the
  new `ext::rewrite_identity_at`.
- **The numeric serial in FAT receipts is `volume_serial_number`.** The lineage's two families
  spelled one concept two ways in the shared head of their receipts — `volume_id` against
  `volume_serial_number` — while sharing the rendered `volume_serial` beside it. The flag
  stays `--volume-id`, naming the format's own field; the receipt names the shared concept.
- **The symlink-hop budget has one path, `ferrosys::MAX_SYMLINK_HOPS`.** Resolution is the
  crate's shared seam and its budget governs every family alike, so the constant moved to the
  crate root from the two family paths that each carried it (`ext::read::MAX_SYMLINK_HOPS`,
  `btrfs::MAX_SYMLINK_HOPS`).
- **The readers spend less to answer the same questions.** Opening an exFAT volume detects a
  cyclic root chain with a step counter rather than a whole-heap set; FAT mirror verification
  compares the tables a mebibyte at a time rather than a sector; a FAT or exFAT component
  lookup folds and scans once rather than twice; an ext component lookup streams the directory
  and stops at its name rather than materializing every entry; btrfs data verification reads
  into one reused buffer, and the btrfs writer finds a block's chunk by bisection and grants
  data space from a cursor; ext hard-link chains resolve through a memo, so a long chain costs
  its length once.

- **A feature word's names are generated once, for every family that has one.** The table that
  made ext's three words readable and writable — the flag, the word it is known by, and the
  bits no name covers — is `ferrosys`'s one shape for a flag word a caller names, and btrfs's
  three words now carry it. So `btrfs::ondisk::IncompatFlags`, `CompatRoFlags` and
  `CompatFlags` gain `names`, `from_name` and `unknown_bits`, ext's `Compat`, `Incompat` and
  `RoCompat` gain `describe`, and every one of them renders its flags by name in `Debug`.

  Which of a format's two spellings the table holds is decided by which one this crate has to
  *accept*: btrfs's own header spells its features in capitals and its tooling in lowercase
  words, and a report printing one while an option refuses it is the failure a single table
  exists to prevent. So `IncompatFlags::describe` now writes `skinny-metadata` where it wrote
  `SKINNY_METADATA`, and a refusal naming an unsupported feature names it the way `-O` would
  take it.

- **`btrfs::GeometryError::FeatureUnsupported` names the features it refuses**, beside the bits
  it already carried — the words are what a caller asked for and would have to stop asking for,
  and the bits cover the one a later release of the format defines and this one has no word for.
  The enum is no longer `Copy` as a result.

- **The DOS date and time have one home, `ferrosys::DosTimestamp`.** FAT and exFAT do not each
  define a date format — they carry the same one, inherited from the same ancestor: the same
  two packed words, the same 1980 epoch, the same two-second granularity, the same companion
  field of hundredths. So the arithmetic between an instant and those words is written once,
  and what stays in each family's own layer is where the format puts the words in an entry and
  what it keeps beside them.

  To migrate: `fat::ondisk::{DosTimestamp, encode_time, decode_time, time_is_representable,
  TIME_SECS_MIN, TIME_SECS_MAX}` are `ferrosys::DosTimestamp` and its associated
  `encode`, `decode`, `represents`, `SECS_MIN`, and `SECS_MAX`. The conversion is unchanged
  field for field, and the ext family's own `encode_time` — a different encoding entirely — is
  untouched.
- **`ext::Profile::name` and `ext::HashVersion::name` are `as_str`**, which is what the other
  ten named choices already spelled it. `Display` is unchanged on both.
- **`ext::OpenOptions` and `fat::OpenOptions` hold a `common: OpenOptions`** in place of their
  `base`, `policy`, and `limits` fields. The three builders are unchanged; `common(..)` sets
  all three at once, which is what `open_with` now hands across. A shared input added later
  reaches every family without a second edit.
- **`ext::ScanReport` and `fat::ScanReport` are type aliases** for the crate's `ScanReport`
  over each family's `Anomaly`. Every method a caller used is still there and answers the
  same.
- **`ext::ondisk::InodeFlags` and `fat::ondisk::Attributes` keep their inner word private**,
  as the ext feature words always did. `bits()` reads it; `from_bits()` wraps one.
- **A `--fail-on`, `-t`, `--hash-version`, `--hash-signedness`, or `-e` value the tool refuses
  is offered exactly the names it accepts**, read off the type's own table rather than a list
  transcribed beside the parser.
- **`ferrosys inspect --json` carries `percent_in_use_field` beside `percent_in_use`** on an
  exFAT volume. The first is the percentage or `null`; the second is the byte as it sits on
  disk. A consumer that read the number alone would take a volume nobody measured for a full
  one, and the table rendering answers the third case in words — a value between a percentage
  and "not known" is `<not a percentage: N>` rather than `200%`.
- **New vocabulary for the ranges the readers now check**, each the constant the check is
  written against rather than a literal at the site: `DosTimestamp::is_well_formed` and
  `DosTimestamp::MAX_TENTH`; `exfat::ExfatLayout::heap_bytes`;
  `exfat::ondisk::MainBootSector::{major_revision, minor_revision}`;
  `exfat::ondisk::{FILE_SYSTEM_MAJOR_REVISION, PERCENT_IN_USE_MAX, PERCENT_IN_USE_UNKNOWN}`.
  Each family's `ReadError` gains the variants naming what it found; both enums are
  `#[non_exhaustive]`, so a `match` on one already carried a wildcard arm.
- **What a read of a format storing no POSIX metadata invents has one home**,
  `Attributes::from_read_only_bit`, which both the FAT and exFAT readers' `stat` answers
  through. The two families invent the same four properties, clear the write bits on the same
  attribute, let the modification time stand for the change time neither records, and leave a
  root with no times at all — every one of those a decision, and two copies of a decision
  drift. It sits one function from the write side of the same question, which was already
  shared. Nothing a caller sees changes.

### Fixed

- **A FAT directory's long-name debris is a fatal finding under a strict read, deliberately.**
  A run of long-name entries with no short entry after it — what an LFN-unaware driver's
  delete leaves behind — is reported as `OrphanedLongName` at `Severity::Integrity` at every
  ending a run can have, including the two that dropped it silently. The library's default
  `ReadPolicy::Strict` refuses such a volume, which is the line a strict read draws: the run's
  ordinals and checksum describe an owner that is not there, so the directory's own entries
  disagree. A caller reading media that some other driver wrote opens `Lenient` — which is
  what `inspect` does, and what `extract` falls back to with a notice on the standard error.
- **A btrfs `format()` with subvolumes could abort once the root tree outgrew one leaf.** The
  root tree is shaped before its records hold real addresses and refilled after, and the
  placeholder pass emitted its records in production order where the refill sorts by key — two
  divisions of the same records into leaves, agreeing only while the tree stayed inside one.
  Both passes now run one enumeration, every key being known before any address is, so the
  shapes agree by construction; the free-space tree, whose record count can change as the last
  allocations land, is computed against the settled allocation for the same reason. Reachable
  from `format -t btrfs --subvol` at ordinary sizes.
- **The UUID tree was keyed by a placeholder rather than by the top-level subvolume's
  identifier.** The model opened the top-level subvolume under zeros for the root item to
  substitute later, and the substitution reached one of the two records that name the
  identifier — so any filesystem given a `subvolume_uuid` carried a root item with the real
  identifier and a UUID tree mapping the null one. A lookup by identifier missed, and the
  format's own tooling silently rewrites such a tree on the first writable mount. The model now
  carries the identifier from the start so every record reads one value; an all-zero identifier
  writes no entry at all, which is the format's own "none was set"; two subvolumes sharing a
  nonzero identifier are refused by the library rather than only by the command line; and
  `scan()` holds the tree and the root items to each other in both directions, the one
  disagreement neither `btrfs check` nor a tree-by-tree walk can see.
- **A whole-file read of a crafted btrfs could abort rather than fail.** `read_data` sized its
  buffer from the inode's declared length, and under the default no-cap limits a length past
  what one allocation can represent panicked instead of erroring. The declared length is now
  held to the machine's own ceiling beneath whatever cap the caller set, refused as
  `FileTooLarge` — and the fuzz target that believed it was capping its reads now applies the
  cap it builds.
- **`GrowReservation::Max` — the default — refused a band of sizes that format without it.**
  The reservation was clamped by the format's ceiling and by its share of the filesystem, and
  not by the room the block group leaves beside the superblock and the live descriptor table,
  so near the size where the descriptor run outgrows a 1 KiB-block group the headroom itself
  pushed the run over. The missing clamp is in place, the invariant sweep asserts that `Max`
  fails only where the geometry itself cannot be expressed, and the band formats.
- **Two ext superblock fields could silence a whole scan.** A `s_first_data_block` at or past
  the block count, or a zero `s_blocks_count`, made the derived group count zero — every scan
  loop ran no times and `is_clean()` answered yes for an image whose every real read fails.
  Both are refused at open, as the two per-group divisors already were, the family's own
  library refusing the same shapes.
- **A crafted hash-index block was invisible to `verify_checksums`.** A stored `limit` that
  places the checksum tail past the block made the verifier answer clean without comparing
  anything — and the fields that place the tail are inside what the checksum covers, so
  arbitrary edits to the block went unseen. An unplaceable tail is now a fault, as the kernel
  treats it, and the parser refuses a declared capacity past the block's own.
- **An orphaned long-name run was reported at one of the ways a run can end.** A run ending at
  an ordinary short entry was checked; one ending at the directory's end marker, at a deleted
  entry — the classic corruption, a short entry deleted with its long-name slots left behind —
  at the volume label, at a fresh sequence start, or at the end of the storage vanished without
  a finding. All are reported now, and a complete run longer than the format's 255-unit cap is
  a conformance finding rather than a name that reads clean and cannot be written back.
- **A hostile zstd frame header could buy a large allocation from a small image.** The frame's
  own declared window is allocated before a byte is produced, and the caller's declared-size
  cap never constrained it. The window is now clamped to the buffer the caller sized — its next
  power of two, floored at the format's minimum — so no image-supplied number buys an
  allocation, and no frame a real encoder produces is refused.
- **A tar member dense with distinct extended attributes cost quadratic time.** Each `SCHILY`
  record scanned the gathered list for its name and each `LIBARCHIVE` record scanned it again,
  so an archive built to carry millions of records amplified megabytes of input into hours.
  Both lookups go through one index now; a repeated name still keeps the later value.
- **A `Metadata.mode` carrying file-type bits wrote a corrupt inode without complaint.** The
  entry's kind supplies the type, so a raw `st_mode` passed through whole — the natural
  mistake — put a second file type on the inode, and the image wrote cleanly while `e2fsck`
  faults it and a kernel misreads it. Both mode-writing families refuse it as a typed error
  now, and a hard link stating extended attributes of its own — records no filesystem holds,
  which were counted against the format and then dropped with the fidelity report still
  answering faithful — is refused the same way.
- **An extraction to a directory could leave a short file that looks whole.** A file whose
  storage yielded fewer bytes than the recorded length was quietly truncated on the host with
  no error and no report entry; it is now a refusal naming both lengths.
- **A fit search could refuse a size that fits.** The climb doubles, so a window of workable
  sizes narrower than one doubling could be stepped over and the upward-closed refusal above it
  returned as the answer. The refusal now bounds a search of the window instead — met in
  practice by a FAT12 tree that fits only at the largest cluster sizes.
- **Smaller reader corrections.** An ext fast symlink flagged `huge_file` with an attribute
  block was misclassified against the kernel, the per-inode flag moving the block count's unit;
  a FAT sector past the volume was blamed on `BPB_TotSec32` whatever named it; a truncated FAT
  chain reported a byte count it had not measured; a self-looping chain was blamed on a second
  chain that does not exist; an exFAT reserved-table finding rendered a table slot as a heap
  cluster; a named ACL entry carrying the reserved undefined id — one the kernel refuses with
  `EINVAL` — is refused at construction; an ext file within one block of the no-`huge_file`
  ceiling could serialize a wrapped block count through its attribute block's charge; a
  caller-built `LinearDir` whose tail outgrows the block is a typed error rather than an
  underflow; and a btrfs checksum item keyed at the top of the address space no longer wraps
  the bound under the overflow-checked profiles.
- **A path holding a `..` component resolved to nothing, on every family.** The spelling asks
  two different questions and one answer was being given to both. A directory entry *named*
  `..`, read off a volume, is one no reader hands back: written into a path it would traverse
  out of its own directory, and into an archive member or a host file it would traverse out of
  the destination. A `..` *component* in a path a caller writes, or in the target of a symbolic
  link stored in the image, is ordinary — and `/usr/lib64 -> ../lib` is the shape a multiarch
  root filesystem has, so `extract --cat` on a real one met the difference. A resolution now
  keeps the directories it descended through and ascends on `..`, which answers for a format
  that stores dot entries and for one that stores none. Where the resolution started, it stays:
  a run of them at the root is the root, so every path names something inside the image.

  The ascent holds the directories rather than their numbers, which is what makes it correct
  across a btrfs subvolume boundary — an inode number means one thing in one subvolume's tree
  and something else in another, so a path that descends through a subvolume and back out
  returns to the directory it left rather than to a file that shares its number.
- **A btrfs whose two identifiers differed could not be opened, by this crate or by the format's
  own tooling.** A btrfs may carry a second identifier — the one every tree block is stamped
  with — so that the id a person sees can be changed without rewriting every block. The device
  record stamped in the superblock belongs to the metadata rather than to what a person sees,
  and both the writer and the reader held it against the visible id instead. So a filesystem
  written with a metadata id was one `btrfs check` refused to open, and one this crate's own
  reader refused too; both values are inside what the superblock's checksum covers, so nothing
  about the image looked damaged. Every filesystem whose two ids are one — which is every
  filesystem until somebody changes the visible one — was unaffected, which is why no gate had
  met it.
- **A btrfs written with subvolume identifiers that did not sort in subvolume order produced an
  unreadable UUID tree.** The tree is keyed by halves of each subvolume's own identifier, and
  its records were emitted in the order the subvolumes were numbered — so two identifiers whose
  order differed from their subvolumes' left a tree whose keys descend. Every lookup in a btrfs
  is a binary search, so such a tree answers "not found" for records that are there; `btrfs
  check` refuses it outright. Nothing in a block says which order it is in and no checksum
  covers the question. The records are sorted, and every tree this crate writes is now held to
  ascending key order by a gate rather than by each producer remembering.
- **A btrfs path could not be resolved through a symbolic link.** `btrfs::Reader::lookup`
  walked a path component by component through directory entries and stopped wherever one
  named a link — in the middle of a path as well as at the end. Every current distribution's
  root filesystem makes `/bin`, `/lib`, and `/sbin` links into `/usr`, so reading
  `/bin/sh` off a Fedora or openSUSE root found nothing at all, and neither did
  `ferrosys extract --cat` on the same path.

  `lookup` now expands every link along the way including one in the last component, and
  `lookup_no_follow` is the form that stops at the last one — the same pair of names, meaning
  the same two things, as on the ext side. A target beginning with `/` restarts at the
  top-level subvolume's root and one that does not continues from the directory holding the
  link; a resolution follows at most `MAX_SYMLINK_HOPS` links and refuses with
  `ReadError::SymlinkLoop` past that, so a cycle terminates and a chain that is merely long
  cannot be spun out by an image this crate did not write.

  The budget itself was ext's and is now the crate's, shared by both readers that resolve a
  path: a root filesystem is laid out the same way whichever format holds it, and a budget
  that differed between them would make one format's `/bin/sh` reachable and another's not.
- **`read_data_to` did not honour `Limits::max_file_bytes` on FAT or exFAT.** The cap is
  documented as "the largest file a read will hand out, and the largest one an extraction
  will write", and three of the four paths applied it — every family's `read_data`, ext's
  streaming form, and every sink. The one that did not is the one that streams, so
  `ferrosys extract --cat` bypassed the cap that governed `--to-dir` and `--to-tar` on the
  same file in the same run. Both families gained a `whole_file_len` beside ext's, and every
  whole-file form goes through it.
- **An exFAT stream's `DataLength` was bounded by nothing, and the format bounds it by the
  cluster heap.** exFAT has no holes — a stream's bytes are its allocation — so a length past
  the heap is one no volume could hold, and the bound refuses nothing conformant. Without it,
  a stream declaring eight gibibytes with a `ValidDataLength` of zero read back as eight
  gibibytes of zeros from a sixteen-mebibyte image, without a cluster being touched. The bound
  narrows the length as well as reporting it, so a lenient read is bounded too.
- **Reading an exFAT directory cost its declared length rather than its contents.** Every
  cluster the length covered was read, including the ones past the end-of-directory marker,
  so a directory of two entries declaring the rest of the heap cost a full-heap read — once
  per directory, with the count of directories bounded only by the cluster count. The
  traversal stops at the marker, which is where the directory ends and where every driver
  stops; a directory's length is held to `MAX_DIRECTORY_BYTES` besides, which is the cap the
  format states and the writer was already held to.
- **A dozen exFAT fields whose valid range the format states were accepted in silence**, each
  now refused under `ReadPolicy::Strict` and collected under `Lenient` at the severity it
  deserves: a `FileSystemRevision` whose major half is not 1 (a `shall` in the format, and now
  refused where the rest of the boot sector is judged, so the classifier and the reader answer
  together); a `FirstCluster` of zero beside a non-zero length, whose directory mirror was
  already reported; reserved `FileAttributes` bits; a stream extension with `AllocationPossible`
  clear and an allocation attached; a directory length that is not whole clusters; a
  `CharacterCount` past eleven, which was clamped in silence and turned an unnamed volume's
  eleven zero units into a label of eleven NULs — the writer refuses `U+0000` in a label, so
  the reader now reports one and answers `None`; a set carrying more name entries than its
  name needs, the mirror of which was already reported; a second allocation bitmap, up-case
  table or volume label in the root; a `PercentInUse` between 100 and 255, which is a
  different remark from a percentage that is merely stale; an extended boot sector missing the
  signature the format requires, which the region's checksum covers without judging; and a
  chain reaching the bad-cluster mark, which was caught by a range test and is now named as
  what it is.
- **A FAT file with a length and no first cluster was invisible to a scan.** FAT has no
  holes, so a length is a claim about clusters and a first cluster of zero says there are
  none — and the entry produced the same "no storage" a legitimately empty file does, so the
  scan's length-against-chain comparison had no chain to make it against. A volume `fsck.fat`
  truncates the file on scanned clean and exited zero, and the only thing that objected was a
  read of the file, three structures later. The disagreement is reported where the entry is
  parsed, as `ReadError::SizeWithoutAllocation` at `Severity::Structural`, so a strict read
  names it and a scan collects it.
- **The converse held on an exFAT volume**, and it hides better: a stream extension recording
  a first cluster and a `DataLength` of zero read back as an ordinary empty file, and its
  clusters surfaced only at the far end of a scan as space in use and reached by nothing.
  `ReadError::AllocationWithoutLength` names it where the entry is parsed, at
  `Severity::Conformance` — the volume still reads, and the space is spent. Both families now
  answer both directions of the constraint the two formats state alike.
- **A date no calendar has was reported by neither family's scan.** `DosTimestamp::decode`
  documents taking every field as it is found because "a scan is what judges it", and no scan
  did — so a creation timestamp of zero read back as a date in 1979, and a hundredths byte of
  255 moved an instant 2.55 seconds by a field whose range the format states as 0 to 199.
  `DosTimestamp::is_well_formed` is that judgment, and both readers ask it. FAT judges its
  write time always and its creation and access times where the field is not wholly zero,
  which is how the format records that an implementation did not keep them.
- **A subdirectory naming the root's first cluster was treated as the root**, so an allocation
  bitmap, up-case table or volume label entry inside it escaped `MisplacedRootEntry`. The root
  is the one directory the format records no entry for, which `Node::times` being `None`
  already said — the identity is read off the node rather than recomputed from where its bytes
  are.
- **An exFAT cluster size derived from a crafted boot sector could be one no arithmetic
  produced.** `MainBootSector::bytes_per_cluster` compared the sum of the two shifts a volume
  records against the ceiling the format sets, and both are bytes an image supplies: a cluster
  shift near the top of the range carried the sum past what a byte holds, so the comparison
  wrapped and *passed*, after which a 32-bit sector size was shifted by more places than it
  has bits. The sum is checked, and a volume whose shifts leave the format's range has no
  cluster size rather than an implausible one. Nothing a formatter writes reaches it; the
  reader's never-panic sweep does.
- **A FAT scan capped at zero findings reported a clean volume.** Reaching the findings cap
  without meeting a deviation was not recorded as having stopped, so the report read as a
  verdict about a volume nothing had looked at. It is truncated now, and `is_clean` is false —
  which is what an ext scan already answered.
- **An ext scan collected findings past its cap before trimming them.** One inode's checks
  could overshoot, and the excess was discarded at the end. Nothing about the report changes;
  what a scan holds while producing it is now bounded by the cap it will report under.
- **A FAT volume's sector offsets are computed with the checked arithmetic ext's block
  offsets always used.** Nothing reached the unchecked form — a volume whose sectors do not
  fit the bytes the source holds from its base is refused when its parameter block is read,
  which bounds every offset below `u64::MAX` — so this closes an asymmetry rather than a
  hole. It is worth closing because an address that wraps is not a read that fails but a
  successful read of whatever sits at the offset it wrapped to.
- **Two offsets in ext's group-descriptor and re-identification paths were computed with
  unchecked multiplication** while every offset beside them was checked. Both were bounded
  by fields validated elsewhere; neither says so any more, because a bound another function
  applies is not one this arithmetic should depend on.
- **An i/o failure while detecting a FAT volume is reported rather than read as "not a FAT
  volume".** A source that could not be sought to at the requested base was answered as
  though the family had declined to claim the image, which is what the module documents for
  a source *too short* to hold a boot sector and not for one that failed. A short source is
  still "not ours"; a failure is now a failure.
- **Fourteen more places read a field out of a buffer, or split a path, by hand.** An ACL
  entry, an extended attribute's ACL record, a FAT12 entry straddling a sector, a FAT32
  information sector's trailer, the journal's block-map backup, the host path an extraction
  reports, and the key a FAT model files an entry under each did their own version of
  something the crate states once. None was wrong; each was a second place for the rule to
  change. They are the first output of the two consistency gates described below, which is
  what those gates are for.
- **The pages that introduce this crate named fewer families than the crate carries.** The
  library's registry front page did not mention exFAT anywhere and miscounted its own
  features; the workspace front page opened with a count several lines above a highlight
  that stopped short of it, and claimed every command takes any family when `identity`
  rewrites ext identity alone; and the command-line crate's page still described an ext-only
  tool, down to an exit code documented as "not an ext filesystem at all". Every page names
  every family now, and `ci/family-coverage.sh` holds them there — over the guide's front
  matter and every one of its design pages as well as the front pages.
- **The guide's design chapters stated crate-wide claims in one family's vocabulary.**
  Determinism listed "the two such values" where ext alone has three, and named none of the
  other families' inputs; it now states them per family — the UUID, the directory-hash seed
  and the timestamps for ext, the volume serial and the timestamps for FAT, the volume
  serial alone for exFAT, an empty volume of which records no time anywhere, and the five
  identifiers a btrfs records. The safe-by-construction and rootless chapters say what they
  mean across every family, and the resize-safe chapter says which one family it is about.

### Gates

Two gates run in CI and in `ci/preflight.sh`, against the failure that a concept solved
once gets solved again somewhere else, differently — which passes every test on the day it
is written and drifts apart later.

- **`ci/one-home.sh`** fails when a shared primitive is spelled out a second time. Each rule
  in `ci/one-home.txt` names a concept, the module that answers it, and the spelling that
  means someone answered it again; an exception is allowlisted with the reason it is not a
  copy, and an exception that stops matching anything fails too, so a reason cannot outlive
  what it excused.
- **`ci/duplicate-bodies.sh`** fails when a function body resembles another one over the
  baseline in `ci/duplicate-bodies.txt`. It knows nothing about which concepts have been
  standardized, which is what lets it catch one nobody has named yet.

A third gate, against a different failure with the same shape: **`ci/family-coverage.sh`**
holds every page a stranger reads — the two crate front pages a registry renders, the
workspace front page, the guide's first page, and the `description` and `keywords` a registry
search matches word for word — to naming every family the crate defines. Adding a family
fails loudly in the code and silently in the prose, and it had gone silently wrong once per
family, on a different page each time. The family list is read from the crate's own `Family`
enum, so a fourth family fails the gate until every page has been told about it.

The exFAT family joins every gate a family owes, in the change that adds it: a build of it
alone in `ci/lint-features.sh` and `ci/preflight.sh`, a sixth pinned configuration in
`ci/public-api.sh`, a floor in `ci/test-floors.txt`, and the workflow step the parity check
requires. Its own tier in `crates/ferrosys/tests/exfat_oracle.rs` grew eight gates holding
this crate's arithmetic to the pinned `exfatprogs`: the planner against the baseline's boot
sector and root directory at every row of its matrix, the planner against `dump.exfat` field
by field, the boot sector this crate parses against an independent decode of the same bytes
and a re-serialization that reproduces them, the two checksums an empty volume carries
against what the baseline stored, the two it does not against a directory entry set
`fsck.exfat` accepted, and detection over every row with negative controls built by
`mkfs.fat` and `mke2fs` themselves.

The formatter's own gate is the strongest statement the family makes short of a kernel
mounting a volume: **a whole-image byte comparison against a `mkfs.exfat` baseline, at every
row of the matrix, excluding nothing.** Not the boot code, not the reserved runs, not the
padding from the up-case table's end to the end of the cluster it sits in, and not the holes.
A field-by-field comparison sees only the fields it compares, and the FAT family paid for that
twice. Beside it: `fsck.exfat` clean on every volume this crate writes, `exfatlabel` reading
back the label out of a root directory it walked itself, and a control asserting that changing
the serial moves exactly the bytes it moves in the baseline — a writer that had quietly pinned
something else to the serial would pass the byte comparison at one serial and fail there.

**A pinned btrfs tier joins them, ahead of any btrfs code.** `ci/build-btrfs-progs.sh` builds
one exact `btrfs-progs` release from a sha256-pinned source tarball with fixed configure
switches, giving `mkfs.btrfs`, `btrfs check`, `btrfs inspect-internal`, `btrfstune`,
`btrfs-image`, and the corruptor upstream builds and does not install. Nothing in the library
changes; what this buys is an oracle whose verdicts have been calibrated before anything
consults them, which is the order every family here is built in.

`crates/ferrosys/tests/btrfs_oracle.rs` is what calibrates them, in 32 gates. Five controls,
each a defect class a from-scratch writer can plausibly produce, are observed being rejected —
a superblock whose checksum no longer covers it, a tree block whose checksum no longer covers
it, a leaf whose item offsets no longer describe its items, an extent nothing accounts for,
and a file whose bytes have been altered — with the same image accepted before each damage. The
last of those is the one that makes `btrfs check --check-data-csum` a second gate rather than a
louder first one: altered file bytes are a *clean* filesystem to the metadata check, and no
other family in this project has an oracle that reads data back at all.

The rest is measurement. The pinned formatter's default feature words, block-group profiles,
sector and node sizes, and minimum volume are read out of images it wrote rather than
transcribed; every superblock field offset is read and held against the baseline's own
rendering of the same image; the three superblock locations are asserted at each threshold,
including the boundary where a volume of exactly 256 GiB carries two and one superblock more
carries three; and each tool is exercised in the role it is named for before the work that will
depend on it. The suite reports the switches it was configured with on the second line of its
version banner, so this is the first pinned tier where "pin the build, not only the source" is
a gate rather than a comment in a build script.

**And the reader is held to it, block for block.** Every tree the baseline writes is reached
through this crate and the address and entry count of every block of each is compared against
the baseline's own rendering, over a seven-row parameter set and over a populated image whose
filesystem tree is two levels deep. Four of the tier's corruptions are watched being rejected
by this reader as well as by the checker; the two that are not are findings about *content*,
which this layer does not read. One of the four found a real defect — a leaf whose data has
been moved with its offsets moved to match passed every bound the reader applied, and the
packing rule that catches it is the kernel's own.

**Each feature word this crate takes as input means the bit the baseline moves for it.** A
table of names is exactly the kind of thing that can be wrong by one bit with nothing noticing,
so it is measured rather than transcribed: for every word `mkfs.btrfs -O list-all` offers, the
tier formats an image with it, reads the two feature words back out of the superblock at
literal offsets, and requires the bit that moved to be the one this crate resolves the word to.
A word the pinned build refuses is skipped and counted rather than quietly passed, and a word
that moves no bit at all — the suite offers one — must be one no feature table here holds.

The decoders are gated at three depths, because there is no host tool that compresses and so
no ordinary way to reach them. The stream decoder written in this crate is round-tripped
against a second implementation over every length up to a kibibyte in two shapes, and swept
over arbitrary bytes for the property that it either fills the buffer it was given or refuses.
The framing around it — how many streams one extent is cut into and where each begins — is
held to a real compressed extent taken off a filesystem a Linux kernel wrote. And the whole
path is certified end to end against a kernel mount: a kernel mounts a filesystem with
`compress-force=` for each of the three algorithms, and what this crate reads back is
compared byte for byte against what went in. That tier asserts the fixture is the fixture
before it judges anything — that each file really carries extents of the algorithm it was
written under, and that one of them frames across enough sectors to meet the padding rule the
format has — because a driver free to store those files uncompressed would leave every
comparison passing with no decoder ever reached.

## [0.4.0] - 2026-08-08

A second filesystem family, and the surface that makes room for it. ferrosys formats and
reads FAT12, FAT16, and FAT32 beside ext2, ext3, and ext4, and a family is something a
build takes or leaves. Every ext image this crate writes is the same bytes it was.

The crate's surface splits in two: what is true of a filesystem whatever family it is now
lives at the crate root, and the ext family lives behind `ferrosys::ext` as one family among
others. Nothing about an ext image changes — the same bytes, the same geometry, the same
verdicts — but the paths a caller names, the shape of an emitted document, and the sinks'
signatures all move.

To migrate: `ferrosys::ext::ondisk::Timestamp` becomes `ferrosys::ext::Timestamp` (or
`ferrosys::Timestamp`, which is the same type); `Timestamp::encode`/`decode`/`EPOCH_MIN`/
`EPOCH_MAX`/`is_representable` become `ext::ondisk::encode_time`/`decode_time`/
`TIME_SECS_MIN`/`TIME_SECS_MAX`/`time_is_representable`; `Limits::max_anomalies` becomes
`Limits::max_findings`; `ScanReport::to_json`/`to_sarif`/`to_table` become
`ScanReport::to_report()` followed by the same three on the `FindingReport` it returns;
and `ArchiveSink::write_tree`/`DirectorySink::write_tree` take anything implementing
`FsTree` and report what a source filesystem could not supply.

The two ends of a tree move with it: `ferrosys::ext::ArchiveSource`, `ArchiveSink`,
`ArchiveError`, `DirectorySource`, `DirectorySink`, `ExtractReport`, and `HostError` become
`ferrosys::ArchiveSource` and the rest, reached at the root and nowhere else — a source feeds
whichever family is being written and a sink drains whichever one was opened, so neither
belongs under a family. `Acl`, `AclEntry`, `AclError`, and `AclQualifier` become
`ferrosys::Acl` and are reached flat under `ext` as well, like the rest of the vocabulary a
`SourceEntry` carries; `ext::acl::{READ, WRITE, EXEC}` become `Acl::READ`/`WRITE`/`EXEC`;
`Acl::encode`/`Acl::decode` now produce and parse the version-2 `posix_acl_xattr` form every
boundary speaks, and ext4's compact on-disk form is `ext::ondisk::encode_acl`/`decode_acl`;
and `ext::Slack` becomes `ferrosys::Slack`.

**A `system.posix_acl_*` attribute is the version-2 form everywhere this crate carries one**
— in a `SourceEntry` going in, and in the `Attributes` a read hands back. Each family
narrows it to whatever it stores and widens it again on the way out, so a caller that built
one with `Acl::encode` and a caller that read one back now see the same bytes. What ext
writes to disk is the compact form it always was, so an image built from an `ArchiveSource`
or a `DirectorySource` is byte for byte the one 0.3.1 wrote. An entry a caller assembled by
hand is where this is a fix rather than a relocation, and it is listed as one below.

`tar`, `dir`, and `serde` no longer enable `ext`. A build can now carry a family, a source,
and a sink without the default family — `--no-default-features --features fat,dir` formats a
FAT volume from a directory tree on this machine and extracts one back, with no ext code
compiled.

### Added

- **`GeometryError::DescriptorsExceedGroup`**, for a size whose descriptor table has grown
  until the run that opens every group carrying a copy no longer fits a block group. See the
  fix below.
- **`FormatError::BlockCountWithoutHugeFile`**, for an inode charged more 512-byte sectors
  than a feature set without `huge_file` records.
- **`AllocError::BitmapTooLargeInMemory`**, for a used-block bitmap whose byte count exceeds
  what a `usize` addresses. Reachable on a 32-bit target at 128 TiB; unreachable on a 64-bit
  one. `Allocator::new` is fallible for it.
- **`IdentityError::BackupPastEnd`**, for a superblock claiming groups whose backups lie past
  the end of the image.
- **`ext::ReadError::PathTooLong` and `fat::ReadError::PathTooLong`**, for a walked path
  longer than `PATH_MAX`, which is the ceiling on what a path can be used for.
- **`HostError::TooManyDeferredDirectories`**, for a tree with more directories waiting for
  their metadata than one extraction holds open at once.
- **`HostError::UnsupportedAttribute`**, for an extended attribute this host will not hold on
  a node of that kind, whatever privilege the process has — which the kernel reports with the
  errno a missing privilege uses and is not one.
- **`HostError::OutOfOrder`**, for an entry that reached an extraction before the directory
  holding it. Nothing in this crate's readers produces it; it was previously reported as
  `HostileName`, which named the wrong thing.
- **`printable` and `push_json_string`**, the two renderings that escape a name off an
  untrusted image — one for a terminal, one for a JSON document. Every message and finding
  this crate emits already goes through them; they are public for a caller whose own output
  names the same bytes, and so that the tool does not carry a second copy of the rules.
- **`FsTree::check_file_size`**, so `Limits::max_file_bytes` bounds what an extraction writes
  and not only what a whole-file read returns.
- **`ExtractReport::more_skipped` and `ExtractReport::MAX_SKIPPED`**, so the list of skipped
  paths is bounded by this crate rather than by the tree it was pointed at.
- **`FeatureSet::has_huge_file`**.
- **`ferrosys extract --strict`**, which refuses an image the reader cannot hold to its
  format rather than interpreting it best-effort.
- **`fat::ReadError::HostileName`**, at `Severity::Structural`, for a directory entry whose
  name is one no directory can hold. See the fix below.
- **`ext::ReadError::DirEntryNoSuchInode`**, at `Severity::Structural`, for a directory entry
  naming an inode number the filesystem does not have. See the fix below.
- **`ext::ReadError::HostileName`**, at `Severity::Structural`, for a directory entry whose
  name is one no ext4 directory can hold — the sibling of the FAT variant of the same name,
  and of `DirEntryNoSuchInode` for the other field of the same record. See the fix below.

- **`format --size auto` and `--slack` for FAT.** The smallest volume that holds a tree,
  found the same way ext's is: a candidate is planned and the tree allocated into it, and
  what that leaves free judges the candidate — so the answer is a size that formats, with the
  sector below it proven not to. `fat::FormatPlan::fit` is the library entry point and
  `free_clusters` reports what the volume has left, which is also a new line in the summary
  and a new `free_clusters` field in the JSON receipt.
- **A family-agnostic crate root.** `Source`, `SourceEntry`, `EntryKind`, `Metadata`,
  `FileContent`, `FileRange`, `TreeBuilder`, `LayeredSource`, `Xattr`, and `Timestamp`
  describe a directory tree, which is not any one filesystem's concept, so they live at the
  root and every family consumes them unchanged. `ferrosys::ext` re-exports all of them, so
  a caller formatting an ext image still names one namespace.
- **`open` and `FsReader`** — detect an image and get the matching family's reader back,
  whole. The result is a `#[non_exhaustive]` enum of concrete readers rather than a common
  interface: the families' readers are genuinely not interchangeable, so a trait wide enough
  to be useful would be a lie about the narrowest of them. `OpenOptions`, `ReadPolicy`, and
  `Limits` say where to look, how strictly, and within what bounds.
- **`FsTree`** — the one behavioural trait the families share, and the extraction surface:
  walk the names, stat one, stream a file's bytes, resolve a link. Four operations, kept to
  what `ArchiveSink` and `DirectorySink` actually call. It is not a general filesystem
  interface and is not meant to become one — a question only one family can answer stays on
  that family's concrete reader.
- **`Finding`, `FindingReport`, `Severity`, and `Family`** — the frame every family's
  findings project into, carrying the severity, the family, that family's own word for the
  subsystem, the byte offset, and that family's own named coordinates. Rendering — JSON,
  SARIF, a table, a `--fail-on` threshold — is written once against this, so there is one
  document shape and one severity scale however many families a build carries. ext's
  `Anomaly` taxonomy stays exactly as it was and projects into it through
  `Anomaly::to_finding` and `ScanReport::to_report`.
- **`FidelityReport`, `Property`, `Direction`, and `Synthesis`** — what a format could not
  hold and what a read had to invent, both directions in one report. `ArchiveSink` and
  `DirectorySink` return one, and it is faithful for an ext image, which records every
  property a host file needs. `Synthesis` is what a read fills a missing field from, with
  conservative documented defaults — owned by root, `0644` and `0755` — because a tree
  extracted from a format with no permission bits must not land world-writable because
  nothing was named.
- **`extract --assume-owner U:G` and `--assume-modes F:D`** surface those inputs on the
  command line, and what was assumed is reported on the standard error beside what the host
  refused.
- **The FAT family**, behind the off-by-default `fat` feature: `ferrosys::fat`, a formatter
  and a reader for FAT12, FAT16, and FAT32. One implementation parameterized by the type,
  because the three are one lineage sharing a boot sector, a directory format, and a cluster
  heap, and differ only in the width of a file allocation table entry and in where the root
  directory sits.

  Which of the three a volume is follows from its cluster count and from nothing else — no
  image records it — so `plan_layout` takes what the derivation must arrive at rather than
  what to write down, and reports what it reached. Output is byte-reproducible: every value
  a formatter conventionally draws from the clock or from randomness is an input, dates
  convert in UTC, and entries are sorted by path before anything is placed, so a directory's
  order, each short name, and every cluster are functions of the tree.

  A FAT volume has no field for an owner, a permission bit, a symbolic link, a second name
  for a file, a device number, or an extended attribute, so a build that would lose one
  fails until the caller has named it in an `AcceptedLoss`. A property counts as lost when
  the value a read gets back is not the value that was stated, which is narrower than the
  format lacking a field: a root-owned tree of `0644` files and `0755` directories goes in
  and comes back unchanged, and reports itself faithful.
- **`fat::Reader`** reads any conformant FAT volume, whatever wrote it: cluster chains
  followed at all three entry widths, long names reassembled and tied to their short entry
  by checksum, and the Windows NT case flags honoured on reading though never written. Its
  `scan` is the whole-volume pass — the parameter block against itself, every copy of the
  allocation table against the first, the information sector, every directory entry, and
  every chain, including the clusters that are allocated and reached by nothing. FAT carries
  no checksums, so the table's copies disagreeing is what integrity means here. A strict read
  accepts every volume this crate's own writer produces, which is the line the severities are
  drawn against.
- **`fat::ShortNameCharset`** — how the bytes of a short name above ASCII are read. Nothing
  in a FAT volume records its code page, and the page was a property of the machine and the
  moment each name was created rather than of the volume, so it is never guessed: `Verbatim`,
  the default, hands the bytes back untouched. Five single-byte pages are built in — 437,
  850, 852, 865, and 866 — and `Custom` reaches any other. Naming one is also what makes an
  uninterpretable byte a cosmetic remark rather than a conformance deviation a strict read
  stops at.

- **The `ferrosys` binary carries every family.** The library is modular so a program that
  wants one filesystem compiles one; the binary is the deliberate exception, because someone
  running `detect` or `inspect` on an unknown image wants it identified whatever it turns out
  to be. `detect` names a FAT volume by its type, `inspect` describes one through the same
  family-tagged envelope an ext image gets, and `extract` reads one back out — as an archive,
  as a directory tree, as one file's bytes, as a listing, or as one path's metadata.
- **`format -t fat12|fat16|fat32`** writes a FAT volume, from an empty one or from a tar
  archive or directory tree. It takes this family's own identity, `--volume-id`, as eight hex
  digits in the bare form or the dashed one every tool prints; a 32-bit serial is a separate
  option rather than four bytes cut from a UUID, because a value silently narrowed is a value
  the caller did not choose. `--label` goes through the FAT rules — eleven upper-cased bytes —
  and a label the field cannot hold is refused rather than truncated.

  `--accept-loss` is what a FAT format has that an ext one does not: a comma-separated list
  of the properties the build may lose, or `all`. Without it a build that would drop anything
  fails and names the entry and the property. A tree walked off a host always loses two —
  `change-time`, which the format has no field for, and `time-precision`, since it records a
  write time to two seconds and an access time to the day — and loses nothing else if it is
  root-owned with `0644` files and `0755` directories, which is exactly what a read fills in.
  `--assume-owner` and `--assume-modes` set that point of comparison, so both ends of a round
  trip agree about what survived.
- **An option belonging to one family is refused for another, by name.** `--journal` on a
  FAT format and `--groups` on a FAT image are questions with no answer, and a run handed a
  result silently missing what it asked for would never know. `-t` is read before any of them
  is judged, so its position on the line does not matter.
- **`fat::FormatPlan::volume_bytes`** — the size the destination becomes, which is the size
  the format was asked for. It is not always the filesystem's own size: where the planner
  shortens a FAT12 filesystem out of the disputed cluster range, the sectors it gives up
  stay in the destination and lie past the filesystem's end.
- **`fat::FormatError::MediaDescriptorUndefined`** and
  **`fat::FormatError::DirectoryOverflowsItsClusters`** — see *Fixed*.
- **`fat::ondisk::FsInfo::TRAIL_OFFSET`** — where the information sector's trailing
  signature sits, so a caller checking the field names the offset once.
- **`HostError::UnstableXattrs`** — a path whose extended attributes changed faster than
  they could be read. Reading one means asking the kernel for its size and then for that
  many bytes, and a value that grew in between is asked for again; a path that keeps
  changing across every attempt is a tree being edited while it is walked. It carries the
  path, the attribute whose value would not settle or `None` when it was the list of names
  itself, and how many times the read was attempted, so a caller can tell a tree to settle
  and walk again apart from a fault it can do nothing about.

### Changed

- **`Allocator::new` returns a `Result`.** A used-block bitmap that does not fit a `usize` is
  refused rather than silently truncated to a vector that reports every block used.
- **`FsTree` gains a required method, `check_file_size`.** An implementor outside this crate
  answers it from whatever cap its own reader was given; the two here answer from
  `Limits::max_file_bytes`.
- **`ferrosys extract` caps a file's declared size whether or not it is asked to.** The
  default is sixteen times the length of the filesystem being read, which no ordinary file
  approaches. The library still defaults to no cap, which is right for a caller that knows
  what it opened; the tool is most often pointed at an image someone else produced, and the
  scenario `Limits::max_file_bytes` exists for was its out-of-the-box behaviour.
  `--max-file-bytes` names a different cap for an image holding a legitimately sparser file,
  and a run stopped by the default says on the standard error where the cap came from.

- **`inspect`'s table, JSON, and SARIF output is a family-tagged envelope.** A head that
  means the same thing whatever the image holds — family, variant, size, allocation unit,
  identifier, and the findings — then a body named for the family, which for an ext image
  is the superblock, the feature words, and the group descriptors it carried before. Every
  field an ext report carried is still there, relocated rather than lost: the profile is
  the head's `variant`, and the scan is the head's `findings`. The emitted schema version
  moves to `2` in both the tool's documents and the library's findings document, and a
  later family adds a body rather than reshaping the envelope.
- **`Timestamp` is a wall-clock instant and nothing more**, at the crate root. How an
  instant reaches the disk is the family's business, so ext4's split across the seconds and
  "extra" fields moves into `ext::ondisk` beside every other ext encoding.
- **Detection tries families in a stated order.** A family whose images carry a distinctive
  multi-byte magic at a fixed offset is classified first; one whose magic is weak enough to
  collide, or that has none, is classified only by checking a whole header for internal
  consistency, and runs after every family in the first tier.
- **`ArchiveError::Read` and `HostError::Read` carry a `TreeError`** — the shared
  classification of a read failure — rather than ext's own `ReadError`. A caller that needs
  the family's typed error opens that family's reader directly.
- **`Limits::max_anomalies` is `Limits::max_findings`**, and `ScanReport::MAX_ANOMALIES` is
  `FindingReport::MAX_FINDINGS`.
- **`detect`'s JSON names the sub-classification `variant`,** the word `inspect`'s head uses
  for the same thing. One tool answering "which family, and which of it" under two
  vocabularies is a consumer's problem for no gain.
- **`extract --list` and `--stat` report a field the family has no notion of by omitting it.**
  A FAT entry carries no `inode` and no `links`; a zero or a one there would be the tool
  answering a question the format never asked. Both documents gain a `synthesized` list —
  always present, empty or not — naming what the report filled in rather than read, in the
  same words `--accept-loss` takes. An ext entry is unchanged but for that empty list.
- **`format --json` leads with `family` and `variant`,** so a receipt says which filesystem
  was written from the same two fields whichever one was asked for. The ext receipt's
  `profile` field is the head's `variant`.
- **Every `as_str` is a `const fn`**, so the name of a severity, a category, a property, a
  direction, or a family is available in a constant. They all compute the same way — one
  match arm per variant, returning a literal — and now all say so.
- **`Limits::max_walk_entries` bounds a single read as well as a whole-tree walk.** Where a
  family gathers one structure into a list — a FAT directory's entries, or a cluster chain
  collected by `fat::Reader::chain` — the caller's cap governs that list too, so an image far
  larger than the memory reading it is bounded at each read rather than only across the tree.
  Reaching it is a `WalkTooLarge` rather than a shortened list.
- **A FAT directory is read a region at a time and never held whole.** What one
  `fat::Reader::read_dir` allocates is the entries it produces plus a single cluster,
  whatever the directory's chain does.
- **`fat::format` and `fat::format_to` produce exactly the size they were asked for.**
  Where the planner shortens the *filesystem* out of the disputed FAT12/FAT16 cluster range,
  the destination keeps the sectors it gave up and they lie past the filesystem's end, which
  is what the slack at the end of a partition looks like. The boot sector's `total_sectors`
  is what says where the filesystem stops, so no driver reads into them.
- **The guards between a FAT plan and the bytes it becomes hold in every build.** A
  directory's capacity, a table batch's placement, a file's declared length, the ascending
  order the table writer binary-searches, and every boot-sector field the format narrows
  were debug assertions and are now unconditional. Each guards a failure the finished bytes
  cannot show — a later write covers an earlier overflow, and a truncation is silent by
  construction — so checking them only in a debug build checked them nowhere a consumer runs.

### Removed

- **`ScanReport::to_json`, `to_sarif`, and `to_table`**, and `Anomaly::to_json`. Rendering
  belongs to the shared frame, where it is written once: `ScanReport::to_report()` projects
  into a `FindingReport` and the same three methods are there. `ext::read::SCAN_SCHEMA_VERSION`
  is `FINDINGS_SCHEMA_VERSION` at the root for the same reason.

### Fixed

- **A file's bytes were read through a symbolic link on arm, aarch64, m68k, powerpc and
  powerpc64.** A range named by a path is opened when the file is placed, and that open sets
  `O_NOFOLLOW` so a name a walk recorded as a regular file cannot become a link before the
  bytes are read. The flag was spelled as one number for all of Linux; those architectures
  define their own, and the number used means `O_LARGEFILE` there — a bit every open already
  implies, so the kernel accepted it, ignored it, and followed the link. Whatever the link
  pointed at reached the image as the file's contents, with no error and nothing in the
  fidelity report.
  The value is now per architecture, a target outside the families it names does not compile
  rather than guess, and a unit test opens a real link on whatever target the suite runs on.
- **The ext reader dropped a directory entry whose name no directory can hold, and said
  nothing.** A name carrying a path separator or a NUL — impossible on a kernel-checked
  filesystem, so present only by craft — was skipped where the walk built paths. The entry
  and its whole subtree vanished from a listing, an archive, and an extraction, which
  reported the files it did write and exited zero. A scan reported it, but an extraction
  does not scan, so for the one command that writes the tree somewhere the silent omission
  was the only signal. The test is now applied where bytes become a name, in `read_dir`:
  a strict read refuses with `ext::ReadError::HostileName`, a lenient one leaves the entry
  out and keeps the good ones beside it, and a scan still finds one anywhere in the image.
  The FAT reader already worked this way; the two families now answer alike.
- **Two guards on the bytes the ext writer emits were compiled out of the build a consumer
  installs.** `encode_block` checked that its entry records and values had not crossed with
  a `debug_assert!` *after* the write that would have crossed them, and `write_entry`
  recorded a stored name longer than 255 bytes by truncating it through `as u8` — a smaller
  wrong length written into an image. Both are unconditional now, and the block-size bound
  is stated before a cursor moves, in the same terms `encode_inline` has always used for
  its region.
- **The planner produced sizes whose metadata overwrote itself.** The contiguous run that
  opens every group carrying a superblock copy — the superblock, the descriptor table, and
  the reserved descriptor blocks — must fit inside one block group, because the next group
  opens with its own copy. Nothing compared the two. At 1 TiB with a 1 KiB block, the primary
  occupied blocks `[1, 8450)` and group 1's backup superblock sat at block 8193, inside it:
  `plan_layout` returned `Ok`, `format` returned `Ok`, and the image was unmountable. Refused
  now, as `mke2fs` refuses it by reaching for a layout this crate does not write.
- **Extracting a filesystem destroyed every file capability it carried, and called the
  extraction faithful.** Extended attributes were written before ownership, and changing an
  owner strips `security.capability` — the kernel raises `ATTR_KILL_PRIV` on every `chown` of
  a non-directory whether or not the ids change. So the attribute was written and then
  removed, and because `fsetxattr` had succeeded, nothing was reported. A Debian rootfs came
  out with no capabilities on any binary and a report saying nothing was lost. The order is
  now ownership, mode, attributes, times, which is the only order both this and the POSIX ACL
  rule allow. **A directory's extended attributes were never written at all**, which the same
  pass fixed.
- **The FAT reader followed the copy of the allocation table the volume says is dead.**
  `BPB_ExtFlags` bit 7 means only one table is live and bits 0-3 say which; the bits saying
  which were read and discarded. On such a volume the mirror check is also suppressed, so the
  disagreement that would have been an integrity finding was not reported — a strict open
  followed by an extraction returned the wrong tree and the wrong file bytes, and succeeded.
- **`rewrite_identity` built one entry per claimed block group before reading a byte.** The
  group count comes from two superblock fields nothing validates, and reaches `u32::MAX`: a
  1 MiB image drove 158 MiB of allocation, or 1.5 seconds of spinning, or an offset
  multiplication that overflowed. Bounded by the image's own length now, with checked
  arithmetic.
- **A tar archive with a multi-byte PAX time fraction panicked the parser.** Nine
  *characters* were taken and their length measured in *bytes*, and the subtraction happened
  before the parse that would have rejected the input. A 2,560-byte archive was enough. In a
  release build it wrapped and produced an arbitrary nanosecond value that reached the
  on-disk timestamp.
- **A superblock with a zero `s_blocks_per_group` or `s_inodes_per_group` scanned clean.**
  The first made the group count zero, so every scan loop ran no times; the second let the
  loops run and examined no inode in any of them, on a filesystem where `inode_raw` then
  answered `NoSuchInode` for every number. `is_clean()` returned true for both. `e2fsck`
  refuses both, and so does opening now.
- **A `walk` descended a root that was not a directory.** Every other descent was guarded.
  An inode 2 with a regular-file mode and a large `i_size` sent the walk to build a block map
  at the full logical size — tens of gigabytes from a small image — before there was an entry
  to read.
- **Image bytes reached the terminal unescaped.** A FAT directory may be named
  `\x1b[2J\x1b[1;1Hno findings\x1b[0m`, and `inspect` spliced finding details into stdout
  verbatim — an operator saw a forged clean report from a command that exited zero. Errors
  naming a path did the same on stderr. Every name that enters a message or a finding detail
  is now escaped where it is interpolated, which is the last point anything can tell it from
  the words around it. The rule covers both classes a terminal acts on and reaches every
  surface a name leaves by:
  - **Control characters and the bidirectional formatting characters.** The second class is
    category `Cf` rather than `Cc`, so `char::is_control` does not name it, and `U+202E`
    alone displays the rest of a line reversed — `photo\u{202e}gnp.exe` reads as
    `photo exe.png`. A JSON document escaped the first class and not the second, and its
    `<key>_hex` companion was absent for such a name, because a direction override is valid
    UTF-8 and the lossy rendering equalled the bytes.
  - **A path off the host, not only one out of an image.** A tree pointed at by
    `format --from-dir` is an unpacked tarball or a container layer, and whoever built it
    chose the names in it. `HostError` rendered those paths with `Path::display`, which does
    nothing about either class — the same forged output, through the other input surface.
  - **One implementation, not four.** The escaping rules lived in four near-duplicate
    copies, which is how the JSON writers came to be missing an arm the human renderers had.
    They are now `printable` and `push_json_string` in the library, and the tool uses those.
- **`i_blocks` and `i_file_acl` were read with their high halves joined on regardless of the
  features that define them.** Without `huge_file` the two bytes above `i_blocks_lo` are
  ext2's `l_i_frag` and `l_i_fsize`; without `64bit`, the two above `i_file_acl` are
  `i_pad1`. Read as high halves they changed what an inode *is*: a fast symlink on a foreign
  ext2 image classified as slow, and its inline target was walked as a block map.
- **A file over 2 TiB on ext2 or ext3 serialized a wrapped block count.** Without `huge_file`
  — which `validate()` refuses on a non-extent set — `i_blocks` is 32 bits and stops at two
  tebibytes, while a classic map at a 4 KiB block reaches 4.004. Accepted, and written with a
  wrapped low half beside a high half the feature words deny.
- **An empty directory-entry name was not treated as hostile, in either family.** The path
  built from one is the directory's own with a trailing separator, so two such siblings
  produced two walk entries at identical paths, and an archive rendered one as a member
  ending in `/` — which every tar reader takes for a directory, colliding with the real entry
  of that name and changing its type.
- **`Limits` did not reach the reads it was documented to bound.** `max_walk_entries` now
  governs a single ext directory where it is read, rather than after the whole listing was
  gathered — and that listing reads each of a mapping's physical blocks once, so a directory
  pointing every slot at one block no longer yields its entries a million times. A slow
  symlink's target is bounded by `PATH_MAX`, which is a structural ceiling a regular file's
  contents do not have. `max_file_bytes` bounds what an extraction *writes*, which is where
  a claimed `i_size` was being spent on disk. A walked path is bounded in both families.
  One extended-attribute region can no longer yield more value bytes than the region holds.
  A FAT directory whose chain cycles costs two steps rather than the whole volume's cluster
  count, paid once per directory. An extraction defers a bounded number of directories.
- **A window into an extent-mapped file re-walked the whole tree.** `map_window` documents
  that only the structures the window touches are read, and the extent side read every index
  entry to every leaf on every call — a tree walk per two blocks on the tar path.
- **`fit` read a too-*large* planner refusal as too-small**, so the climb stepped over every
  size that worked and reported the ceiling's failure.
- **A FAT volume could hold two files reachable by one name.** A long name's derived short
  name was checked only against other short names, so `A Long File Name.txt` took
  `ALONGFIL.TXT` and a literal `ALONGFIL.TXT` beside it was pushed to a numeric tail —
  leaving one file unreachable by its own name and the other answering to it.
- **A PAX global header's records were consumed and discarded.** An archive expressing
  ownership, times, or attributes only as archive-wide defaults converted to a filesystem
  that did not carry them, with nothing said. A default this parser would otherwise read per
  member is now refused; one it ignores per member — `git archive`'s `comment` — still opens.
- **`FormatPlan::fit` could finalize a FAT model from a probe that was not the one it
  returned.** Every probe allocates into the shared tree, and the bracket does not promise
  the last one is the winner. A probe now carries only its layout, so the model's counts and
  cluster runs can come only from a settling pass over the winning geometry.
- **Smaller refusals and reports that were wrong about themselves.** `inspect --fail-on` with
  `--quick` is refused rather than accepted inert — together they were a CI gate that looked
  armed and exited zero on a destroyed filesystem — and so is `format --dry-run --atomic`.
  `inspect --groups` is bounded rather than following a claimed group count, and says when a
  listing stopped short. One bad image extracts to the same exit code through `--to-tar` and
  `--to-dir`. `format --from-tar -` caps the one archive path that must be read whole.
  Re-identifying verifies every superblock copy's checksum rather than the primary's alone,
  so a damaged backup is refused instead of laundered into self-consistency. A FAT volume
  label is read from the live entry rather than from a deleted one or one past the end, and
  survives the `0xE5` leading-byte substitution. An unknown `BPB_FSVer` is reported. A full
  FAT32 volume records no next-free hint rather than one naming a cluster it does not have.
  `detect` answers "not ours" when the ext probe runs out of source, instead of ending
  detection for every family. A bad directory-entry reference is policy-gated exactly as a
  hostile name is, so a lenient read keeps the good entries beside it. A file's bytes are
  read at placement time without following a symbolic link swapped in behind the walk.

- **An ext image could send the reader outside itself for its own metadata.** Raw block reads
  were bounded by the length of the source, which on a filesystem occupying a partition or a
  region of a larger file is not the filesystem's boundary — and several references were
  checked against nothing else: a group descriptor's inode table and bitmaps, an extent
  tree's external nodes, and the descriptor table's own placement. A crafted image could
  point group 0's inode table at the block after its final one and supply the *root inode*
  from there, mode and mapping and inline symlink target included, while `scan` reported the
  image clean. Every block-valued reference now passes the filesystem's own bound before any
  i/o, and an inode's whole byte range is bounded rather than the block its table starts in.
  The source's length still bounds a truncated image; the two are separate checks because
  they are separate facts.
- **An extent header whose counts contradict each other was walked as a mapping.** The parse
  bounded itself by `eh_entries` and never consulted `eh_max`, so a node declaring room for
  no entries — or for more than it holds bytes for — was followed, and a scan of it reported
  no finding at all. `e2fsck` calls the same node a corrupt extent header and the kernel
  refuses to read it. The three counts must now agree with each other and with the node:
  `eh_max` holds at least one entry and no more than the node's capacity, and `eh_entries` is
  within it.
- **A directory entry naming an inode the filesystem does not have was handed back.** Nothing
  bounded an entry's inode number against `s_inodes_count`, so a listing carried an entry that
  resolves to nothing, the failure surfaced only when something later tried to resolve it, and
  a whole-image scan reported the corruption not at all. `e2fsck` reports it as an entry with
  an invalid inode number. `read_dir` now refuses such an entry where it reads it, and `scan`
  records a structural directory finding and carries on through the rest of the directory.

- **A FAT long name spelling `..` became a path component, and nothing said so.** The dot
  entries were recognized by their eleven-byte name field and the long-name run was
  reassembled afterwards, so a run spelling `.` or `..` belonged to an ordinary short entry
  and reached the name a caller receives — where `read_dir` handed it back, a walk built a
  path from it, and `ArchiveSink` emitted the traversal-shaped member `./../x`. GNU tar
  refuses a `..` member by default; many tar readers do not. A scan reported the volume
  clean throughout. Fixed with the next entry, which is the same gap from the other side.
- **A FAT name holding a path separator or a NUL was dropped in silence.** The walk skipped
  it and nothing reported it: an entry vanished, a directory took its whole subtree with it,
  and the `ExtractReport` said `written: 0`, `skipped: []`, `Ok(())`. Both shapes are now
  refused where the name is resolved — an error under `ReadPolicy::Strict`, a finding a scan
  collects under `Lenient` — so the four names a directory cannot hold reach no surface of
  the crate: not the entry list, not a walk's paths, and not an archive built from them.
- **The FAT reader did not hold a cluster count to what the type addresses.** A count above
  `FatType::max_clusters()` gives the volume clusters numbered at or above the end-of-chain
  floor, and a chain reaching one was read as ending there — so a file truncated at a cluster
  boundary and the short read came back as success rather than `ChainTooShort`. The reader
  now applies the bound the planner refuses to cross, so both halves of the family agree on
  what a volume of each type is.
- **A FAT12/16 parameter block could derive to `Fat32` with no FAT32 layout.** A 12/16 tail
  whose cluster count landed in the FAT32 band produced `fat_type: Fat32` beside `fat32:
  None` and a non-zero root region — three fields that cannot all be true — and every chain
  on the volume was then followed through 32-bit entries over a table the block sizes for 16.
  `detect` reported `Fat(Fat32)` for it. The shape is refused: the tail says the volume is
  not FAT32, so a count only FAT32 addresses means the two halves of the header describe
  different filesystems. `FatLayout::fat32` is `Some` on exactly the FAT32 layouts, whether
  planned or recovered.
- **An unprivileged extraction failed on a hard link into an unsearchable directory.** A
  second name for a hard-linked node is created by traversing to the first, and a directory
  the image records without owner-search permission could not be traversed once its mode was
  applied — so a well-formed image a privileged run extracts failed for an ordinary user with
  a bare `EACCES` naming the wrong path, leaving a half-written tree behind. Such a directory
  now keeps its handle and its building mode until the whole walk is done, by which time
  there is no name left to reach. Everything else is still finished where the walk leaves it.
- **A hard link the host refuses is now reported rather than being a bare I/O failure.** A
  destination filesystem with no notion of a second name for a node answers `EPERM`, which is
  the host declining what the image asks for exactly as a device node is: it is a
  `HostError::Unprivileged` naming what was missing, or — under
  `DirectorySink::skip_privileged` — a path in `ExtractReport::skipped`.
- **`DirectorySink::new` resolved the destination three times before it held a handle.** The
  emptiness check, the directory check, and the open each resolved the name again, so what
  answered them need not have been what received the tree. The handle is taken first, with
  `O_DIRECTORY` as the directory check, and the listing goes through it.
- **A streaming walk bounded the names it yielded and not the names it found.** Both families
  checked their entry cap as a name came off the stack, so each of a cap's worth of visits
  could push a whole directory's worth of children first — leaving the frontier bounded by
  the cap times a directory's fan-out rather than by the cap, on an image whose directory
  inodes deliberately share their data blocks. Every name discovered now counts against the
  same bound as every name visited. The ext walk also held a whole `Inode` per pending name,
  inline attribute block included; it holds a path and an inode number and reads the inode
  when the name comes up, which is the same one read per name, moved rather than added.
- **The ext reader's structural bounds were derived from the whole source, not from the
  filesystem.** Every bound built on the source's length — the blocks a scan walks, the
  inodes it verifies, the names a walk may find — is a statement about the filesystem, which
  begins at the offset the image was opened at. A 16 MiB partition at the end of a 2 TiB disk
  image was bounded as though it were 2 TiB. The length is measured from that offset now, and
  measured once at open: a source that cannot report its end fails the open rather than
  reporting zero, which had quietly reduced `verify_checksums` to examining no inodes at all.
- **A FAT allocation table's copies were compared through two different reads.** The chain
  walk refuses to read past the end of the copy it is in, because the copies are laid end to
  end and one sector further is the *next* copy's first entry spliced onto a FAT12 entry that
  straddles the boundary. The mirror comparison decided from the offset alone and had no such
  bound, so the two could read different bytes for one entry — a wrong or missing
  `TableMismatch`. Both now take the same rule from one place, with the same ceiling on the
  entry and checked arithmetic on the sector.

- **`cargo doc` failed on the crate in every build that was not `--all-features`.** Four doc
  links named an item behind `fat`, behind `tar`, or behind a family in general from a
  comment that was not gated the same way, so a consumer on default features — or on any
  build missing one of those — got a hard error under `RUSTDOCFLAGS="-D warnings"`, and the
  two `Probe` verdicts only a climbing fit search reaches were dead code wherever `fat` was
  off. A doc link now names only an item that exists wherever the item carrying it does.
  `ci/lint-features.sh` is the gate: it lints the configurations in which something a
  consumer can turn off is off, which is the set `--all-features` cannot cover by
  construction. The default configuration's public surface is pinned as well, beside the
  four that already were.
- **A hand-assembled `SourceEntry` carrying a `system.posix_acl_*` attribute wrote an ACL
  the kernel rejects.** The bytes `getxattr` hands back are the version-2 `posix_acl_xattr`
  form, and an entry a caller built from them reached the inode verbatim; `ext4_acl_from_disk`
  refuses anything whose `a_version` is not 1, so those ACLs were unreadable on a mounted
  image while every other attribute on it read fine. The value is decoded and re-encoded into
  ext4's compact form on the way in, which is the form the archive and directory sources
  always produced — so an image built through either of those is unchanged, and one built
  from entries assembled by hand changes to the bytes that work. A caller feeding the compact
  form directly — what `Acl::encode` produced in 0.3.x — gets a typed `ModelError::Acl` from
  the version check rather than an image that misparses, so the two forms cannot be confused
  in silence.
- **The FAT32 cluster maximum was one too high, so a maximal volume's last cluster was the
  bad-cluster mark.** The highest cluster *number* on a volume is one past its count, and
  `0x0FFFFFF7` is the bad mark — so a count of `0x0FFFFFF6` put an ordinary file's last
  cluster on a value no chain may contain. This crate's own reader refused any link into it,
  and Linux folds the same value to end-of-chain, so a file ending there read short. The
  maximum is `0x0FFFFFF5`, and the property behind it — that `max_clusters() + 1` is an
  ordinary cluster — is now asserted for all three types rather than left implicit in three
  constants.
- **`fat::FormatOptions::media` was unvalidated, so the writer could emit a volume its own
  strict reader and `fsck.fat` both refuse.** The format defines `MEDIA_REMOVABLE` and the
  eight codes from `MEDIA_FIXED` up; anything else is now a
  `FormatError::MediaDescriptorUndefined` raised in planning, before the destination is
  touched, against the same value set the reader enforces.
- **`open`, `open_with`, `FsReader`, and `OpenError` were compiled only where `ext` was**,
  so a build carrying FAT as its only family had no way to reach a reader without naming the
  family — the one thing that surface exists for. They are compiled where any family is.
  `--no-default-features --features fat` is now a configuration the gates build, test, and
  pin the public surface of.
- **`Limits` did not bound what a walk allocated at its peak.** A FAT directory was
  materialized whole before any cap was consulted, so one crafted to chain across the volume
  cost about 1.2× the image's size in memory whatever the caller asked for.
- **A directory's serialized entries are checked against the clusters the plan gave it on
  every write**, and overflow is a `FormatError::DirectoryOverflowsItsClusters` rather than
  a directory laid over the file placed after it and covered by it.
- **A FAT12 mirror divergence in the last cluster's entry was reported as padding.** On that
  width the highest entry can end in the low nibble of a byte, so the padding boundary is the
  entry's span rather than the next entry's offset. Such a divergence is a `TableMismatch` at
  `Severity::Integrity` — fatal under a strict policy — where it was a cosmetic remark.
- **A FAT12 mirror divergence in a shared byte named the wrong entry.** The middle byte of a
  pair belongs to two entries, and the comparison always named the even one — producing a
  mismatch that printed two identical values and would have sent a repair at the wrong
  cluster. Both entries the byte spans are now compared, and the finding names the one that
  differs.
- **A corrupted FSInfo trailing signature was reported clean.** The parser does not require
  the signature because its top half duplicates the boot signature, which a foreign tool may
  have written for its own reasons — an argument that covers two of the four bytes. The other
  two are zero and nothing accounts for a value there, so a scan now remarks on it under
  `Category::InfoSector`.
- **A host nanosecond field far past its range read as the first nanosecond of its second
  rather than the last.** A `--from-dir` walk clamps a nanosecond field no filesystem
  produces instead of letting it reach an encoding that holds thirty bits of it, and a value
  above what a nanosecond field can hold at all took the clamp for the negative end. Both
  ends now clamp to the end they overran, however far past it the value is.

## [0.3.1] - 2026-08-03

A documentation and packaging release. No library or command-line behaviour changes,
and nothing that compiled against `0.3.0` is affected.

### Fixed

- **The `dir` feature was documented as half of what it is.** `0.3.0` added
  `DirectorySink` and `extract --to-dir` beside the existing `DirectorySource`, and the
  feature's own description — in the crate documentation, in the guide's feature table,
  and in the manifest it is declared in — still named a source alone. A feature carries
  its documentation to the registry, so the published description named one direction of
  something that reads and writes in both. The dependency it pulls is described the same
  way: `rustix` supplies the directory, node, ownership, timestamp, and
  extended-attribute calls both ends need, rather than the extended-attribute calls a
  walk alone needs.
- **`ferrosys-cli` declared `ferrosys` twice** — once as a dependency carrying `tar`
  and `dir`, and again as a development dependency carrying `tar`. An integration test
  links a crate's normal dependencies, so the second entry never selected anything the
  first did not already provide. One entry now serves both.

### Changed

- Both crates carry a `homepage`, so a registry links the guide from each crate's page
  rather than leaving the repository as the only route to it.

## [0.3.0] - 2026-08-03

A breaking release on the command line, and additive everywhere else. Three command
lines that used to be accepted are now usage errors, and the library gains a filesystem
sized to its own contents, a filesystem written back out as a directory tree,
re-identification, source composition, a walk-time timestamp clamp, and a pin over the
whole format rather than the feature set alone.

To migrate: `inspect --sarif --groups` becomes `inspect --sarif`; `format --help=x` and
`-hX` become `format --help` and `-h`; and an exhaustive `match` on `EntryKind` or
`FileContent` needs a `_` arm. Nothing else that compiled against `0.2` stops compiling.

### Added

- **`FormatPlan::fit`, `Slack`, and `format --size auto`** — size a filesystem to what goes
  in it rather than being told how large it is. There is no formula for the floor: how much
  room a filesystem has left depends on its group count, its inode tables, the descriptor
  blocks it reserves to grow into, and the journal its size earns, and every one of those
  follows from the size. So the size is searched for — candidate geometries are planned and
  the source *placed* into each one, through the format's own placement pass over a
  destination that keeps nothing, so nothing is estimated alongside the writer. **The size
  returned formats, and one block less does not:** both ends of the search's bracket are
  established by placing, so it closes holding a size that was placed and the size below it
  that was not. `Slack` says what must remain free once the source is written — nothing, a
  byte count, or a share of the filesystem in hundredths of one percent — since the smallest
  filesystem holding a source is one with no room left in it. `FormatPlan::size_bytes`
  reports what was decided, and with `Slack::None` that is the minimum size for the source.
  On the command line, `--size auto` and `--slack 20%` or `--slack 64M`; the search runs in
  the same window as every other planning failure, so a size that cannot be found leaves the
  destination unopened.
- **`DirectorySink`, `ExtractReport`, and `extract --to-dir`** — a filesystem written back
  out as a directory tree on this host, the inverse of `DirectorySource` and
  `format --from-dir`, behind the `dir` feature on Linux. The destination must exist and be
  empty; it takes the filesystem root's own mode, ownership, times, and extended attributes,
  and `/lost+found` is omitted, so what comes out is a tree `--from-dir` reads straight back.
  A file's bytes are streamed a window at a time, and what accumulates over a walk is one
  open handle per directory on the current path.

  **The image is untrusted, and a name in it is not a path to resolve.** Every directory is
  created and then opened, and everything beneath it is created through that open handle by
  its single-component name — checked to be one a directory can hold, so a name carrying a
  separator, a `..`, or a NUL is refused rather than followed. Symbolic links are written
  exactly as recorded, absolute targets included, which is safe because nothing here ever
  follows one.

  A device node needs `CAP_MKNOD`, a recorded owner needs `CAP_CHOWN`, and an extended
  attribute in the `security` or `trusted` namespace is the host's to write, so an
  unprivileged extraction stops at the first of the three and names it — a rootfs quietly
  missing `/dev/null` is a rootfs that boots differently, and one whose `ping` lost its
  `security.capability` is one that no longer runs unprivileged. `skip_privileged`
  (`--skip-privileged`) is the opt-in for a run that wants what it can have, and what it left
  out comes back in the report as `skipped`, `ownership_dropped`, and `xattrs_dropped`. Two
  times no host lets a caller set are the two an extraction cannot carry: an inode's change
  time and its creation time. There is no `--atomic` for a tree, since no rename publishes
  one at once; the empty destination stands in its place.
- **`rewrite_identity`, `IdentityChange`, and `ferrosys identity`** — change what an
  existing image is known by: its UUID (`s_uuid`), its volume label (`s_volume_name`),
  and the seed its metadata checksums derive from. Every superblock copy is written —
  the primary and each group's backup — along with the journal's own record of the UUID,
  so no copy is left claiming the old identity. A log declaring `csum_v2` or `csum_v3`
  carries a crc32c over its whole superblock, and `s_uuid` is inside what that word covers,
  so it is recomputed with it: Linux sets `csum_v3` on the journal of any `metadata_csum`
  filesystem the first time it mounts one, which makes a checksummed log the ordinary case
  for any image that has ever been used. Each copy is patched in place rather than
  re-serialized, so it keeps every field this crate does not model. Nothing is written
  until every copy has been read and every check has passed, so a refusal leaves the image
  untouched. A filesystem carrying `metadata_csum` without `metadata_csum_seed` seeds every
  checksum it holds from the UUID itself, so a UUID change there is refused;
  `set_checksum_seed` records the seed the current UUID implies and turns
  `metadata_csum_seed` on, after which the UUID moves and every existing checksum stays
  valid.
- **`LayeredSource`** — several sources composed into one, where a later layer's entry
  replaces an earlier layer's at the same path. Layers may be of different kinds and are
  consumed as they are added. A path present in more than one layer takes the last layer's
  entry whole, attributes included; a directory named again keeps its contents, so a
  configuration layer is additive; and replacing a directory with something that is not one
  drops the entries beneath it, which would otherwise have nowhere to live. Paths are
  compared as the model compares them, so `/etc/hostname` and `//etc//hostname` are one
  path. There is no deletion marker: a layer states what is present.
- **Three pin documents, split by why each one changes** — `FormatOptions::policy_pin`
  (`ferrosys-policy-pin 1`), `FormatOptions::identity_pin` (`ferrosys-identity-pin 1`), and
  `FormatPlan::geometry_pin` (`ferrosys-geometry-pin 1`). Each is self-contained and
  separately versioned, so a caller records the ones it wants without slicing a section out
  of a larger document.

  The **policy** pin is the contract: the feature set plus the grow reservation, inode
  count, reserved share, error behavior, journal size, hash algorithm and signedness, and
  whether timestamps are clamped. Nothing in it varies with the image, so a builder writing
  many images from one set of constants gets one policy pin for all of them — an empty diff
  between two images' recorded pins means they were built the same way. Where
  `FeatureSet::pin` covers five fields, this covers every option that is a property of the
  build, `errors` included, which reaches neither the feature words nor the geometry and so
  was recorded nowhere.

  The **identity** pin holds the UUID, format time, hash seed, volume label, and the
  clamped time — the fields that are meant to differ per image, kept apart so they do not
  make every policy comparison non-empty. Each is also a superblock field, so a caller that
  can open the image it built need not record this at all.

  The **geometry** pin holds what the size decided: block and inode counts, the group
  table, the reserved GDT blocks, and the journal's realized length. The per-group
  placements are one line — the group count and a `crc32c` over every field of every group —
  so the document stays a fixed size on a filesystem with millions of groups while a
  placement that moves still changes it. Pinned at a fixed reference size it catches what a
  policy pin cannot: a change to the formula behind an option whose name did not change,
  which is what `GrowReservation::Max` did when it moved every block after the descriptor
  table without moving a single input.
- **`DirectorySource::times_from_modification`** — put each walked entry's modification
  time in place of its access and change times. Reading a tree moves its access times and
  staging one moves its change times, so without this a build's bytes depend on what the
  host has done to the tree since. The modification time moves only when a file's contents
  do. This is the clamp for a build that needs reproducible bytes *and* per-file
  modification times; `FormatOptions::fixed_time` is the clamp for one that forces every
  inode to a single time instead.
- **`extract --to-tar FILE --atomic`** — write the archive to a sibling temporary file
  and rename it over the destination once the walk is complete. A walk can refuse
  part-way (a socket, an inode that does not read, an ACL that does not decode) and the
  destination is created and truncated before it starts, so without this a failed
  extract replaces an existing archive with a fragment. `format --atomic` already did
  this for images; the two now share one mechanism. The flag applies to `--to-tar FILE`,
  the only mode with a destination to rename into, and is refused elsewhere rather than
  accepted and ignored.

### Changed

- **`inspect --sarif --groups` is a usage error.** SARIF is a findings log with nowhere
  to render a group table, so the pair used to read every descriptor and discard the
  result — and a descriptor that failed to read aborted the run before any SARIF was
  emitted, letting an inert flag suppress the document a pipeline asked for.
  `--sarif --json` and `--sarif --quick` were already refused.
- **An option that takes no value refuses one everywhere.** `format --help=x` and `-hX`
  printed help or reported "not an option"; both now report that the option takes no
  value, as `--json=yes` already did.
- **A value error names every form the option accepts.** `--grow huge` names `none` and
  `max` beside the byte-count grammar, `--journal fast` names `auto` beside the block
  count, and a `--time` outside the field's range is reported as out of range rather than
  as text that is not a number.
- **Terminal rendering escapes the backslash and the bidirectional controls.** A name,
  target, or attribute value now renders to exactly one input — a name holding the four
  characters `\x1b` no longer renders identically to one holding the escape byte — and
  `U+202E` and its relatives are escaped rather than left to reverse the rest of the
  line. JSON output is unchanged; it carried the exact bytes already.
- **The `format --size` too small for a journal hint names a flag combination the tool
  accepts.** It offered `-O ^has_journal`, which the default profile refuses because
  `orphan_file` needs a journal; it now offers `-O ^has_journal,^orphan_file`.
- **`ferrosys-cli` no longer depends on the `tar` crate.** It writes archives through the
  library's `ArchiveSink`, which takes a plain writer, so the dependency was unused.
- **Placing a file no longer copies it.** Block chunks borrow the source and only a final
  short chunk is padded into a block of its own, so peak memory while placing a file is
  the file rather than twice the file — which is what `format_to` documents. The bytes
  written are identical.
- **`EntryKind` and `FileContent` are `#[non_exhaustive]`.** Both are enums a source
  builds from and a caller reads, and both will gain variants; marked, adding one is
  additive. Construction is unaffected — every existing variant is built exactly as
  before — and only an exhaustive `match` outside the crate needs a `_` arm.

### Fixed

- **A file past what a classic block map reaches is refused rather than written short.**
  An ext2 or ext3 file spans twelve direct pointers and three levels of indirect blocks —
  `12 + p + p² + p³` blocks for `p = block_size / 4`, which is 16.06 GiB at a 1024-byte
  block and 4.004 TiB at the 4096-byte default. Past that the map ran out of words and the
  file's tail was neither mapped nor written, while its size claimed the whole length and
  the format reported success. It is now `FormatError::FileTooLargeForBlockMap`, the
  block-mapped twin of the bound the extent path already had. Only a feature set without
  `extent` reaches it, and only a file or an explicit `--journal` size past the reach.
- **An inode count spread thinly over many groups no longer plans a filesystem with no
  inodes.** A group's inode count is rounded to a multiple of eight, and a per-group share
  below that step rounded to none at all — so `format -b 1024 -N 16` on a 32 MiB filesystem
  planned `s_inodes_per_group = 0` and then failed reporting that the source needed more
  inodes than the filesystem had. A group now holds at least eight, which is where `mke2fs`
  holds it too, so the geometry stays byte-identical and the filesystem is one every tool
  can divide by. `InodeCount::Count` documents that a count spread this thinly realizes
  eight times the group count.
- **`--atomic` creates its temporary file rather than opening whatever is there.** The name
  is a sibling of the destination and a process id, so it is derivable; the open now fails
  if the name exists at all and never follows a symbolic link, where before it would have
  truncated and written through one.
- **`rec_len_to_disk` saturates on a length past the field.** A record never exceeds its
  block, so a length of 65536 or more with a smaller block size is not a record; it now
  saturates rather than truncating to a smaller wrong value, matching `min_rec_len`. No
  caller in the crate reaches it.

## [0.2.0] - 2026-07-25

A breaking release, and mostly one thing: closing the places where a later addition
would have had to break again. Positional parameter lists become parameter structs,
tuple error variants gain named fields, the types that grow gain `#[non_exhaustive]`,
and the `ext` glob re-export names each item it carries. A dependant on
`ferrosys = "0.1"` keeps building against `0.1.0` until it opts in.

To migrate: `plan_layout(&PlanRequest)`, `journal::build_superblock(&JournalParams)`,
`Reader::open_with(src, &OpenOptions)` for `Reader::open_at`, `Checksummer::scheme`
for `Checksummer::enabled`, `EntryKind::File(FileContent)` for a `Vec<u8>` payload,
and `ExtentLeaf::to_bytes` returning a `Result`. An exhaustive `match` on an error
needs a `_` arm, and `FormatOptions`, `ModelConfig`, and `FeatureSet` are built from a
constructor or a baseline constant rather than a struct literal.

### Added

- **`DirectorySource`, behind the new `dir` feature** (Linux) — a filesystem built from
  a host directory tree, which is what `mke2fs -d` does: modes, ownership, all three
  times to the nanosecond, symlinks (recorded, never followed), hard links coalesced by
  inode, device, FIFO and socket nodes, and extended attributes with their POSIX ACLs.
  Entries sort by path and attributes by name, so one tree always walks to one entry
  list, whatever order the host's directories are read in; the times on that list are the
  host's, including the access times a walk of an atime-keeping host moves as it reads.
  Each file's bytes are read as that file is placed, so peak memory is the largest single
  file. `owner(uid, gid)` replaces host ownership, for a build that does not run as root.
  Failures are a typed `HostError`. Adds one dependency, `rustix`.
- **`FormatPlan`** — the fallible half of a format as a value. `FormatPlan::new` parses
  the source, plans the geometry, builds and checks the inode model, and sizes the
  journal; `layout()` and `used_inodes()` report what the write will realize, and
  `write_to` writes it. `format` and `format_to` both route through it.
- **Streaming reads** — `Reader::read_into` reads a range a window at a time,
  `read_data_to` streams a whole file to any `Write`, and `walk_with` walks the tree
  lazily, handing each entry to a callback that may read as it walks and whose own error
  type comes straight back out.
- **`ArchiveSink`, behind the `tar` feature** — a filesystem written back out as a tar
  archive, streaming each member's body. Ownership, modes, nanosecond times, symlinks,
  hard links, device and FIFO nodes, extended attributes, and POSIX ACLs travel in PAX
  records, so an archive that round-trips through `ArchiveSource` describes the same
  filesystem at both ends.
- **`ArchiveSource::from_path`** — leaves each member's bytes in the archive until that
  file is placed, so a format's peak memory is the largest member rather than the sum of
  them all. Byte-identical to `from_reader`. Every declared body is checked present
  before a single file is placed, so a truncated or crafted archive fails at parse; the
  descriptor stays open, so replacing the archive by rename is safe.
- **`FileContent` and `FileRange`** — a regular entry's contents as owned bytes or as a
  range of a host file read at placement, both usable in one entry list.
  `FileRange::at_path` reopens at each read, which is what lets a source name a range in
  each of a hundred thousand files; `FileRange::new` shares one descriptor. The length
  is known without reading, so the `large_file` check names the offending path before
  any bytes are read.
- **Feature-word coherence, both ways** — the formatter refuses a feature set that
  cannot describe what it would write, naming the conflict and the entry: extended
  attributes without `ext_attr`, a regular file of 2 GiB or more without `large_file`,
  and `resize_inode` at a 4096-byte block without `large_file`. The reader reports the
  same disagreements in a foreign image as anomalies, along with the hash-index flag on
  something that is not a directory (`ReadError::IndexFlagOnNonDirectory`).
- **`detect_with(src, &DetectOptions)`** — classifies a filesystem beginning at an
  offset within the source, and classifies leniently, so an image with a quirk a strict
  read would refuse still answers. `detect` is unchanged.
- **A `serde` feature**, off by default — `Serialize` for `Anomaly`, `ScanReport`,
  `Severity`, `Category`, `Location`, `Layout`, `GroupLayout`, `BlockRange`,
  `FeatureSet`, `Profile`, and the three feature words, which serialize as the raw
  on-disk word each wraps. Serialization only; `to_json` and `to_sarif` stay the
  schema-versioned canonical form.
- **`OpenOptions` and `Limits`** — where the filesystem begins in the source, the policy
  to hold it to, caps on what one read may allocate, and a `metadata_csum` seed to
  verify against when an image's stored seed and UUID no longer agree. The defaults
  impose nothing, so any image this crate wrote reads back whole. `max_file_bytes`
  bounds the logical-to-physical mapping a read builds as well as the buffer it returns.
- **A scan's findings cap** — `Limits::max_anomalies`, defaulting to
  `ScanReport::MAX_ANOMALIES`, and `ScanReport::is_truncated`, reported as `truncated`
  in JSON, a closing line in the table, and a SARIF `toolExecutionNotifications` entry,
  each naming the cap that actually applied. A truncated report is a floor:
  `worst_severity` and `has_fatal` under-report, and `is_clean` is `false` whatever the
  report holds.
- **`FeatureSet::pin`** — the whole feature set as one canonical, versioned document:
  every feature word twice over, as exact bits and as readable names, plus the block and
  inode sizes a name list omits, so a layout change becomes a diff a person reads. With
  it: `EMPTY`, the base to replay a recorded name list back through `with_feature`;
  `LATEST`, which tracks what a current `mke2fs` writes for ext4 and may change in any
  release, where `DEFAULT` is fixed and is the value to pin an on-disk contract to (equal
  today); `with_block_size`, `with_inode_size`, `has_ext_attr`, `has_large_file`; and
  `ext::feature::LARGE_FILE_MIN_SIZE`.
- **Parameter objects for the pipeline's inputs** — `PlanRequest`, with
  `FormatOptions::plan_request` deriving it from a format's options; `JournalParams`;
  `ModelConfig::new`, which derives the sizes and the feature answers from one
  `FeatureSet`; and `CsumScheme`, which answers separately whether metadata objects
  carry a checksum field and whether the uninit block-group semantics apply.
- **`ext::read::SCAN_SCHEMA_VERSION`** and a `schema` field at the head of the JSON a
  `ScanReport` renders: a downstream parser depends on a shape no Rust signature
  describes, so the shape names its own version.
- `HashVersion::name` and a `Display` impl; `ext::read::MIN_DIRENT_LEN` and
  `ext::read::MAX_SYMLINK_HOPS`, each naming the value a `ReadError` fires at.
- New error cases: `ReadError::FileTooLarge`; `ArchiveError::{Read, Compressed,
  Unrepresentable, XattrNameUnrepresentable}`; `FormatError::{FilesystemTooSmallForJournal,
  JournalDoesNotFit}`; `HostError::RepeatedDirectory`, naming both paths when two of them
  reach one directory — a bind mount under the root, which a walk would otherwise follow
  until the host runs out of memory; and a `reserved_gdt_blocks` field on
  `GeometryError::TooSmall`.
- **On the command line** — `format --from-dir DIR`, `--owner UID:GID`, `--dry-run`
  (the geometry the command would realize, without opening the destination at all), and
  `--atomic` (write to a sibling temporary file and rename it over the destination once
  the image is whole); `extract --stat PATH [--json]`, reporting everything one path's
  inode records, and `extract --max-file-bytes N`; `detect [--offset N] [--json]` as a
  fourth subcommand; free block and inode counts in the format summary and its JSON
  receipt; and a hint naming the option at fault — `--grow`, `-t ext2`, `--journal` —
  where a default rather than the caller caused the failure.

### Changed

- **`GrowReservation::Max` spends at most a sixty-fourth of the filesystem on growth
  headroom.** Filling the resize inode's map costs a fixed 1024 blocks at a 4096-byte
  block whatever the filesystem's size — a quarter of a 16 MiB one, which put every
  filesystem below 16 MiB out of reach at the defaults. `Max` is now `min(map ceiling,
  descriptor ceiling, total_blocks / 64)`: byte-identical at 256 MiB and above, where
  those 1024 blocks *are* a sixty-fourth, and proportional below it, so a 16 MiB image
  reserves 64 blocks and still grows to 520 GiB. An explicit `UpTo` target is an intent
  and is never reduced.
- **A read past `Limits::max_file_bytes` is `ReadError::FileTooLarge`, not a
  truncation**, naming the size and the bound. A caller extracting a tree would
  otherwise write a silently incomplete file and see success.
- **A format's every decision is made before the destination is opened** — source
  parsed, geometry planned, model built and checked, journal sized, all through
  `FormatPlan`. A run that cannot succeed leaves the file that was there exactly as it
  was. `--atomic` is the opt-in for the stronger contract, and not the default, because
  a rename replaces the inode: the destination's mode, ownership, ACLs, and any extra
  hard links would silently change.
- **Every public item has exactly one path.** The layer modules under `ext` no longer
  re-export what the flat `ext` namespace carries: the flat namespace holds the types,
  the errors, and the pipeline's entry points, and a layer holds only what is not lifted
  — its constants, the on-disk structures, and machinery like `ExtentNodeBlock` and
  `TreeShape`. `ext::alloc`, `ext::archive`, `ext::csum`, `ext::dir`,
  `ext::materialize`, and `ext::source` had nothing left and are gone. The `ext` module
  also names every re-export rather than globbing, so each item's publicness is a
  decision; the surface is unchanged, and held to a committed snapshot that says so.
- **`#[non_exhaustive]` on the shapes that grow** — every public error enum (`AclError`,
  `AllocError`, `ArchiveError`, `DirError`, `ExtentError`, `FeatureError`,
  `FormatError`, `GeometryError`, `ModelError`, `ParseError`, `ReadError`) and every
  data-carrying variant within them; the values a caller only reads (`Layout`,
  `GroupLayout`, `Anomaly`, `Location`, `Category`, `Entry`, `WalkEntry`, `FsModel`,
  `ModelInode`, `DirChild`, `JournalSuperblock`, `DirBlock`, `ExtentTree`, `TreeShape`);
  the inputs `FormatOptions`, `ModelConfig`, and `FeatureSet`; the policy enums
  `GrowReservation`, `InodeCount`, `JournalSize`, and `HashVersion`, at the enum level
  only, so every variant stays constructible; and `SuperBlock`, `Inode`, and
  `GroupDescriptor`, whose Rust literal closes — construction goes through `Default` (or
  `Inode::empty`) plus field assignment — while their byte layout, `read_from`,
  `write_to`, and `SIZE`, is untouched. The closed domains stay exhaustive: `Severity`
  is an ordered scale a policy threshold is set over, `Profile` names a complete
  lineage, and `ErrorBehavior`, `FileType`, and `AclQualifier` are closed by the format
  or by POSIX.
- **Error variants that carried a tuple now carry named fields**, so a payload gains
  context as a patch. `ReadError::Io` and `DetectError::Io` also carry the
  `std::io::ErrorKind`, so a truncated image and an unreadable one can be told apart
  without matching on the message text.
- **`Checksummer` and `DirLayout` are sealed.** Both are seams this crate swaps between
  its own implementations, and a substitute that compiled but computed the wrong
  checksum would produce an image this crate calls checksummed and no checker accepts.
  `Source` stays open — it is the extension point.
- **`EntryKind::File` carries a `FileContent`** rather than a `Vec<u8>`, and
  `TreeBuilder::file`'s bound moved from `impl Into<Vec<u8>>` to
  `impl Into<FileContent>`. `FileContent` converts from `Vec<u8>`, `String`, `&[u8]`,
  `&[u8; N]`, `&str`, and `FileRange`, so every argument the old bound accepted still
  compiles.
- `ExtentLeaf::to_bytes` returns a `Result`, refusing a run `ee_len` does not encode
  rather than writing bytes that read back as a different run.
- **A scan's memory is bounded by the bytes the source holds** rather than by what an
  image's inodes claim: a directory's block map is bounded by the blocks the image has,
  each block is judged once however many logical offsets name it, and a report holds at
  most its anomaly cap. The hostile-name check walks a directory's blocks itself, so a
  directory holding a malformed record is still checked for a name carrying `/` or a NUL.
- **`Source::into_entries` returns a `Vec`, and that is a decision.** Inode numbers are
  assigned in sorted path order, which is what makes two formats of one entry list
  byte-identical, so the model materializes and sorts the whole list whatever a source
  hands over. The bound is the entry count, not the bytes, since a file's contents may
  stay a `FileContent::Range` until it is placed.
- **`format_to`'s memory contract is corrected** — it holds the entry list and every
  owned file's bytes for the whole run, not one file at a time.
  `ArchiveSource::from_path` is what makes the smaller peak available.
- **The three CLI documents open with the same `schema` field.** `format --json` and
  `extract --list --json` used `version` while `inspect --json` used `schema`.
- **`--from-tar`'s help describes the named-file case**, rather than reporting
  `--from-tar -`'s in-memory peak as if it applied to a named file too and steering
  callers off the lazy path. A compressed archive is named as such — `gzip`, `zstd`,
  `xz`, `bzip2`, `lz4`, `lzma`, `lzop`, or `compress` — rather than reported as
  malformed tar.
- **The CLI's error enum no longer carries what belongs to the library.** `AclError` and
  the unrepresentable-entry cases moved into `ArchiveError`; the exit-code map unwraps
  `ArchiveError::Read` and `ArchiveError::Acl` to 4, a verdict about the image, while a
  socket or an unwritable attribute name stays 8, the request that cannot be carried out.
- `format` reports an image larger than the platform addresses as
  `FormatError::ImageTooLargeInMemory` instead of sizing its buffer from the low bits of
  the count; `format_to` streams an image of any size.
- The inode-bitmap checksum covers `(inodes_per_group + 7) / 8` bytes, as
  `ext4_inode_bitmap_csum_set` does, on both the writing and the reading side.
- A PAX timestamp carries a fraction larger than a second into the seconds, so a foreign
  inode's thirty-bit fraction renders as the instant it names.
- `ferrosys inspect` reports "at least *n* anomalies" when the scan stopped at its cap.

### Fixed

- **`Reader::walk` is bounded.** Distinct directory inodes may map the same data blocks,
  so a crafted image could describe an unbounded number of names from a handful of
  blocks. The walk is held to the number of names the source has room to hold — a bound
  no well-formed image reaches — and reaching it is `ReadError::WalkTooLarge` rather
  than a short list a caller would extract and see succeed.
- **`ferrosys-cli` builds on every platform it is installed on.** The directory source
  `--from-dir` walks with is Linux's, and the binary reached it unconditionally, so
  `cargo install ferrosys-cli` off Linux ended at the compiler rather than at a message.
  `--from-dir` is the one thing scoped to the platform that carries it — there the
  option names itself as unavailable and exits 8 — and `format --from-tar`, `inspect`,
  `extract`, and `detect` are the same everywhere. A CI job checks macOS, Windows, and a
  32-bit target.
- **`GroupDescriptor::read_from` and `write_to` refuse a `desc_size` below `SIZE_32`.**
  Both address every field within the first 32 bytes, so a smaller width names no
  descriptor the format has; it is `ParseError::InvalidField` rather than an index past
  the buffer. No image reaches this — the reader's own `s_desc_size` bound is stricter —
  but a consumer calling the on-disk layer directly supplies both values itself.
- **`extent::node_capacity`, `extent::tail_offset`, and `ondisk::dx_limit` are total** —
  each answers zero where the structure does not fit in the caller-supplied size, rather
  than wrapping into a count that would index outside the block it describes.
- **An extended attribute's `e_value_size` is added under a checked width.** The field
  is the image's own claim and spans the whole `u32` range; where `usize` is 32 bits
  wide the sum that locates the end of the value wraps, and a wrapped end names a range
  inside the region that would read back as the attribute's bytes. It is
  `ParseError::InvalidField`.
- **A tar member's header declares the length its body will run to.** `ArchiveSink`
  states what the reader yields for an inode rather than what the inode's size field
  claims. The two agree for every file a block map reaches; past the
  2^32-logical-block ceiling — 16 TiB at a 4 KiB block — the field is the larger, and a
  header promising more than the body carries mis-frames the archive for a reader that
  trusts it.

## [0.1.0] - 2026-07-21

Initial release of the `ferrosys` library and the `ferrosys` command line.

### Added

- **ext2, ext3, and ext4 support** — one formatter and one reader across the
  lineage, from the classic direct/indirect block map to extent trees of any
  depth. A profile selects a family's baseline feature set, and individual
  features layer on top.
- **Resize-safe geometry** — superblock and group-descriptor backups and reserved
  group-descriptor-table blocks, sized by a grow reservation, so an image grows in
  place without relocating its descriptor table. Block sizes of 1024, 2048, and
  4096 bytes.
- **Byte-reproducible output** — the UUID, directory-hash seed, and timestamps are
  inputs, so the same inputs write the same image every time.
- **Full fidelity** — regular files, directories, symlinks, hard links, and
  character / block device, FIFO, and socket nodes, each with ownership, mode
  bits, and access, change, and modification times at nanosecond precision;
  extended attributes and POSIX ACLs, inline and in an external block; metadata
  checksums (`metadata_csum`); a format-time jbd2 journal (`has_journal`); and an
  orphan file (`orphan_file`).
- **Hash-indexed directories** (`dir_index`) — a directory that outgrows one block
  gains an htree ordered by the half-MD4, TEA, or legacy name hash, with the hash
  and the byte signedness of names recorded in the image.
- **Tunable geometry** — inode count by exact value or bytes-per-inode density,
  reserved super-user space as a percentage to two decimal places, and a volume
  label, each defaulting to what the image size implies.
- **A robust reader** — bounds-checks every field into typed errors, reads foreign
  images other tools wrote, resolves paths through symbolic links against the
  image's own root, and scans a whole image into typed anomalies rendered as JSON,
  SARIF, or a table.
- **Streaming output** — `format_to` writes an image to any seekable destination,
  touching only the blocks the filesystem uses, so the file stays sparse and the
  image can exceed memory. Block addressing is 64-bit, for filesystems past 16 TiB.
- **A tar / PAX archive source** (the `tar` feature) — builds a filesystem from a
  tar archive with its PAX timestamps, `SCHILY.xattr.*` attributes, and
  `SCHILY.acl.*` ACL records.
- **The `ferrosys` command line** — `format` writes a filesystem, `inspect`
  reports on one and says whether it is sound, and `extract` reads the contents
  back out as a tar archive, one file's bytes, or a listing. Exit codes mirror
  `e2fsck`'s.

[0.11.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.11.0
[0.10.1]: https://github.com/gregordinary/ferrosys/releases/tag/v0.10.1
[0.10.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.10.0
[0.9.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.9.0
[0.8.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.8.0
[0.7.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.7.0
[0.6.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.6.0
[0.5.2]: https://github.com/gregordinary/ferrosys/releases/tag/v0.5.2
[0.5.1]: https://github.com/gregordinary/ferrosys/releases/tag/v0.5.1
[0.5.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.5.0
[0.4.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.4.0
[0.3.1]: https://github.com/gregordinary/ferrosys/releases/tag/v0.3.1
[0.3.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.3.0
[0.2.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.2.0
[0.1.0]: https://github.com/gregordinary/ferrosys/releases/tag/v0.1.0
