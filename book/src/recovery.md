# Recovering files from a damaged image

This chapter shows which `ferrosys` command to run first on a damaged disk, and which to run after
it. It follows one example from the image of the disk to the names of the files that are lost. [The
`ferrosys` command line](./cli.md) has the details of each option.

`detect`, `inspect` and `extract` only read the image. None of them repairs it, and what you recover
goes into new files.

The example is a 48 MiB disk with one ext4 partition. The start of the partition is overwritten, and
the disk has sectors that can't be read. These files were on it:

```text
/letters/1998.txt
/letters/2003.txt
/notes.txt
/photos/barn.jpg
/photos/farm/cow.jpg
/photos/gate.jpg
```

## Before you start: the image and its bad sectors

Make an image of the whole disk with an imaging tool, and work on the image. If the disk is failing,
use a tool that keeps a list of the sectors it couldn't read. In the image, those sectors contain
something else, often zeros. With the list, `ferrosys` can tell you which files they are in.

GNU ddrescue keeps such a list in its map file. This turns the map into the list that `--bad-ranges`
reads:

```sh
grep -v '^#' disk.map | tail -n +2 | while read -r pos size status; do
  case $status in
    -)       why=failed ;;
    '?')     why=not-tried ;;
    '*'|'/') why=not-finished ;;
    *)       continue ;;
  esac
  printf '%d %d %s\n' "$pos" "$size" "$why"
done > disk.bad
```

Here `disk.bad` has four ranges:

```text
1048576 3072 failed
1327104 1024 failed
3945472 1024 failed
3977216 1024 failed
```

The positions count from the start of the image. If you told ddrescue to write to another position,
add the difference. [Bad ranges and unreadable sectors](./cli.md#bad-ranges-and-unreadable-sectors)
describes the format of the list.

## 1. Find the filesystem

Run `detect` on the image:

```console
ferrosys detect disk.img
```

```text
gpt
1 1048576 41943040 unrecognized
```

The disk has a GPT with one partition, and no filesystem is recognized in it. The standard error
says more about that partition:

```text
ferrosys: disk.img: partition 1: ext4 superblock copies at 8389632, 25166848: 41943040 bytes, made 2023-11-14T22:13:20Z, uuid 6f1c0a5e-3b1d-4c9e-8a55-2f1f0a7d9c11, label home
```

So the partition had an ext4 filesystem that has lost its first superblock, and two copies of the
superblock are left. What to do next depends on the word that `detect` gives:

- **The name of a family.** Go on to step 2, without `--superblock`.
- **`unrecognized`, with superblock copies.** Open the filesystem by a copy, as below.
- **`ambiguous`.** Two families claim the image. Choose the one to read with `-t`.
- **`unrecognized`, and nothing else.** If you know where the filesystem starts, try `--offset`. A
  FAT, exFAT or APFS volume that has lost its first sector isn't recognized, and `ferrosys` has no
  option that opens it. A btrfs that has lost its first superblock is still recognized if it has
  another copy, and you don't need an option for it.

If the image is one partition and not a whole disk, leave out `--partition` in the commands below.

## 2. See how much is damaged

`inspect` checks the whole filesystem and lists what is wrong with it. Give it the partition, and the
offset of a copy if the first superblock is lost:

```console
ferrosys inspect --partition 1 --superblock 8389632 disk.img
```

Compare the identifier, the label and the size in the report with what you expect. A disk that was
formatted twice can have copies from the older filesystem too. The findings are at the end of the
report. In the example there are thirteen, and these are three of them:

```text
SEVERITY     CATEGORY          LOCATION            DETAIL
structural   superblock        -                   SuperBlock: bad magic 0x0000, expected 0xef53, in the first superblock
integrity    directory         inode 2 block 2829  directory block 2829 checksum mismatch: stored 0x00000000, computed 0x8acfbbbb
integrity    inode             inode 13            inode 13 checksum mismatch: stored 0x00000000, computed 0x0000704a
```

Inode 2 is the root directory, so the damage there can hide everything in it.

## 3. Read the files that still have a path

`extract` reads past damage unless you give `--strict`. List the tree first, then write it out:

```console
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --list disk.img
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --to-tar tree.tar disk.img
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --manifest tree.manifest disk.img
```

The manifest is your record of the run. It has each file's SHA-256, and the parts of it that came from
bad sectors. To write a directory instead of an archive, use `--to-dir`.

Read the standard error before you go on. In the example, the listing is empty, and this line says why:

```text
ferrosys: read past directory (structural) at inode 2 block 2829: /: DirEntry: field rec_len has invalid value 0, so files may be missing from this directory
```

If there is no such line, and no line says that an older state was read, go on to [step
6](#6-check-what-you-have). Otherwise, what to do next depends on the family. The same goes for a run
that stopped with exit 4.

If you only need some of the files, [choose their paths](./cli.md#chosen-paths---paths-from) with
`--paths-from`. Damage in the rest of the image then doesn't matter to the run.

## 4. Read the files that lost their path

### On ext2, ext3 and ext4

When a directory is overwritten, the files that were in it are often still there. Add `--unreached`
to read them:

```console
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --unreached --list disk.img
```

```text
drwx------   2      0      0      12288 2023-11-14T22:13:20Z /#11 (unreached; was in the root)
drwxr-xr-x   3   1000   1000       1024 2023-11-14T22:13:20Z /#17 (unreached; was in the root)
-rw-r--r--   1   1000   1000      48000 2023-11-14T22:13:20Z /#17/barn.jpg
drwxr-xr-x   2   1000   1000       1024 2023-11-14T22:13:20Z /#17/farm
-rw-r--r--   1   1000   1000      40000 2023-11-14T22:13:20Z /#17/farm/cow.jpg
-rw-r--r--   1   1000   1000      61000 2023-11-14T22:13:20Z /#17/gate.jpg
```

The names in the root are lost, so `/photos` is `/#17` here, after its inode number. The names below
it are kept. Inode 11 was `/lost+found`. The option goes with the other forms too, so write these
files to an archive and a manifest of their own:

```console
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --unreached --to-tar unreached.tar disk.img
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --unreached --manifest unreached.manifest disk.img
```

These runs read the content of each file, so they can name the one with bad sectors in it:

```text
ferrosys: /#17/barn.jpg: read from bad ranges: 1024 bytes at 6144 (failed)
```

The other two photos have none. An ext filesystem has no checksum of a file's content, so open each
file to see whether it is right. [Unreached files](./cli.md#unreached-files) explains the rest.

### On btrfs and APFS

A run that goes on without a block of the tree leaves out each directory whose inode was in the
block. The files in such a directory are often still there, and `--unreached` reads them:

```console
ferrosys extract disk.img --unreached --to-tar unreached.tar
```

Each file has the name that its own inode records, below a directory named after the lost one's
inode number, such as `/#301/notes.txt`. This also works when the block had the root directory's
inode, where a run without the option stops. [On btrfs and APFS](./cli.md#on-btrfs-and-apfs) has an
example.

### On FAT and exFAT

`--deleted` reads the files that were deleted, if their directory entries are still there. If you know
the time zone that the camera or computer was set to, give that as well:

```console
ferrosys extract card.img --deleted --clock-zone +01:00 --list
ferrosys extract card.img --deleted --clock-zone +01:00 --to-tar deleted.tar
```

Each row of the listing says how much of the file's space is still free. If some of it isn't, another
file can have been written there. See [Deleted
files](./cli.md#deleted-files-on-a-fat-or-exfat-volume), and [the clock
options](./cli.md#fat-and-exfat-times---clock-zone-and---clock-error).

### On APFS

An APFS container keeps its last few states. If the newest one is damaged, `extract` reads the one
that macOS would mount, which is older, and says so. The newest state can still have all its files:

```console
ferrosys extract disk.img --newest-checkpoint --to-tar newest.tar
```

If the volume has snapshots, `inspect` lists them. Read one with `--snapshot`, because a file that is
gone from the volume can still be in a snapshot. See [Damaged APFS
checkpoints](./cli.md#damaged-apfs-checkpoints-and---newest-checkpoint).

`inspect` also lists the earlier checkpoints that the container still keeps. Each is an older state
of the whole container, and a file that was deleted since can be in one:

```console
ferrosys extract disk.img --checkpoint 410 --to-tar earlier.tar
```

See [An earlier APFS checkpoint](./cli.md#an-earlier-apfs-checkpoint-and---checkpoint).

A volume keeps the records of its files in one tree. If a block of that tree doesn't match its
checksum, the run goes on without the block and exits with 1. The next section says what it names.

### On btrfs

If a tree block doesn't match its checksum, and the filesystem stores another copy of it, the run
reads that copy and says so. It also checks the content of files against their checksums, and names
each file that doesn't match.

If there is no other copy, the run goes on without the block and exits with 1. It names each file
and directory whose inode was in the block, and each directory that can have lost names. A file with
another of its records in the block is named too, with zeros for content that the run can't find.
[Damaged file content](./cli.md#damaged-file-content) has an example.

The run stops, with 4, only if nothing leads to the root directory without the block. The top of a
tree is one such block.

A btrfs also keeps the roots of its last four transactions, and `inspect` lists them by generation.
If the newest state doesn't read, try the one before it:

```console
ferrosys extract disk.img --generation 11 --to-tar earlier.tar
```

That state is older, so files made after it are missing, and files deleted after it are back. See
[An earlier state of a btrfs](./cli.md#an-earlier-state-of-a-btrfs-and---generation).

## 5. Find out what is lost

On ext, the names of files can be left when the files themselves are lost. `--lost-names` lists them:

```console
ferrosys extract --partition 1 --superblock 8389632 --bad-ranges disk.bad --lost-names disk.img
```

```text
        14 file         1998.txt (in inode 13, which was in the root; block 2842)
        15 file         2003.txt (in inode 13, which was in the root; block 2842)
```

You can't recover those two letters from this image, but you know now which ones to look for in a
backup. [Lost names](./cli.md#lost-names) says how far to trust such a list.

In the example, one file is in none of the results: `/notes.txt`. Its name was in the block of the
root directory that is lost, and its inode was in the other block that is lost. The only trace of it
is a count, on the standard error of the `--unreached` run:

```text
ferrosys: 4 inodes may have been in use and have no record that holds, so what was there is not known
```

Two of those four inodes were the letters, and one was the directory they were in.

## 6. Check what you have

The options don't all give you the same certainty:

| What you read with | What you get | How sure it is |
| --- | --- | --- |
| No option | The files that a path leads to | Checked wherever the filesystem has a checksum. A btrfs has them for file content too |
| `--unreached` | Whole files, some without a name | Each file's inode was checked. Its content was checked only on btrfs |
| `--deleted` | Deleted files that can be partly overwritten | Presumed from where each file began |
| `--newest-checkpoint` | A state that macOS doesn't mount | The records that lead to a file were checked, and its content was not |
| `--checkpoint` | An earlier state of an APFS container | Checked as the newest state is. An object written over since is named, and left out where the run can go on |
| `--generation` | An earlier state of a btrfs | Checked as the newest state is. A block written over since is left out and named |
| `--lost-names` | Names, and no content | Not checked, and some can be from long ago |

The exit status tells you whether to look at the standard error:

- **0**: the run found nothing wrong with what it read. If the filesystem has no checksum of a file's
  content, the run can't see a wrong byte in it.
- **1**: the run finished, and something it read is in doubt. Most runs on a damaged image end this
  way. The standard error says what is in doubt, and the manifest says it for each file.
- **4** or **8**: the run stopped before the end, and what it wrote isn't complete. [Streams and exit
  codes](./cli.md#streams-and-exit-codes) has the difference between the two.

Keep the manifests with the files. To check the image and the files again later, run the same
command with `--check-manifest` in place of `--manifest`.
