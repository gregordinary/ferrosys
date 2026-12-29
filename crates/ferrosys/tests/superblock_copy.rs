//! Opening an ext filesystem by a copy of its superblock, held to what its first superblock
//! reads.
//!
//! Each filesystem here is read whole by its first superblock, then its start is overwritten and
//! it is read again by each copy it holds. The two readings are the same tree: every path, mode,
//! owner, time, attribute and byte. The filesystems are the pinned `mke2fs`'s, over the layouts
//! that place a copy or a descriptor table differently, this crate's own, and two a Linux kernel
//! has written to, whose copies are as old as the format or the last grow.
#![cfg(feature = "ext")]

mod util;

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};
use std::path::Path;

use ferrosys::ext::ondisk::SuperBlock;
use ferrosys::ext::{
    Category, FormatOptions, InodeAllocation, JournalRecovery, OpenOptions, Profile, ReadError,
    ReadPolicy, Reader, Severity, SuperblockCopies, Timestamp, TreeBuilder, format,
    superblock_copies,
};
use ferrosys::{DetectOptions, Metadata};
use util::{available, tool};

const FIRST: u64 = 1024;
/// What a lost byte holds.
const LOST: u8 = 0xee;

/// A five-group ext4 at 1 KiB blocks that a Linux 7.1 kernel filled: ten directories, which the
/// kernel spread over the groups, each with three files left and a fourth deleted last. The
/// copies in groups 1 and 3 are byte for byte what `mke2fs` wrote.
///
/// Stored without its zero blocks, as [`util::unsparse`] reads it.
const KERNEL_USED: &[u8] = include_bytes!("fixtures/ext4-kernel-used-groups.sparse");

/// A 16 GiB ext4 a Linux 7.1 kernel grew from 16 MiB, converting it to `meta_bg` as it did.
const KERNEL_META_BG: &[u8] = include_bytes!("fixtures/ext4-kernel-meta-bg.sparse");

fn strict() -> OpenOptions {
    OpenOptions::new()
}

fn lenient() -> OpenOptions {
    OpenOptions::new().policy(ReadPolicy::Lenient)
}

/// Everything a reader answers of a tree: each path, with the entry's metadata, its content or
/// its target, and its attributes.
fn tree<R: Read + Seek>(reader: &mut Reader<R>) -> BTreeMap<Vec<u8>, String> {
    let entries = reader.walk().expect("the tree walks");
    let mut out = BTreeMap::new();
    for entry in entries {
        let data = match entry.inode.mode & 0xf000 {
            0x8000 => reader.read_data(&entry.inode).expect("the file reads"),
            0xa000 => reader.read_symlink(&entry.inode).expect("the link reads"),
            _ => Vec::new(),
        };
        let xattrs = reader.xattrs(&entry.inode).expect("the attributes read");
        let said = format!(
            "{:?} {} {xattrs:?}",
            reader.metadata(&entry.inode),
            util::hex(&data)
        );
        out.insert(entry.path, said);
    }
    out
}

/// The first byte of each group past the first that holds a superblock, by its magic and the
/// group it records.
fn copies<R: Read + Seek>(src: &mut R, sb: &SuperBlock) -> Vec<(u64, u32)> {
    let block = 1024u64 << sb.log_block_size;
    let groups = (sb.blocks_count - u64::from(sb.first_data_block))
        .div_ceil(u64::from(sb.blocks_per_group)) as u32;
    let mut out = Vec::new();
    for group in 1..groups {
        let start = u64::from(sb.first_data_block) + u64::from(group * sb.blocks_per_group);
        let mut head = [0u8; 92];
        src.seek(std::io::SeekFrom::Start(start * block))
            .expect("seek");
        src.read_exact(&mut head).expect("read");
        if head[56..58] == [0x53, 0xef] && u32::from(head[90]) == group {
            out.push((start * block, group));
        }
    }
    out
}

/// One past the last byte of the first descriptor table, which begins in the block after the
/// first superblock's.
fn end_of_table(sb: &SuperBlock, desc_size: u64, groups: u32) -> usize {
    let block = 1024u64 << sb.log_block_size;
    ((u64::from(sb.first_data_block) + 1) * block
        + (u64::from(groups) * desc_size).next_multiple_of(block)) as usize
}

fn mke2fs(dir: &Path, options: &[&str], size: &str) -> Vec<u8> {
    let source = dir.join("source");
    if !source.exists() {
        std::fs::create_dir_all(source.join("sub/deeper")).expect("mkdir");
        for i in 0..40u32 {
            let body: Vec<u8> = (0..i * 997).map(|n| (n * 31 + i) as u8).collect();
            std::fs::write(source.join(format!("sub/file{i:02}")), body).expect("write");
        }
        std::fs::write(source.join("sub/deeper/note"), b"a note\n").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink("sub/file07", source.join("link")).expect("symlink");
    }
    let image = dir.join("volume.img");
    let _ = std::fs::remove_file(&image);
    let out = tool("mke2fs")
        .args(["-q", "-F", "-d"])
        .arg(&source)
        .args(options)
        .arg(&image)
        .arg(size)
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{options:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&image).expect("read the image")
}

/// Read `whole` by its first superblock, lose the first superblock and its descriptor table, and
/// hold a strict read by every copy to the same tree. Returns how many copies there were.
fn hold_every_copy(what: &str, whole: &[u8]) -> usize {
    let mut reader = Reader::open(Cursor::new(whole)).expect("the whole filesystem opens");
    let expected = tree(&mut reader);
    assert!(expected.len() > 1, "{what}: a tree with something in it");
    assert_eq!(reader.superblock_copy(), None);
    let sb = reader.superblock().clone();
    // `s_desc_size`, which is zero where descriptors have the 32 bytes they began with.
    let desc_size = u64::from(sb.desc_size).max(32);
    // A filesystem that keeps each meta-group's descriptors in its own groups has one block of
    // them after the first superblock.
    let meta_bg = ferrosys::ext::Incompat::META_BG;
    let groups = if reader.feature().incompat.contains(meta_bg) {
        1
    } else {
        reader.group_count()
    };
    let mut damaged = whole.to_vec();
    damaged[..end_of_table(&sb, desc_size, groups)].fill(LOST);
    assert!(Reader::open(Cursor::new(&damaged[..])).is_err());

    let found = copies(&mut Cursor::new(whole), &sb);
    for &(at, group) in &found {
        let mut reader = Reader::open_with(Cursor::new(&damaged[..]), &strict().superblock(at))
            .unwrap_or_else(|e| panic!("{what}: by the copy at {at}: {e}"));
        let copy = reader.superblock_copy().expect("the copy it was opened by");
        assert_eq!((copy.offset, copy.group, copy.replaced), (at, group, false));
        assert!(
            tree(&mut reader) == expected,
            "{what}: the copy at {at} reads another tree"
        );
        reader
            .verify_checksums()
            .unwrap_or_else(|e| panic!("{what}: {at}: {e}"));

        // What a scan finds is how the filesystem was read and what was lost, and no more.
        let report = reader.scan();
        let mut said: Vec<_> = report
            .anomalies()
            .iter()
            .map(|a| (a.category, a.severity))
            .collect();
        said.retain(|a| *a != (Category::GroupDescriptor, Severity::Conformance));
        said.retain(|a| *a != (Category::GroupDescriptor, Severity::Integrity));
        assert_eq!(
            said,
            [
                (Category::Superblock, Severity::Conformance),
                (Category::Superblock, Severity::Structural),
            ],
            "{what}: {at}: {:?}",
            report.anomalies()
        );
    }
    found.len()
}

#[test]
fn every_copy_of_every_layout_reads_the_tree_the_first_superblock_does() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    let meta = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
    let source = TreeBuilder::new().file(
        b"/hostname".to_vec(),
        b"host
"
        .to_vec(),
        meta,
    );
    let own = format(source, 32 << 20, o).expect("format").into_bytes();
    assert_eq!(hold_every_copy("this crate's", &own), 2, "groups 1 and 3");

    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    // Each layout with how many copies it holds, which is the format's own rule: groups 1 and
    // the powers of 3, 5 and 7, every group, or the two `sparse_super2` names.
    let layouts: &[(&str, &[&str], usize)] = &[
        ("1 KiB", &["-t", "ext4", "-b", "1024", "-g", "2048"], 4),
        ("2 KiB", &["-t", "ext4", "-b", "2048", "-g", "1024"], 4),
        ("4 KiB", &["-t", "ext4", "-b", "4096", "-g", "1024"], 2),
        (
            "a group to itself",
            &["-t", "ext4", "-b", "1024", "-g", "2048", "-G", "1"],
            4,
        ),
        (
            "32-byte descriptors",
            &["-t", "ext4", "-b", "1024", "-g", "2048", "-O", "^64bit"],
            4,
        ),
        (
            "descriptor checksums alone",
            &[
                "-t",
                "ext4",
                "-b",
                "1024",
                "-g",
                "2048",
                "-O",
                "^metadata_csum,uninit_bg",
            ],
            4,
        ),
        ("ext3", &["-t", "ext3", "-b", "1024", "-g", "2048"], 4),
        ("ext2", &["-t", "ext2", "-b", "1024", "-g", "2048"], 4),
        (
            "a copy in every group",
            &[
                "-t",
                "ext2",
                "-b",
                "1024",
                "-g",
                "2048",
                "-O",
                "^sparse_super,^resize_inode",
            ],
            7,
        ),
        (
            "sparse_super2",
            &[
                "-t",
                "ext4",
                "-b",
                "1024",
                "-g",
                "2048",
                "-O",
                "sparse_super2,^resize_inode",
            ],
            2,
        ),
        (
            "meta_bg",
            &[
                "-t",
                "ext4",
                "-b",
                "1024",
                "-g",
                "512",
                "-O",
                "meta_bg,^resize_inode",
            ],
            7,
        ),
    ];
    for (what, options, held) in layouts {
        let whole = mke2fs(dir.path(), options, "16M");
        assert_eq!(hold_every_copy(what, &whole), *held, "{what}");
    }
}

#[test]
fn a_meta_group_that_lost_its_first_descriptor_block_is_read_by_its_second_and_its_last() {
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let options = [
        "-t",
        "ext4",
        "-b",
        "1024",
        "-g",
        "512",
        "-O",
        "meta_bg,^resize_inode",
    ];
    let whole = mke2fs(dir.path(), &options, "16M");
    let expected = tree(&mut Reader::open(Cursor::new(&whole[..])).expect("open"));
    // Sixteen 64-byte descriptors to a block, so groups 0 to 15 are the first meta-group. Its
    // block is the second of group 0, after the superblock, and again of group 1, and the first
    // of group 15, which holds no superblock.
    let start = |group: usize| (1 + group * 512) * 1024;
    let (first, second, last) = (start(0) + 1024, start(1) + 1024, start(15));
    assert!(whole[first..first + 1024] == whole[second..second + 1024]);
    assert!(whole[first..first + 1024] == whole[last..last + 1024]);

    let mut damaged = whole.clone();
    damaged[..3072].fill(LOST);
    let by_group_three = strict().superblock(start(3) as u64);
    for also in [None, Some(second)] {
        if let Some(at) = also {
            damaged[at..at + 1024].fill(LOST);
        }
        let mut reader =
            Reader::open_with(Cursor::new(&damaged[..]), &by_group_three).expect("open");
        assert!(tree(&mut reader) == expected, "with {also:?} lost as well");
    }
    // With all three gone nothing says where the group is, and the fault is the descriptor's.
    damaged[last..last + 1024].fill(LOST);
    let refused = Reader::open_with(Cursor::new(&damaged[..]), &by_group_three)
        .and_then(|mut reader| reader.walk().map(|_| ()))
        .expect_err("no descriptor is left");
    let ReadError::JournalUnread { fault, .. } = refused else {
        panic!("{refused}");
    };
    assert_eq!(fault.anomaly().category, Category::GroupDescriptor);
}

#[test]
fn an_offset_that_holds_no_copy_of_this_filesystem_is_refused_under_either_policy() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    let mut image = format(TreeBuilder::new(), 32 << 20, o)
        .expect("format")
        .into_bytes();
    let copy = (1 + 8192) * 1024u64;
    // The copy's own bytes at a place it does not name: free space, block-aligned and not.
    let bytes = image[copy as usize..copy as usize + 1024].to_vec();
    for at in [12 << 20, (12 << 20) + 512] {
        image[at..at + 1024].copy_from_slice(&bytes);
    }
    // And a first superblock, which records group 0, at the byte a copy would have.
    let first = image[1024..2048].to_vec();
    let third = (1 + 3 * 8192) * 1024usize;
    image[third..third + 1024].copy_from_slice(&first);
    let len = image.len() as u64;
    for options in [strict(), lenient()] {
        for at in [
            0,
            1,
            1023,
            copy - 1024,
            copy + 1,
            copy + 1024,
            12 << 20,
            (12 << 20) + 512,
            third as u64,
            len - 1,
            len,
            u64::MAX,
        ] {
            match Reader::open_with(Cursor::new(&image[..]), &options.clone().superblock(at)) {
                Err(ReadError::NoSuperblockCopy { offset, .. }) => assert_eq!(offset, at),
                Err(other) => panic!("{at}: {other}"),
                Ok(_) => panic!("{at}: opened"),
            }
        }
        // The first superblock named by its byte is an ordinary open.
        let reader = Reader::open_with(Cursor::new(&image[..]), &options.superblock(FIRST))
            .expect("the first superblock");
        assert_eq!(reader.superblock_copy(), None);
    }
    // A damaged copy is a superblock at its place that does not hold to its checksum.
    image[copy as usize + 0x78] ^= 1;
    let refused = Reader::open_with(Cursor::new(&image[..]), &strict().superblock(copy));
    assert!(
        matches!(refused, Err(ReadError::ChecksumMismatch { .. })),
        "{:?}",
        refused.err()
    );
}

#[test]
fn a_filesystem_a_kernel_used_reads_the_same_by_a_copy_as_old_as_the_format() {
    let whole = util::unsparse(KERNEL_USED);
    let mut reader = Reader::open(Cursor::new(&whole[..])).expect("open");
    let expected = tree(&mut reader);
    assert_eq!(
        expected.len(),
        1 + 10 * 4,
        "lost+found, and the ten with three files each"
    );
    let inodes = reader.superblock().inodes_count;
    let allocation: Vec<_> = (1..=inodes)
        .map(|n| reader.inode_allocation(n).expect("sound"))
        .collect();

    // The start lost up to the end of the table, and the superblock alone.
    for lost in [0..3072, 1024..2048] {
        let table_lost = lost.end > 2048;
        let mut damaged = whole.clone();
        damaged[lost].fill(LOST);
        for group in [1u32, 3] {
            let at = (1 + u64::from(group) * 8192) * 1024;
            let options = strict().superblock(at);
            let mut reader = Reader::open_with(Cursor::new(&damaged[..]), &options).expect("open");
            assert!(tree(&mut reader) == expected, "group {group}");

            // The control that the copy is out of date: it calls groups the kernel filled
            // uninitialized, and it is what is read only where the first table is lost.
            let stale = (0..5)
                .filter(|&g| reader.group_descriptor(g).expect("a descriptor").flags & 1 != 0)
                .count();
            assert_eq!(stale, if table_lost { 4 } else { 0 }, "group {group}");

            // Each inode by its number: in use where it was, and with its record where it has
            // one. A free slot nothing was written to is free or never initialized.
            for (n, was) in (1..=inodes).zip(&allocation) {
                let is = reader
                    .inode_allocation(n)
                    .unwrap_or_else(|e| panic!("{n}: {e}"));
                let free = [InodeAllocation::Free, InodeAllocation::Uninitialized];
                assert!(
                    is == *was || (free.contains(&is) && free.contains(was)),
                    "inode {n}: {is:?}, where it was {was:?}"
                );
                if is == InodeAllocation::Uninitialized {
                    assert_eq!(reader.inode(n).expect("reads").mode, 0, "inode {n}");
                }
            }
            let found = reader.scan().anomalies().len();
            assert_eq!(found, if table_lost { 3 } else { 2 }, "group {group}");
        }
    }
}

#[test]
fn an_inode_whose_checksum_fails_is_refused_in_a_group_the_copy_calls_unused() {
    let whole = util::unsparse(KERNEL_USED);
    let mut reader = Reader::open(Cursor::new(&whole[..])).expect("open");
    const FILE: &[u8] = b"/d03/f1";
    let (number, _) = reader.lookup(FILE).expect("the file");
    let per_group = reader.superblock().inodes_per_group;
    let (group, index) = ((number - 1) / per_group, (number - 1) % per_group);
    assert!(group > 0, "a file outside the first group");
    let table = reader
        .group_descriptor(group)
        .expect("a descriptor")
        .inode_table;
    let at = (table * 1024 + u64::from(index) * 256) as usize;

    let mut damaged = whole;
    damaged[..3072].fill(LOST);
    // A byte of the modification time, which nothing but the checksum speaks for.
    damaged[at + 0x10] ^= 0x55;
    let copy = (1 + 8192) * 1024;
    let mut reader =
        Reader::open_with(Cursor::new(&damaged[..]), &strict().superblock(copy)).expect("open");
    for refused in [
        reader.lookup(FILE).map(|_| ()),
        reader.walk().map(|_| ()),
        reader.verify_checksums(),
    ] {
        assert!(
            matches!(refused, Err(ReadError::ChecksumMismatch { .. })),
            "{refused:?}"
        );
    }
    let mut reader =
        Reader::open_with(Cursor::new(&damaged[..]), &lenient().superblock(copy)).expect("open");
    let found = reader.scan();
    assert!(
        found
            .anomalies()
            .iter()
            .any(|a| a.category == Category::Inode && a.detail.contains("checksum mismatch")),
        "{:?}",
        found.anomalies()
    );
}

#[test]
fn a_filesystem_a_kernel_grew_reads_the_same_by_every_copy_it_wrote() {
    use std::io::{SeekFrom, Write};
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("grown.img");
    util::unsparse_to(KERNEL_META_BG, &path);
    let mut file = std::fs::File::open(&path).expect("open");
    let mut reader = Reader::open(&file).expect("open");
    let expected = tree(&mut reader);
    let sb = reader.superblock().clone();
    let found = copies(&mut file, &sb);
    // The powers of 3, 5 and 7 below 128 groups, and 1: the kernel wrote those past the 16 MiB
    // the filesystem began as.
    let groups: Vec<u32> = found.iter().map(|(_, group)| *group).collect();
    assert_eq!(groups, [1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open");
    out.seek(SeekFrom::Start(0)).expect("seek");
    out.write_all(&[LOST; 8192]).expect("write");
    drop(out);
    for (at, group) in found {
        let file = std::fs::File::open(&path).expect("open");
        let mut reader = Reader::open_with(file, &strict().superblock(at))
            .unwrap_or_else(|e| panic!("group {group}: {e}"));
        assert_eq!(reader.group_count(), 128);
        assert!(tree(&mut reader) == expected, "group {group}");
    }
}

/// A 32 MiB ext4 of `mke2fs` at 1 KiB blocks, whose journal `commands` were written to.
fn journaled(dir: &Path, commands: &str) -> Vec<u8> {
    mke2fs(dir, &["-t", "ext4", "-b", "1024"], "32M");
    let script = dir.join("script");
    std::fs::write(&script, commands).expect("the script");
    let out = tool("debugfs")
        .current_dir(dir)
        .args(["-w", "-f"])
        .arg(&script)
        .arg("volume.img")
        .output()
        .expect("spawn debugfs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(dir.join("volume.img")).expect("read the image")
}

#[test]
fn the_journal_says_whether_a_filesystem_opened_by_a_copy_needs_recovery() {
    if !available("mke2fs") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let copy = (1 + 8192) * 1024u64;
    // Block 20000 is free, and what is asked is what the reader presents it as.
    std::fs::write(dir.path().join("new.bin"), [0x5a; 1024]).expect("write");
    let mut image = journaled(dir.path(), "jo\njw -b 20000 new.bin\njc\n");
    let journal = {
        let mut reader = Reader::open(Cursor::new(&image[..])).expect("open");
        assert!(reader.needs_recovery());
        let table = reader.group_descriptor(0).expect("group 0").inode_table;
        (table * 1024 + 7 * 256) as usize
    };
    image[..3072].fill(LOST);

    let block = |options: &OpenOptions| {
        let mut reader = Reader::open_with(Cursor::new(&image[..]), options)?;
        let replaced = reader.superblock_copy().map(|c| c.replaced);
        Ok::<_, ReadError>((
            reader.needs_recovery(),
            replaced,
            reader.read_block(20_000)?[0],
        ))
    };
    let by = strict().superblock(copy);
    assert_eq!(
        block(&by).expect("replayed"),
        (true, Some(false), 0x5a),
        "the journal's write is read, and the copy's superblock stands"
    );
    // Unreplayed, the read is short of the journal, and refused strictly as one is by the first
    // superblock.
    let unreplayed = JournalRecovery::AsOnDisk;
    assert!(matches!(
        block(&by.clone().recovery(unreplayed)),
        Err(ReadError::NeedsRecovery)
    ));
    let on_disk = lenient().superblock(copy).recovery(unreplayed);
    assert_eq!(block(&on_disk).expect("lenient"), (true, Some(false), 0));

    // With the journal's inode lost, nothing says what is pending.
    image[journal..journal + 256].fill(LOST);
    let refused = Reader::open_with(Cursor::new(&image[..]), &by).err();
    assert!(
        matches!(refused, Some(ReadError::JournalUnread { .. })),
        "{refused:?}"
    );
    let mut reader =
        Reader::open_with(Cursor::new(&image[..]), &lenient().superblock(copy)).expect("lenient");
    assert!(!reader.needs_recovery());
    let report = reader.scan();
    assert!(
        report
            .anomalies()
            .iter()
            .any(|a| a.category == Category::Journal && a.severity == Severity::Integrity),
        "{:?}",
        report.anomalies()
    );
}

#[test]
fn a_superblock_the_journal_holds_stands_in_the_copys_place() {
    if !available("mke2fs") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    // The first superblock with another label, as the journal's newest account of the volume.
    let mut first = mke2fs(
        dir.path(),
        &[
            "-t",
            "ext4",
            "-b",
            "1024",
            "-U",
            "5f2ac1de-0000-4000-8000-000000000031",
        ],
        "32M",
    )[1024..2048]
        .to_vec();
    first[0x78..0x78 + 7].copy_from_slice(b"current");
    let sum = ferrosys::crc32c(!0, &first[..1020]);
    first[1020..].copy_from_slice(&sum.to_le_bytes());
    std::fs::write(dir.path().join("sb.bin"), &first).expect("write");
    let script = dir.path().join("script");
    std::fs::write(&script, "jo\njw -b 1 sb.bin\njc\n").expect("write");
    let out = tool("debugfs")
        .current_dir(dir.path())
        .args(["-w", "-f", "script", "volume.img"])
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success());
    let mut image = std::fs::read(dir.path().join("volume.img")).expect("read");
    image[..3072].fill(LOST);
    let copy = (1 + 8192) * 1024u64;
    let reader =
        Reader::open_with(Cursor::new(&image[..]), &strict().superblock(copy)).expect("open");
    let by = reader.superblock_copy().expect("by a copy");
    assert!(by.replaced);
    assert_eq!(by.offset, copy);
    assert_eq!(&reader.superblock().volume_name[..7], b"current");
}

#[test]
fn what_a_device_held_before_the_format_is_not_read_as_an_inode() {
    if !available("mke2fs") {
        return;
    }
    // Every byte of the device set, and none discarded: a group no file is in keeps those bytes
    // for its bitmaps and its inode table, and the copy's flags alone say it was never written.
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("used-device.img");
    std::fs::write(&path, vec![0xffu8; 32 << 20]).expect("write");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "1024", "-G", "1"])
        .args(["-E", "nodiscard,lazy_itable_init=1"])
        .arg(&path)
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut image = std::fs::read(&path).expect("read");
    image[..3072].fill(LOST);
    let mut reader = Reader::open_with(
        Cursor::new(&image[..]),
        &strict().superblock((1 + 8192) * 1024),
    )
    .expect("open");
    let sb = reader.superblock().clone();
    let descriptor = reader.group_descriptor(2).expect("group 2");
    assert_eq!(descriptor.flags & 1, 1, "group 2 has no inode in use");
    let table = descriptor.inode_table as usize * 1024;
    assert_eq!(image[table], 0xff, "and its table was not written");
    let report = reader.scan();
    assert_eq!(report.anomalies().len(), 3, "{:?}", report.anomalies());
    assert_eq!(tree(&mut reader).len(), 1, "lost+found alone");
    // Read by its number, what is there is a record that does not hold.
    let refused = reader.inode_allocation(2 * sb.inodes_per_group + 1);
    assert!(
        matches!(refused, Err(ReadError::ChecksumMismatch { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_copy_an_older_filesystem_left_opens_that_filesystem_and_names_it() {
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("volume.img");
    let format = |options: &[&str]| {
        let out = tool("mke2fs")
            .args(["-q", "-F", "-t", "ext4"])
            .args(options)
            .arg(&path)
            .arg("160M")
            .output()
            .expect("spawn mke2fs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let (older, newer) = ("5f2ac1de-0000-4000-8000-0000000000aa", [0xbb; 16]);
    format(&["-b", "1024", "-U", older]);
    let newer_text = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    format(&["-b", "4096", "-E", "nodiscard", "-U", newer_text]);
    let mut image = std::fs::read(&path).expect("read");
    image[..8192].fill(LOST);
    // Each says block group 1, and the byte is what tells them apart.
    let mut opened = Vec::new();
    for at in [(1 + 8192) * 1024u64, 32768 * 4096] {
        let reader =
            Reader::open_with(Cursor::new(&image[..]), &lenient().superblock(at)).expect("open");
        assert_eq!(reader.superblock_copy().expect("by a copy").group, 1);
        opened.push(reader.superblock().uuid);
    }
    assert_eq!(opened[0][15], 0xaa);
    assert_eq!(opened[1], newer);
}

#[test]
fn a_filesystem_stored_in_another_is_opened_from_where_it_begins() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    let meta = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
    let inner = TreeBuilder::new().file(
        b"/inner".to_vec(),
        b"inside
"
        .to_vec(),
        meta,
    );
    let mut inner = format(inner, 16 << 20, o).expect("format").into_bytes();
    inner[..3072].fill(LOST);
    // The stored filesystem begins 3 MiB in, and its copy lies one group past that.
    let begins = 3u64 << 20;
    let mut device = vec![0u8; begins as usize];
    device.extend_from_slice(&inner);
    let copy = (1 + 8192) * 1024u64;
    let refused = Reader::open_with(
        Cursor::new(&device[..]),
        &strict().superblock(begins + copy),
    )
    .err();
    assert!(
        matches!(refused, Some(ReadError::NoSuperblockCopy { .. })),
        "{refused:?}"
    );
    let options = strict().base(begins).superblock(copy);
    let mut reader = Reader::open_with(Cursor::new(&device[..]), &options).expect("open");
    let (_, inode) = reader.lookup(b"/inner").expect("the file");
    assert_eq!(reader.read_data(&inode).expect("reads"), b"inside\n");
}

#[test]
fn a_damaged_copy_is_an_answer_or_an_error_and_never_a_panic() {
    if !available("mke2fs") {
        return;
    }
    // Small, so each case is a whole read: groups of 512 blocks, and the copy in group 1.
    let dir = tempfile::tempdir().expect("temp dir");
    let mut image = mke2fs(
        dir.path(),
        &["-t", "ext4", "-b", "1024", "-g", "512", "-N", "128"],
        "4M",
    );
    image[..3072].fill(LOST);
    let copy = (1 + 512) * 1024usize;
    let options = lenient()
        .limits(ferrosys::Limits::new().max_file_bytes(1 << 16))
        .superblock(copy as u64);
    let (mut opened, mut refused) = (0, 0);
    // Every byte of the superblock's fields and of the eight descriptors after it, each set to
    // its complement and with its lowest bit turned.
    for at in (copy..copy + 0x280).chain(copy + 1024..copy + 1024 + 8 * 64) {
        for turn in [0xff, 0x01] {
            image[at] ^= turn;
            match Reader::open_with(Cursor::new(&image[..]), &options) {
                Err(_) => refused += 1,
                Ok(mut reader) => {
                    opened += 1;
                    let _ = reader.scan();
                    let _ = reader.verify_checksums();
                    if let Ok(entries) = reader.walk() {
                        for entry in entries.iter().take(8) {
                            let _ = reader.read_data(&entry.inode);
                        }
                    }
                    for number in 0..40 {
                        let _ = reader.inode_allocation(number);
                    }
                }
            }
            image[at] ^= turn;
        }
    }
    assert!(opened > 500 && refused > 50, "{opened} and {refused}");
}

/// What [`superblock_copies`] finds in the whole of `src`.
fn found<R: Read + Seek>(src: R) -> SuperblockCopies {
    superblock_copies(src, &DetectOptions::new()).expect("the source has a length")
}

/// The copies of each filesystem found, by its label, as the byte and the group of each.
fn places(found: &SuperblockCopies) -> Vec<(String, Vec<(u64, u32)>)> {
    found
        .filesystems
        .iter()
        .map(|filesystem| {
            let name = ferrosys::ext::ondisk::unpadded(&filesystem.superblock.volume_name);
            let at = filesystem.copies.iter().map(|c| (c.offset, c.group));
            (String::from_utf8_lossy(name).into_owned(), at.collect())
        })
        .collect()
}

#[test]
fn every_copy_the_usual_layouts_place_is_found_and_opens_its_filesystem() {
    if !available("mke2fs") {
        return;
    }
    // One size of block to a case, long enough for several copies, and `bigalloc`, whose groups
    // are sixteen times as long. Each image is sparse, and only its metadata is written.
    let cases: &[(&str, &[&str], u64)] = &[
        ("1 KiB", &["-t", "ext4", "-b", "1024"], 1 << 30),
        ("2 KiB", &["-t", "ext4", "-b", "2048"], 2 << 30),
        ("4 KiB", &["-t", "ext4", "-b", "4096"], 8 << 30),
        ("ext3", &["-t", "ext3", "-b", "4096"], 8 << 30),
        ("ext2", &["-t", "ext2", "-b", "1024"], 1 << 30),
        (
            "bigalloc",
            &["-t", "ext4", "-b", "4096", "-O", "bigalloc"],
            24 << 30,
        ),
    ];
    let dir = tempfile::tempdir().expect("temp dir");
    std::thread::scope(|scope| {
        for (i, (what, options, size)) in cases.iter().enumerate() {
            let path = dir.path().join(format!("{i}.img"));
            scope.spawn(move || {
                std::fs::File::create(&path)
                    .and_then(|file| file.set_len(*size))
                    .expect("a sparse file");
                let out = tool("mke2fs")
                    .args(["-q", "-F", "-N", "2048", "-L", what])
                    .args(["-E", "lazy_itable_init=1,lazy_journal_init=1"])
                    .args(*options)
                    .arg(&path)
                    .output()
                    .expect("spawn mke2fs");
                let said = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{what}: {said}");
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .expect("open");
                let reader = Reader::open(&file).expect("open");
                let (sb, profile) = (reader.superblock().clone(), reader.profile());
                // Every group is looked at for the control, which goes by the magic alone.
                let expected = copies(&mut file, &sb);
                assert!(expected.len() >= 4, "{what}: {expected:?}");
                let whole = found(&file);
                assert_eq!(places(&whole), [(what.to_string(), expected.clone())]);

                // The same with the start lost, and each opens the filesystem.
                file.seek(std::io::SeekFrom::Start(0)).expect("seek");
                std::io::Write::write_all(&mut file, &[LOST; 8192]).expect("write");
                let lost = found(&file);
                assert_eq!(lost, whole, "{what}");
                let [filesystem] = &lost.filesystems[..] else {
                    panic!("{what}: one filesystem")
                };
                assert_eq!(filesystem.profile, profile, "{what}");
                assert_eq!(filesystem.len_bytes(), Some(*size), "{what}");
                for copy in &filesystem.copies {
                    let options = lenient().superblock(copy.offset);
                    let reader = Reader::open_with(&file, &options).expect("open");
                    assert_eq!(reader.superblock_copy(), Some(*copy), "{what}");
                    assert_eq!(reader.superblock().uuid, sb.uuid, "{what}");
                }
            });
        }
    });
}

/// Where the last group would be too short to hold its tables, the pinned `mke2fs` makes every
/// group shorter, so the copies are not where a full group's are.
#[test]
fn the_copies_of_a_filesystem_with_shortened_groups_are_found() {
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("short.img");
    let mut lengths = Vec::new();
    for (kib, copies_held) in [(131_076u64, 1), (133_120, 1), (262_148, 1), (393_220, 2)] {
        let size = kib * 1024;
        let _ = std::fs::remove_file(&path);
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(size))
            .expect("a sparse file");
        let out = tool("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-b", "4096", "-L", "short"])
            .args(["-E", "lazy_itable_init=1,lazy_journal_init=1"])
            .arg(&path)
            .output()
            .expect("spawn mke2fs");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{kib} KiB: {said}");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open");
        let sb = Reader::open(&file).expect("open").superblock().clone();
        lengths.push(sb.blocks_per_group);
        let expected = copies(&mut file, &sb);
        assert_eq!(expected.len(), copies_held, "{kib} KiB: {expected:?}");
        file.seek(std::io::SeekFrom::Start(0)).expect("seek");
        std::io::Write::write_all(&mut file, &[LOST; 8192]).expect("write");
        let lost = found(&file);
        assert_eq!(places(&lost), [("short".to_string(), expected)]);
    }
    assert!(lengths.iter().all(|&l| l < 32768), "{lengths:?}");
}

#[test]
fn a_filesystem_a_kernel_grew_is_one_filesystem_by_every_copy() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("grown.img");
    util::unsparse_to(KERNEL_META_BG, &path);
    let mut file = std::fs::File::open(&path).expect("open");
    let sb = Reader::open(&file).expect("open").superblock().clone();
    let expected = copies(&mut file, &sb);
    assert_eq!(expected.len(), 10);
    let found = found(&file);
    assert_eq!(found.filesystems.len(), 1);
    assert_eq!(places(&found)[0].1, expected);
}

/// A medium formatted twice, whose start was then lost, with the older filesystem's copies among
/// the newer's.
#[test]
fn the_copies_of_two_filesystems_are_told_apart() {
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("volume.img");
    std::fs::File::create(&path)
        .and_then(|file| file.set_len(1 << 30))
        .expect("a sparse file");
    let mut expected = Vec::new();
    for (label, block) in [("older", "1024"), ("newer", "4096")] {
        let out = tool("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-E", "nodiscard", "-N", "2048"])
            .args(["-L", label, "-b", block])
            .arg(&path)
            .output()
            .expect("spawn mke2fs");
        assert!(out.status.success());
        let mut file = std::fs::File::open(&path).expect("open");
        let sb = Reader::open(&file).expect("open").superblock().clone();
        expected.push((label.to_string(), copies(&mut file, &sb)));
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open");
    std::io::Write::write_all(&mut (&file), &[LOST; 1 << 16]).expect("write");
    let found = found(std::fs::File::open(&path).expect("open"));
    let places = places(&found);
    // The newer one wrote where some of the older's were, and what is left of it is named.
    assert_eq!(places.len(), 2, "{places:?}");
    assert_eq!(places[1], expected[1]);
    assert_eq!(places[0].0, "older");
    assert!(!places[0].1.is_empty());
    assert!(places[0].1.iter().all(|at| expected[0].1.contains(at)));
}

#[test]
fn what_is_no_copy_of_a_filesystem_that_begins_in_the_region_is_not_found() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    let whole = format(TreeBuilder::new(), 32 << 20, o)
        .expect("format")
        .into_bytes();
    let (one, three) = ((1 + 8192) * 1024usize, (1 + 3 * 8192) * 1024usize);
    let expected = [(one as u64, 1), (three as u64, 3)];
    assert_eq!(places(&found(Cursor::new(&whole[..])))[0].1, expected);

    // A copy that does not hold to its checksum, and one whose own fields put it elsewhere.
    let mut image = whole.clone();
    image[one + 0x78] ^= 1;
    image.copy_within(1024..2048, three);
    assert_eq!(found(Cursor::new(&image[..])).filesystems, []);

    // A copy the region ends inside of, one byte short of all of it.
    let options = DetectOptions::new().len(one as u64 + 1023);
    let short = superblock_copies(Cursor::new(&whole[..]), &options).expect("a length");
    assert_eq!(short, SuperblockCopies::default());
    let options = DetectOptions::new().len(one as u64 + 1024);
    let held = superblock_copies(Cursor::new(&whole[..]), &options).expect("a length");
    assert_eq!(places(&held)[0].1, expected[..1]);

    // A filesystem stored in the region is not one that begins there, wherever its copies fall:
    // at the byte another layout has one, here. From where it does begin its copies are found.
    for begins in [3usize << 20, three - one] {
        let mut device = vec![0u8; begins];
        device.extend_from_slice(&whole);
        assert_eq!(found(Cursor::new(&device[..])).filesystems, [], "{begins}");
        let options = DetectOptions::new().base(begins as u64);
        let held = superblock_copies(Cursor::new(&device[..]), &options).expect("a length");
        assert_eq!(places(&held)[0].1, expected, "{begins}");
    }
}

/// A source whose reads fail over one range of bytes, as a disk's over a bad sector do.
struct BadSector<'a> {
    inner: Cursor<&'a [u8]>,
    bad: std::ops::Range<u64>,
}

impl Read for BadSector<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.inner.position();
        if at < self.bad.end && at + buf.len() as u64 > self.bad.start {
            return Err(std::io::Error::other("a bad sector"));
        }
        self.inner.read(buf)
    }
}

impl Seek for BadSector<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn a_place_whose_read_fails_is_named_and_the_rest_are_read() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    let image = format(TreeBuilder::new(), 32 << 20, o)
        .expect("format")
        .into_bytes();
    let (one, three) = ((1 + 8192) * 1024u64, (1 + 3 * 8192) * 1024u64);
    let source = BadSector {
        inner: Cursor::new(&image),
        bad: one + 512..one + 1024,
    };
    let found = found(source);
    assert_eq!(found.unread, [one]);
    assert_eq!(places(&found)[0].1, [(three, 3)]);
}

/// A copy with any one field wrong is found where it still opens its filesystem, and nowhere
/// else: what is offered to a caller is what an open takes.
#[test]
fn a_copy_that_is_found_is_one_that_opens() {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = Profile::Ext2.feature_set().with_block_size(1024);
    let mut image = format(TreeBuilder::new(), 16 << 20, o)
        .expect("format")
        .into_bytes();
    let copy = (1 + 8192) * 1024usize;
    let (mut held, mut refused) = (0, 0);
    for at in copy..copy + 0x280 {
        for turn in [0xff, 0x01] {
            image[at] ^= turn;
            let found = found(Cursor::new(&image[..]));
            let options = lenient().superblock(copy as u64);
            let opened = Reader::open_with(Cursor::new(&image[..]), &options).is_ok();
            assert_eq!(!found.filesystems.is_empty(), opened, "{:#x}", at - copy);
            if opened {
                held += 1
            } else {
                refused += 1
            }
            image[at] ^= turn;
        }
    }
    assert!(held > 500 && refused > 20, "{held} and {refused}");
}
