//! The foreign-image gate: filesystems this crate did **not** create.
//!
//! Every other gate formats with this crate and then checks the result — with
//! `e2fsck`, with `dumpe2fs`, or by reading it back. That proves the writer, and it
//! proves the reader against exactly one formatter's output: our own. It cannot catch a
//! reader that assumes something only our writer does, because nothing it reads was made
//! by anyone else.
//!
//! So these gates run the oracle the other way round. `mke2fs` builds the filesystem,
//! `e2fsck` certifies it healthy, and then the [`Reader`] must agree — both that it finds
//! nothing wrong with it and that it can actually read what is in it. A clean scan and a
//! readable filesystem are independent properties, and asserting only the first would
//! miss a reader that reports no anomalies about a tree it cannot follow.
//!
//! The matrix covers the seams where "what `mke2fs` writes" and "what this crate writes"
//! diverge: the inode size (and so whether an inode has an extended area at all), the
//! block size, the mapping (extent tree or classic block map), and whether the
//! filesystem carries checksums at all.
//!
//! These shell out to `e2fsprogs` with no crate binding. Each gate declares the tool it
//! needs and, when that tool is absent, prints a loud banner and returns rather than
//! asserting success — a skipped gate is reported, never silently green.

#![cfg(feature = "ext")]

mod util;

use std::collections::BTreeMap;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use ferrosys::ext::ondisk::Inode;
use ferrosys::ext::{OpenOptions, Profile, ReadError, ReadPolicy, Reader, Severity, Xattr};
use ferrosys::{Acl, AclEntry, AclQualifier};
use util::{available, e2fsck_clean, tool};

/// The contents of a file in the source tree, keyed by its path in the image.
const HOSTNAME: &[u8] = b"ferrosys\n";
const FSTAB: &[u8] = b"PARTUUID=abc / ext4 errors=remount-ro 0 1\n";

/// A file large enough to need more than the twelve direct block pointers at every
/// block size in the matrix, so the classic map's *indirect* levels are exercised and
/// not just its direct ones. At a 1 KiB block that is 12 KiB of direct mapping, so 64
/// KiB reaches into the single-indirect block.
const BIG_LEN: usize = 64 * 1024;

fn big_file() -> Vec<u8> {
    // A pattern, not zeros: a hole and a mapped block full of zeros read back the same,
    // so zeros would not prove the mapping was followed.
    (0..BIG_LEN).map(|i| (i % 251) as u8).collect()
}

/// Build the source tree `mke2fs -d` ingests: a merged-`/usr` layout like a Debian root
/// filesystem, a file that outgrows the direct block pointers, and a symlink cycle.
fn build_tree(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::symlink;
    std::fs::create_dir_all(root.join("etc"))?;
    std::fs::create_dir_all(root.join("usr/lib/modules/6.1.0"))?;
    std::fs::create_dir_all(root.join("usr/bin"))?;
    std::fs::write(root.join("etc/hostname"), HOSTNAME)?;
    std::fs::write(root.join("etc/fstab"), FSTAB)?;
    std::fs::write(root.join("usr/lib/modules/6.1.0/ext4.ko"), big_file())?;
    std::fs::write(root.join("usr/bin/sh"), b"#!/bin/sh\n")?;
    // Merged `/usr`: the links that make `/lib/modules` unreachable without following one.
    symlink("usr/lib", root.join("lib"))?;
    symlink("usr/bin", root.join("bin"))?;
    // A relative link that ascends, which is the shape `/usr/lib64` has on every
    // multiarch distribution: resolving it means leaving `/usr` and coming back down.
    symlink("../lib", root.join("usr/lib64"))?;
    // A cycle, so a resolution that does not bound itself hangs instead of failing.
    symlink("loop_b", root.join("loop_a"))?;
    symlink("loop_a", root.join("loop_b"))?;
    Ok(())
}

/// How many entries `/bigdir` holds. With 200-byte names four pack into a 1 KiB leaf,
/// so 800 of them fill roughly 200 leaf blocks — more than a one-level 1 KiB root
/// indexes (123), so `e2fsck -D` grows a two-level tree to hold them.
const HTREE_ENTRIES: usize = 800;

/// Build a source tree of one large directory, `/bigdir`, whose entries have long
/// names. `mke2fs -d` writes it linear; `e2fsck -D` reindexes it into a hash tree.
fn build_htree_tree(root: &Path) -> std::io::Result<()> {
    let bigdir = root.join("bigdir");
    std::fs::create_dir_all(&bigdir)?;
    for i in 0..HTREE_ENTRIES {
        // Long names mean few entries per leaf, so the directory reaches many leaves —
        // and so an interior index level — without needing hundreds of thousands of
        // files.
        let name = String::from_utf8(htree_name(i)).expect("an ASCII name");
        std::fs::write(bigdir.join(name), b"")?;
    }
    Ok(())
}

/// The 200-byte name of entry `i`: `entry-NNNN` padded to length with `x`.
fn htree_name(i: usize) -> Vec<u8> {
    let mut name = format!("entry-{i:04}").into_bytes();
    name.resize(200, b'x');
    name
}

/// One filesystem to build with `mke2fs` and read back.
struct Case {
    /// What makes this case worth running.
    what: &'static str,
    /// `-t`: `ext2`, `ext3`, or `ext4`.
    fs_type: &'static str,
    /// `-b`: bytes per block.
    block_size: u32,
    /// `-I`: bytes per inode.
    inode_size: u32,
    /// `-O`: feature overrides, if any.
    features: &'static str,
}

/// The cases are named individually so a test that builds on one — the ext2 case for
/// its bare block map, the default case for its checksums — names it, and a reordering
/// of the matrix cannot silently retarget that test at a different filesystem.
const DEFAULT_EXT4: Case = Case {
    what: "the mke2fs default: extent-mapped, checksummed, 256-byte inodes. \
           Its reserved inodes carry no i_checksum_hi, which is every real ext4.",
    fs_type: "ext4",
    block_size: 4096,
    inode_size: 256,
    features: "",
};

const SMALL_INODE_EXT4: Case = Case {
    what: "128-byte inodes: no extended area at all, so no i_extra_isize, \
           no creation time, no sub-second timestamps, and no i_checksum_hi",
    fs_type: "ext4",
    block_size: 1024,
    inode_size: 128,
    features: "",
};

const EXT2: Case = Case {
    what: "ext2: every inode is block-mapped, and there are no checksums to \
           find anything wrong with",
    fs_type: "ext2",
    block_size: 1024,
    inode_size: 256,
    features: "",
};

const EXT3: Case = Case {
    what: "ext3: block-mapped like ext2, but with a journal — whose inode is \
           block-mapped too",
    fs_type: "ext3",
    block_size: 1024,
    inode_size: 256,
    features: "",
};

const NO_CSUM_EXT4: Case = Case {
    what: "ext4 without metadata_csum: the checksums are gone but the extent \
           trees remain",
    fs_type: "ext4",
    block_size: 2048,
    inode_size: 256,
    features: "^metadata_csum",
};

const BIG_INODE_EXT4: Case = Case {
    what: "512-byte inodes: an extended area larger than the one this crate \
           writes, so the inline attribute region is a different size",
    fs_type: "ext4",
    block_size: 4096,
    inode_size: 512,
    features: "",
};

const UNINIT_BG_EXT4: Case = Case {
    what: "ext4 with uninit_bg in place of metadata_csum: the group descriptors carry a \
           crc16, and groups past the first are marked uninitialized",
    fs_type: "ext4",
    block_size: 1024,
    inode_size: 256,
    features: "^metadata_csum,uninit_bg",
};

const BIGALLOC_EXT4: Case = Case {
    what: "ext4 with bigalloc: blocks are allocated in clusters of sixteen, so a group's \
           blocks are sixteen times what its block bitmap indexes",
    fs_type: "ext4",
    block_size: 4096,
    inode_size: 256,
    features: "bigalloc",
};

/// The matrix. Each case is here because it stresses a seam the others do not.
const CASES: &[Case] = &[
    DEFAULT_EXT4,
    SMALL_INODE_EXT4,
    EXT2,
    EXT3,
    NO_CSUM_EXT4,
    BIG_INODE_EXT4,
    UNINIT_BG_EXT4,
    BIGALLOC_EXT4,
];

/// Build one case with `mke2fs -d` and return the image path (kept alive by `dir`).
fn mke2fs(case: &Case, tree: &Path, dir: &Path) -> PathBuf {
    let image = dir.join(format!(
        "{}-b{}-i{}.img",
        case.fs_type, case.block_size, case.inode_size
    ));
    let mut cmd = tool("mke2fs");
    cmd.args(["-q", "-F", "-t", case.fs_type])
        .args(["-b", &case.block_size.to_string()])
        .args(["-I", &case.inode_size.to_string()])
        .arg("-d")
        .arg(tree)
        // Fixed, so a failure reproduces.
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("32M");
    if !case.features.is_empty() {
        cmd.args(["-O", case.features]);
    }
    let out = cmd.output().expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed for {}: {}",
        case.what,
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

/// Open an image and assert the scan finds nothing an image `e2fsck` calls clean should
/// not have. Returns the reader, so the caller can go on to read the filesystem.
fn scan_clean(path: &Path, what: &str) -> Reader<std::fs::File> {
    let file = std::fs::File::open(path).expect("open image");
    let mut reader = Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient))
        .unwrap_or_else(|e| panic!("{what}: open: {e}"));
    let report = reader.scan();
    let bad: Vec<_> = report
        .anomalies()
        .iter()
        .filter(|a| a.severity >= Severity::Integrity)
        .collect();
    assert!(
        bad.is_empty(),
        "{what}: e2fsck calls this filesystem clean, but scan() reports {} anomalies:\n{}",
        bad.len(),
        bad.iter()
            .map(|a| format!("  [{:?}/{:?}] {}", a.severity, a.category, a.detail))
            .collect::<Vec<_>>()
            .join("\n")
    );
    reader
}

/// Read the tree back through the reader and assert it is the one that went in.
///
/// This is the half a scan cannot cover: a reader that cannot follow an inode's mapping
/// can still report no anomalies about it, so the filesystem is read, not just checked.
fn read_back(reader: &mut Reader<std::fs::File>, what: &str) {
    let expect = |r: &mut Reader<std::fs::File>, path: &[u8], want: &[u8]| {
        let (_, inode) = r
            .lookup(path)
            .unwrap_or_else(|e| panic!("{what}: lookup({}): {e}", String::from_utf8_lossy(path)));
        let got = r
            .read_data(&inode)
            .unwrap_or_else(|e| panic!("{what}: read({}): {e}", String::from_utf8_lossy(path)));
        assert_eq!(
            got,
            want,
            "{what}: contents of {} differ",
            String::from_utf8_lossy(path)
        );
    };

    expect(reader, b"/etc/hostname", HOSTNAME);
    expect(reader, b"/etc/fstab", FSTAB);

    // The file that outgrows the direct block pointers. On ext2 and ext3 this is the
    // single-indirect level of the classic map; on ext4 it is an extent.
    expect(reader, b"/usr/lib/modules/6.1.0/ext4.ko", &big_file());

    // The same file through the merged-`/usr` symlink: unreachable without following it,
    // and the single most important path on a root filesystem that will not boot.
    expect(reader, b"/lib/modules/6.1.0/ext4.ko", &big_file());

    // And through a relative link that ascends, which is what `/usr/lib64` is on a
    // multiarch distribution: the target leaves the directory holding the link, so a
    // resolution that could not ascend would find nothing under any of them.
    expect(reader, b"/usr/lib64/modules/6.1.0/ext4.ko", &big_file());
    // The same ascent written by the caller rather than stored in the image.
    expect(
        reader,
        b"/usr/bin/../lib/modules/6.1.0/ext4.ko",
        &big_file(),
    );

    // The link resolves to the same inode as the path through it.
    let (direct, _) = reader
        .lookup(b"/usr/lib/modules")
        .expect("lookup /usr/lib/modules");
    let (linked, _) = reader.lookup(b"/lib/modules").expect("lookup /lib/modules");
    assert_eq!(
        direct, linked,
        "{what}: /lib/modules is not /usr/lib/modules"
    );

    // An ascent reaches the same inode whether it came out of a link or out of the path,
    // and a run of them at the root stays there rather than naming anything outside the
    // image.
    for path in [
        &b"/usr/lib64/modules"[..],
        b"/usr/bin/../lib/modules",
        b"/usr/lib/../lib/modules",
        b"/../usr/lib/modules",
        b"/usr/lib/modules/../../../usr/lib/modules",
    ] {
        let (ascended, _) = reader
            .lookup(path)
            .unwrap_or_else(|e| panic!("{what}: lookup({}): {e}", String::from_utf8_lossy(path)));
        assert_eq!(
            direct,
            ascended,
            "{what}: {} is not /usr/lib/modules",
            String::from_utf8_lossy(path)
        );
    }

    // Without following, the link is the link.
    let (_, link) = reader
        .lookup_no_follow(b"/lib")
        .expect("lookup_no_follow /lib");
    assert_eq!(
        link.mode & 0o170000,
        0o120000,
        "{what}: /lib is not a symlink"
    );
    assert_eq!(
        reader.read_symlink(&link).expect("read link"),
        b"usr/lib",
        "{what}: /lib points somewhere unexpected"
    );

    // A cycle terminates rather than hanging.
    assert!(
        matches!(
            reader.lookup(b"/loop_a"),
            Err(ferrosys::ext::ReadError::SymlinkLoop { .. })
        ),
        "{what}: a symlink cycle did not terminate as a loop"
    );

    // And the whole tree walks.
    let paths: Vec<Vec<u8>> = reader
        .walk()
        .unwrap_or_else(|e| panic!("{what}: walk: {e}"))
        .into_iter()
        .map(|e| e.path)
        .collect();
    for want in [
        &b"/etc/hostname"[..],
        b"/usr/lib/modules/6.1.0/ext4.ko",
        b"/lib",
    ] {
        assert!(
            paths.iter().any(|p| p == want),
            "{what}: walk() did not yield {}",
            String::from_utf8_lossy(want)
        );
    }
}

/// The negative control for the block-map walk.
///
/// A walk that cannot fail is worth no more than not walking at all: either way the scan
/// reports a clean bill of health about a mapping it never really checked. Break one
/// pointer in an otherwise healthy ext2 and the scan must say so.
#[test]
fn the_scan_faults_a_corrupt_block_map() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");

    // The ext2 case: every inode is block-mapped, and there are no checksums, so the
    // mapping is the *only* thing a scan has to go on.
    let image = mke2fs(&EXT2, &tree, dir.path());
    let mut bytes = std::fs::read(&image).expect("read image");

    // Locate /etc/hostname's inode on disk, then point its first block outside the
    // filesystem. e2fsck must object, and so must the scan.
    let offset = {
        let file = std::fs::File::open(&image).expect("open");
        let mut r =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let (number, _) = r.lookup(b"/etc/hostname").expect("lookup");
        let sb = r.superblock();
        let (ipg, isize, bs) = (
            sb.inodes_per_group,
            sb.inode_size as u64,
            r.feature().block_size as u64,
        );
        let group = (number - 1) / ipg;
        let index = u64::from((number - 1) % ipg);
        let table = r.group_descriptor(group).expect("desc").inode_table;
        (table * bs + index * isize) as usize
    };
    // i_block[0] is at 0x28; a block number far past a 32 MiB filesystem.
    let bogus = 0x00ff_ffffu32.to_le_bytes();
    bytes[offset + 0x28..offset + 0x2c].copy_from_slice(&bogus);
    std::fs::write(&image, &bytes).expect("write back");

    assert!(
        e2fsck_clean(&image).is_err(),
        "the corruption is not corruption: e2fsck still calls this image clean, \
         so this control proves nothing"
    );

    let file = std::fs::File::open(&image).expect("open");
    let mut r =
        Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
    let report = r.scan();
    assert!(
        !report.is_clean(),
        "scan() reported a clean bill of health for a block map pointing outside \
         the filesystem — the walk has no teeth"
    );
    // The stray pointer is filed against the inode that holds the map — /etc/hostname is
    // a regular file — not the superblock, which is intact.
    assert!(
        report
            .anomalies()
            .iter()
            .any(|a| a.category == ferrosys::ext::Category::Inode),
        "an out-of-range block-map pointer must be filed against its inode"
    );
    assert!(
        r.lookup(b"/etc/hostname")
            .and_then(|(_, i)| r.read_data(&i))
            .is_err(),
        "and reading through the broken map must fail rather than return something"
    );
}

#[test]
fn bigalloc_at_a_one_kibibyte_block_is_named_and_refused() {
    // At a 1024-byte block, bigalloc puts the first data block at 0 and the descriptor table
    // in block 2. Detection names the filesystem, and an open refuses the layout by name
    // rather than calling a sound superblock malformed.
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let image = dir.path().join("bigalloc-1k.img");
    let out = tool("mke2fs")
        .args([
            "-q", "-F", "-t", "ext4", "-b", "1024", "-C", "16384", "-O", "bigalloc",
        ])
        .arg(&image)
        .arg("64M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let file = std::fs::File::open(&image).expect("open the image");
    assert_eq!(
        ferrosys::detect(file).expect("detection"),
        ferrosys::Filesystem::Ext(Profile::Ext4)
    );
    let file = std::fs::File::open(&image).expect("open the image");
    assert!(matches!(
        Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)),
        Err(ReadError::UnsupportedLayout { .. })
    ));
}

#[test]
fn an_uninit_bg_descriptor_is_held_to_its_crc16() {
    // Under `uninit_bg` a descriptor's checksum is a crc16, and its flags are what say a
    // group holds no inode in use. One flag set by a single flipped bit hides every inode of
    // the group from a scan, so the checksum is what reports it.
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");
    let image = mke2fs(&UNINIT_BG_EXT4, &tree, dir.path());
    let clean = std::fs::read(&image).expect("read the image");
    let mut reader = Reader::open(std::io::Cursor::new(clean.clone())).expect("it opens");
    assert_eq!(reader.verify_checksums(), Ok(()), "every crc16 holds");
    // Group 0's descriptor opens the block after the superblock's, and `bg_flags` is the
    // word at 0x12 of it. Group 0 holds the root, so it is never uninitialized.
    let flags = 2048 + 0x12;
    assert_eq!(clean[flags] & 1, 0, "group 0 is initialized");
    let mut flipped = clean;
    flipped[flags] |= 1;
    let mut reader = Reader::open(std::io::Cursor::new(flipped)).expect("it opens");
    assert!(
        matches!(
            reader.verify_checksums(),
            Err(ReadError::ChecksumMismatch {
                object: "group descriptor",
                index: 0,
                ..
            })
        ),
        "the flipped flag breaks group 0's crc16"
    );
    let report = reader.scan();
    let details: Vec<&str> = report
        .anomalies()
        .iter()
        .map(|a| a.detail.as_str())
        .collect();
    assert!(
        details
            .iter()
            .any(|d| d.contains("group descriptor") && d.contains("checksum")),
        "{details:?}"
    );
    assert!(
        details
            .iter()
            .any(|d| d.contains("in a group its descriptor marks as holding no inode in use")),
        "the root is in the group: {details:?}"
    );
}

#[test]
fn mke2fs_formatted_images_read_clean() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");

    for case in CASES {
        let what = case.what;
        let image = mke2fs(case, &tree, dir.path());
        e2fsck_clean(&image)
            .unwrap_or_else(|e| panic!("{what}: mke2fs built an image e2fsck rejects:\n{e}"));

        let mut reader = scan_clean(&image, what);

        // The reader labels the image with the family `mke2fs -t` built it as: extent-mapped
        // ext4 (checksums or not), block-mapped ext3 with its journal, and journal-free ext2.
        let expected = match case.fs_type {
            "ext2" => Profile::Ext2,
            "ext3" => Profile::Ext3,
            "ext4" => Profile::Ext4,
            other => panic!("{what}: no expected profile for fs_type {other}"),
        };
        assert_eq!(
            reader.profile(),
            expected,
            "{what}: the reader classified a `mke2fs -t {}` image as {:?}",
            case.fs_type,
            reader.profile()
        );

        read_back(&mut reader, what);

        // The room the shared surface reports is the room the baseline's own reader reports.
        let header = util::tool("dumpe2fs")
            .arg("-h")
            .arg(&image)
            .output()
            .expect("run dumpe2fs");
        let header = String::from_utf8_lossy(&header.stdout).into_owned();
        let field = |name: &str| -> u64 {
            header
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or_else(|| panic!("{what}: dumpe2fs reports `{name}`"))
        };
        // In bytes, since the unit is the cluster under bigalloc and dumpe2fs counts blocks.
        let usage = ferrosys::FsTree::usage(&mut reader).expect("the room");
        let block = u64::from(case.block_size);
        assert_eq!(
            (usage.unit * usage.total, usage.unit * usage.free),
            (block * field("Block count:"), block * field("Free blocks:")),
            "{what}: the bytes the filesystem holds and leaves free"
        );
    }
}

/// A filesystem whose group descriptors are split into meta-groups, which this crate reads
/// and never writes.
///
/// With `meta_bg` each run of groups whose descriptors fill one block keeps that block at the
/// start of its own first group, with copies in its second and last. A reader following the
/// contiguous table instead reads every group past the first meta-group from blocks that hold
/// something else entirely. Each case is held three ways: `e2fsck` calls it clean, a strict
/// open and a scan find nothing, and every group's descriptor names the bitmaps and the inode
/// table `dumpe2fs` reads for that group. The last is what holds where it matters most, on a
/// filesystem without checksums, where a descriptor read from the wrong place has no checksum
/// to fail.
struct MetaBgCase {
    what: &'static str,
    block_size: u32,
    size: &'static str,
    /// `-O`, where the case asks for `meta_bg` rather than leaving `mke2fs` to choose it.
    features: &'static str,
}

const META_BG_CASES: &[MetaBgCase] = &[
    MetaBgCase {
        what: "1 KiB blocks and 64-byte descriptors, sixteen groups to a meta-group: four \
               whole meta-groups and a fifth whose last group is past the end",
        block_size: 1024,
        size: "600M",
        features: "meta_bg,^resize_inode",
    },
    MetaBgCase {
        what: "32-byte descriptors, so a meta-group is twice as many groups",
        block_size: 1024,
        size: "600M",
        features: "meta_bg,^resize_inode,^64bit",
    },
    MetaBgCase {
        what: "4 KiB blocks, sixty-four groups to a meta-group",
        block_size: 4096,
        size: "20G",
        features: "meta_bg,^resize_inode",
    },
    MetaBgCase {
        what: "no checksums, so only the descriptors' own contents say whether they were read \
               from the right place",
        block_size: 2048,
        size: "3G",
        features: "meta_bg,^resize_inode,^metadata_csum",
    },
    MetaBgCase {
        what: "sparse_super2, whose two copies are in group 1 and the last group: at this size \
               the last group opens a meta-group, which sparse_super would never give a copy, so \
               its descriptor block follows one",
        block_size: 1024,
        size: "520M",
        features: "meta_bg,^resize_inode,sparse_super2",
    },
    MetaBgCase {
        what: "the size where mke2fs turns meta_bg on by itself, because the contiguous table \
               would no longer fit in a block group",
        block_size: 1024,
        size: "800G",
        features: "^has_journal",
    },
];

/// Every group's block bitmap, inode bitmap, and first inode-table block, as `dumpe2fs`
/// prints them.
fn dumped_group_metadata(image: &Path) -> Vec<(u64, u64, u64)> {
    let out = tool("dumpe2fs")
        .arg(image)
        .output()
        .expect("spawn dumpe2fs");
    assert!(out.status.success(), "dumpe2fs failed");
    let text = String::from_utf8_lossy(&out.stdout);
    let at = |line: &str, field: &str| -> Option<u64> {
        let rest = line.trim().strip_prefix(field)?;
        rest.split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    let mut groups: Vec<(u64, u64, u64)> = Vec::new();
    for line in text.lines() {
        // `Group 7: (Blocks ...`, and not the header's `Group descriptor size:`.
        if line
            .strip_prefix("Group ")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        {
            groups.push((0, 0, 0));
        } else if let Some(last) = groups.last_mut() {
            if let Some(b) = at(line, "Block bitmap at ") {
                last.0 = b;
            } else if let Some(b) = at(line, "Inode bitmap at ") {
                last.1 = b;
            } else if let Some(b) = at(line, "Inode table at ") {
                last.2 = b;
            }
        }
    }
    groups
}

/// Hold every group descriptor the reader parses to what `dumpe2fs` reads for that group.
fn descriptors_agree_with_dumpe2fs(reader: &mut Reader<std::fs::File>, image: &Path, what: &str) {
    let dumped = dumped_group_metadata(image);
    assert_eq!(
        dumped.len(),
        reader.group_count() as usize,
        "{what}: dumpe2fs and the reader count different groups"
    );
    for (group, want) in dumped.iter().enumerate() {
        let desc = reader
            .group_descriptor(group as u32)
            .unwrap_or_else(|e| panic!("{what}: descriptor {group}: {e}"));
        assert_eq!(
            (desc.block_bitmap, desc.inode_bitmap, desc.inode_table),
            *want,
            "{what}: group {group}'s descriptor is not the one dumpe2fs reads"
        );
    }
}

#[test]
fn meta_bg_filesystems_read_clean() {
    if !available("mke2fs") || !available("e2fsck") || !available("dumpe2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");

    for case in META_BG_CASES {
        let what = case.what;
        let image = dir.path().join("meta.img");
        let _ = std::fs::remove_file(&image);
        let out = tool("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-O", case.features])
            .args(["-b", &case.block_size.to_string()])
            .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
            .arg("-d")
            .arg(&tree)
            .arg(&image)
            .arg(case.size)
            .output()
            .expect("spawn mke2fs");
        assert!(
            out.status.success(),
            "{what}: mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        e2fsck_clean(&image)
            .unwrap_or_else(|e| panic!("{what}: mke2fs built an image e2fsck rejects:\n{e}"));

        let file = std::fs::File::open(&image).expect("open image");
        let mut reader =
            Reader::open(file).unwrap_or_else(|e| panic!("{what}: a strict open: {e}"));
        assert!(
            reader
                .feature()
                .incompat
                .contains(ferrosys::ext::Incompat::META_BG),
            "{what}: the image does not carry meta_bg, so the case tests nothing"
        );
        let report = reader.scan();
        assert!(report.is_clean(), "{what}: {:?}", report.anomalies());
        descriptors_agree_with_dumpe2fs(&mut reader, &image, what);
        read_back(&mut reader, what);
    }
}

/// A filesystem a Linux kernel converted to `meta_bg` as it grew it online, which is the one
/// way a filesystem in use comes to have the layout.
///
/// This crate formatted a 16 MiB ext4 at 4 KiB blocks with no reserved descriptor blocks, and
/// the ext4 driver of Linux 7.1 grew it to 16 GiB through the pinned `resize2fs`. One
/// descriptor block covers 64 groups and the filesystem needed two, so the kernel converted
/// it: groups 0 to 63 keep the contiguous table it had, and groups 64 to 127 are a meta-group
/// whose block sits in groups 64, 65, and 127. The superblock records that split as
/// `s_first_meta_bg = 1`, which counts meta-groups rather than groups.
///
/// Stored without its zero blocks, as [`util::unsparse`] reads it.
const KERNEL_META_BG: &[u8] = include_bytes!("fixtures/ext4-kernel-meta-bg.sparse");

#[test]
fn a_filesystem_a_kernel_converted_to_meta_bg_reads_clean() {
    // A 16 GiB filesystem, so it is read from a sparse file rather than from memory.
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("kernel-meta-bg.img");
    util::unsparse_to(KERNEL_META_BG, &path);
    let mut reader =
        Reader::open(std::fs::File::open(&path).expect("open")).expect("a strict open");
    assert!(
        reader
            .feature()
            .incompat
            .contains(ferrosys::ext::Incompat::META_BG)
    );
    assert_eq!(reader.superblock().first_meta_bg, 1);
    assert_eq!(reader.group_count(), 128);
    let report = reader.scan();
    assert!(report.is_clean(), "{:?}", report.anomalies());
    reader.verify_checksums().expect("every checksum verifies");
    assert!(reader.walk().is_ok());

    // Where the pinned tools are, they read every descriptor where this reader does.
    if !available("dumpe2fs") || !available("e2fsck") {
        return;
    }
    e2fsck_clean(&path).expect("the kernel's filesystem checks clean");
    let mut reader = Reader::open(std::fs::File::open(&path).expect("open")).expect("open");
    descriptors_agree_with_dumpe2fs(&mut reader, &path, "kernel-converted meta_bg");
}

/// The negative control for the meta-group placement: the descriptor block a meta-group keeps
/// in its first group is the one read, and the copies in its second and last are not.
///
/// A copy is not compared with the block it copies, and on purpose: a kernel updates the
/// primary as the filesystem changes and leaves the copies as they were, so on a filesystem
/// that has been used the two differ in every free count and checksum while `e2fsck` calls it
/// clean. Damage in a copy is therefore not reported, and damage in the block read is.
#[test]
fn a_damaged_meta_group_block_is_reported_and_a_damaged_copy_is_not() {
    if !available("mke2fs") || !available("dumpe2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let image = dir.path().join("meta.img");
    let out = tool("mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "1024",
            "-O",
            "meta_bg,^resize_inode",
        ])
        .arg(&image)
        .arg("600M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let clean = std::fs::read(&image).expect("read the image");

    // Sixteen 64-byte descriptors to a 1 KiB block, so groups 32 to 47 are meta-group 2. Its
    // block is the first block of group 32, which carries no superblock copy, and its copies
    // open groups 33 and 47.
    let group_start = |g: usize| (1 + g * 8192) * 1024;
    let scan = |bytes: &[u8]| {
        let mut r = Reader::open_with(
            std::io::Cursor::new(bytes),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("a lenient open");
        let groups: Vec<u32> = r
            .scan()
            .anomalies()
            .iter()
            .filter_map(|a| a.location.group)
            .collect();
        (groups, r.verify_checksums())
    };

    let mut damaged = clean.clone();
    damaged[group_start(32) + 3 * 64] ^= 0xff;
    let (groups, verified) = scan(&damaged);
    assert!(groups.contains(&35), "the scan names group 35: {groups:?}");
    assert!(
        matches!(
            verified,
            Err(ferrosys::ext::ReadError::ChecksumMismatch { .. })
        ),
        "the strict verifier refuses it: {verified:?}"
    );

    for copy in [33, 47] {
        let mut damaged = clean.clone();
        damaged[group_start(copy) + 3 * 64] ^= 0xff;
        let (groups, verified) = scan(&damaged);
        assert!(
            groups.is_empty(),
            "a copy in group {copy} was read: {groups:?}"
        );
        assert!(verified.is_ok(), "{verified:?}");
    }
}

/// A re-identification of a filesystem with `meta_bg`, which no writer here produces.
///
/// The rewrite patches every superblock copy and the journal's superblock, and `meta_bg`
/// moves neither: the superblock copies sit in the groups `sparse_super` names whatever the
/// descriptors do, as `dumpe2fs` shows. So the image is accepted, and the copies the rewrite
/// reached are the ones a checker reads.
#[test]
fn a_meta_bg_filesystem_takes_a_new_identity() {
    if !available("mke2fs") || !available("e2fsck") || !available("dumpe2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let image = dir.path().join("meta.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "1024"])
        .args(["-O", "meta_bg,^resize_inode,metadata_csum_seed"])
        .arg(&image)
        .arg("600M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut change = ferrosys::ext::IdentityChange::new();
    change.uuid = Some([0x6d; 16]);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("open for rewriting");
    let report = ferrosys::ext::rewrite_identity(&mut file, &change).expect("rewrite");
    drop(file);
    // Groups 0, 1, 3, 5, 7, 9, 25, 27, and 49 of seventy-five.
    assert_eq!(report.superblocks, 9, "every copy sparse_super places");
    e2fsck_clean(&image).expect("a re-identified meta_bg image checks clean");
    for block in [8193u64, 401_409] {
        let out = tool("dumpe2fs")
            .args(["-o", &format!("superblock={block}"), "-o", "blocksize=1024"])
            .arg("-h")
            .arg(&image)
            .output()
            .expect("spawn dumpe2fs");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("6d6d6d6d-6d6d-6d6d-6d6d-6d6d6d6d6d6d"),
            "the copy at block {block} kept the old UUID:\n{text}"
        );
    }

    // Under sparse_super2 the copies are the two groups the superblock names, and a rewrite
    // that went by sparse_super would look for one in group 3 and find none.
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "1024"])
        .args([
            "-O",
            "meta_bg,^resize_inode,sparse_super2,metadata_csum_seed",
        ])
        .arg(&image)
        .arg("520M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("open for rewriting");
    let report = ferrosys::ext::rewrite_identity(&mut file, &change).expect("rewrite");
    drop(file);
    assert_eq!(report.superblocks, 3, "groups 0, 1, and 64");
    e2fsck_clean(&image).expect("a re-identified sparse_super2 image checks clean");
}

/// Two filesystems the pinned `mke2fs` formats whose UUID is theirs to keep: one whose group
/// descriptors each carry a crc16 over it, and one declaring `stable_inodes`, whose UUID
/// `ext4(5)` says `tune2fs` will not change.
///
/// Neither shows in the features a reader refuses, so what holds them is that the image is
/// byte for byte what it was after the refusal, and that a label is still one to give them.
#[test]
fn a_foreign_filesystem_keeps_a_uuid_that_is_not_the_rewrites_to_move() {
    use ferrosys::ext::IdentityError;
    if !available("mke2fs") || !available("e2fsck") || !available("tune2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");
    let stable = Case {
        what: "ext4 with stable_inodes",
        fs_type: "ext4",
        block_size: 4096,
        inode_size: 256,
        features: "stable_inodes",
    };
    for case in [&UNINIT_BG_EXT4, &stable] {
        let what = case.what;
        let image = mke2fs(case, &tree, dir.path());
        e2fsck_clean(&image).unwrap_or_else(|e| panic!("{what}: {e}"));
        let before = std::fs::read(&image).expect("read the image");
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&image)
                .expect("open for rewriting")
        };

        let mut change = ferrosys::ext::IdentityChange::new();
        change.uuid = Some([0x6d; 16]);
        change.volume_name = Some(*b"relabelled\0\0\0\0\0\0");
        let err = ferrosys::ext::rewrite_identity(&mut open(), &change)
            .expect_err("a UUID that is not the rewrite's to move");
        if std::ptr::eq(case, &stable) {
            assert!(matches!(err, IdentityError::UuidIsStable), "{what}: {err}");
            // As the tool that edits a filesystem in place answers.
            let out = tool("tune2fs")
                .args(["-U", "6d6d6d6d-6d6d-6d6d-6d6d-6d6d6d6d6d6d"])
                .arg(&image)
                .output()
                .expect("spawn tune2fs");
            assert!(!out.status.success(), "{what}: tune2fs moved it");
        } else {
            assert!(
                matches!(err, IdentityError::UuidWouldInvalidateDescriptors),
                "{what}: {err}"
            );
        }
        assert!(
            std::fs::read(&image).expect("read the image") == before,
            "{what}: the refusal wrote"
        );

        change.uuid = None;
        ferrosys::ext::rewrite_identity(&mut open(), &change)
            .unwrap_or_else(|e| panic!("{what}: a label alone: {e}"));
        e2fsck_clean(&image).unwrap_or_else(|e| panic!("{what}: relabelled: {e}"));
        let mut reader = Reader::open(std::fs::File::open(&image).expect("open the image"))
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(reader.verify_checksums(), Ok(()), "{what}");
    }
}

/// A filesystem that has been *used*, not merely formatted.
///
/// A freshly formatted image leaves untouched every field only a running kernel writes.
/// A repair tool never sees one of those: it is pointed at filesystems that have been
/// mounted, written to, and have failed. Those carry `l_i_version`, which the kernel
/// bumps on every inode update, and the superblock error record, which it fills in on any
/// error — neither of which this crate models.
///
/// `debugfs` sets them, recomputing the checksums through `libext2fs` as the kernel would,
/// so `e2fsck` still calls the image clean. A reader that recomputes a checksum from its
/// own model of the object rather than from the object's bytes zeroes every field it does
/// not model, and rejects the whole filesystem.
#[test]
fn a_used_filesystem_reads_clean() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");

    let image = mke2fs(&DEFAULT_EXT4, &tree, dir.path());

    // `l_i_version` on an ordinary inode, and the kernel's superblock error record.
    for request in [
        "sif <12> version 42",
        "ssv error_count 3",
        "ssv mount_opts errors=remount-ro",
        "ssv last_orphan 11",
    ] {
        let out = tool("debugfs")
            .args(["-w", "-R", request])
            .arg(&image)
            .output()
            .expect("spawn debugfs");
        // debugfs exits 0 even when the command it was given failed, so its success
        // proves nothing; e2fsck below is what certifies the image is still healthy.
        assert!(out.status.success(), "debugfs did not run: {request}");
    }

    e2fsck_clean(&image).unwrap_or_else(|e| {
        panic!("debugfs left the image damaged, so this gate proves nothing:\n{e}")
    });

    let mut reader = scan_clean(&image, "a used filesystem");
    read_back(&mut reader, "a used filesystem");
}

/// A hash-indexed directory grown by another tool, deep enough to have interior nodes.
///
/// `mke2fs -d` writes every directory linear, so no gate above reads a foreign hash
/// tree at all. `e2fsck -D` reindexes one, and it grows the tree the way the kernel
/// does: it fills leaf blocks first and allocates an interior index node only when the
/// level above overflows, so the interior nodes land at *high* logical blocks while the
/// low blocks are leaves. This crate's own writer places interior nodes right after the
/// root instead. A reader that decided a block's role from its position — interior if
/// low, leaf if high — would check the leaves with the index-node tail and the index
/// nodes with the leaf tail, and reject this healthy directory as corrupt. Following the
/// index down from the root instead reads either layout, and this is the only gate that
/// covers the foreign one.
#[test]
fn a_foreign_two_level_htree_reads_clean() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_htree_tree(&tree).expect("build the htree source tree");

    // A 1 KiB block keeps the two-level threshold low; `-N` provides an inode per entry
    // (the default inode count for a filesystem this small would not).
    let image = dir.path().join("htree.img");
    let out = tool("mke2fs")
        .args([
            "-q", "-F", "-t", "ext4", "-b", "1024", "-I", "256", "-N", "4096",
        ])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("64M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed to build the htree source: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `-D` reindexes the linear /bigdir into a hash tree. It reports the optimization as
    // a modification, so a clean (0) or corrected (1) exit is expected; the `e2fsck -fn`
    // pass that follows is the certificate that the tree it wrote is healthy.
    let opt = tool("e2fsck")
        .args(["-f", "-y", "-D"])
        .arg(&image)
        .output()
        .expect("spawn e2fsck -D");
    assert!(
        matches!(opt.status.code(), Some(0 | 1)),
        "e2fsck -D did not optimize the directory (exit {:?}):\n{}",
        opt.status.code(),
        String::from_utf8_lossy(&opt.stdout)
    );
    e2fsck_clean(&image)
        .unwrap_or_else(|e| panic!("e2fsck -D left the reindexed directory unhealthy:\n{e}"));

    // The reader agrees the tree is clean...
    let mut reader = scan_clean(&image, "a foreign two-level htree");

    // ...over a directory that is provably two-level: a one-level 1 KiB root indexes at
    // most 123 leaves, so a directory spanning more than 124 blocks (root plus leaves)
    // must have grown an interior level. If `e2fsck` ever stopped doing so, this asserts
    // rather than silently testing a one-level tree the position rule handles anyway.
    let (_, dir_inode) = reader.lookup(b"/bigdir").expect("lookup /bigdir");
    let block_count = dir_inode.size / 1024;
    assert!(
        block_count > 124,
        "e2fsck built a {block_count}-block index, not the two-level tree this gate \
         exists to read"
    );

    // ...and can follow it: every name that went in comes back out of the foreign index.
    let names: std::collections::BTreeSet<Vec<u8>> = reader
        .read_dir(&dir_inode)
        .expect("read_dir /bigdir")
        .into_iter()
        .filter(|e| e.name != b"." && e.name != b"..")
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names.len(),
        HTREE_ENTRIES,
        "the reader recovered {} of {HTREE_ENTRIES} names from the foreign index",
        names.len()
    );
    assert!(
        names.contains(&htree_name(HTREE_ENTRIES - 1)),
        "a known name is missing from the foreign index"
    );

    // And a lookup through the index e2fsprogs built finds every one of them, and nothing
    // that is not there.
    for name in &names {
        let mut path = b"/bigdir/".to_vec();
        path.extend_from_slice(name);
        reader.lookup(&path).unwrap_or_else(|e| {
            panic!(
                "{} is listed and not found through the index: {e}",
                String::from_utf8_lossy(name)
            )
        });
    }
    let mut absent = b"/bigdir/".to_vec();
    absent.extend_from_slice(&htree_name(HTREE_ENTRIES));
    assert!(
        reader.lookup(&absent).is_err(),
        "a name past the last one put in was found"
    );
}

/// A two-level directory index a Linux kernel built, one name at a time.
///
/// `mke2fs` 1.47.0 formatted an 8 MiB ext4 at 1 KiB blocks with no journal, and the ext4
/// driver of Linux 7.1 then linked 600 names of 200 bytes and sixteen more into one directory
/// and removed every fifth of the 600. Four names fill a leaf, so the kernel grew an interior
/// level. Twelve of the sixteen share one hash, more than a leaf holds, so the kernel split the
/// run and marked the next leaf's hash continued. The other four hash to the end of the hash
/// space or the value below it. Every name is a hard link to `/htree/target`, which keeps the
/// image's live blocks to its directory.
///
/// Stored without its zero blocks, as [`util::unsparse`] reads it.
const KERNEL_HTREE: &[u8] = include_bytes!("fixtures/ext4-kernel-htree.sparse");

/// A source in memory that counts the reads it is asked for.
struct Counted {
    inner: std::io::Cursor<Vec<u8>>,
    reads: std::rc::Rc<std::cell::Cell<usize>>,
}

impl std::io::Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(buf)
    }
}

impl std::io::Seek for Counted {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn a_kernel_built_two_level_index_finds_every_name_through_it() {
    let image = util::unsparse(KERNEL_HTREE);
    let mut reader =
        Reader::open(std::io::Cursor::new(image)).expect("the kernel's filesystem opens strictly");
    // The scan holds every name to the leaf its hash leads to, so a clean one says the
    // kernel's index and this crate's hash agree on where every name belongs.
    let report = reader.scan();
    assert!(report.is_clean(), "{:?}", report.anomalies());

    let (target, _) = reader.lookup(b"/htree/target").expect("the target");
    let (_, dir) = reader.lookup(b"/htree/big").expect("the directory");
    assert!(
        dir.size / 1024 > 124,
        "a {}-block directory is not past what one 1 KiB root indexes",
        dir.size / 1024
    );
    let names: Vec<Vec<u8>> = reader
        .read_dir(&dir)
        .expect("the listing")
        .into_iter()
        .map(|e| e.name)
        .filter(|name| name != b"." && name != b"..")
        .collect();
    assert_eq!(names.len(), 480 + 16, "the names the kernel left");
    let tagged = |tag: &[u8]| names.iter().filter(|n| n.starts_with(tag)).count();
    assert_eq!((tagged(b"run-"), tagged(b"eos-")), (12, 4));

    for name in &names {
        let mut path = b"/htree/big/".to_vec();
        path.extend_from_slice(name);
        let (ino, _) = reader.lookup(&path).unwrap_or_else(|e| {
            panic!(
                "{} is listed and not found through the index: {e}",
                String::from_utf8_lossy(name)
            )
        });
        assert_eq!(ino, target, "{}", String::from_utf8_lossy(name));
    }
    // Through the index: one more name costs a handful of reads, where the directory is over a
    // hundred and twenty blocks long and reading it whole would ask for each.
    let reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let mut counted = Reader::open(Counted {
        inner: std::io::Cursor::new(util::unsparse(KERNEL_HTREE)),
        reads: std::rc::Rc::clone(&reads),
    })
    .expect("the kernel's filesystem opens strictly");
    let mut path = b"/htree/big/".to_vec();
    path.extend_from_slice(&names[names.len() / 2]);
    counted.lookup(b"/htree/big").expect("the directory");
    let before = reads.get();
    counted.lookup(&path).expect("the name");
    let cost = reads.get() - before;
    assert!(cost < 20, "one lookup asked for {cost} reads");

    // And the names the kernel removed are not found.
    for i in (0..=600).step_by(5) {
        let mut name = format!("n{i:04}-").into_bytes();
        name.resize(200, b'x');
        let mut path = b"/htree/big/".to_vec();
        path.extend_from_slice(&name);
        assert!(
            reader.lookup(&path).is_err(),
            "n{i:04} was removed and is found"
        );
    }
}

/// A directory entry that begins in the last twelve bytes of its block.
///
/// A block *without* `metadata_csum` has no checksum tail: the kernel tiles real
/// entries across the whole block, so a legitimate final entry can begin at exactly
/// `block_size - 12`. A reader that reserves those twelve bytes — as every block this
/// crate writes does have — stops one entry short and drops it, and the file vanishes
/// from `read_dir`, `walk`, and `lookup` with no error and no anomaly. `mke2fs -d`
/// tiles a directory but rarely lands an entry there, so this rewrites one to a valid
/// tiling with its last entry in the final twelve bytes and certifies it with e2fsck
/// before reading it back.
#[test]
fn a_final_dir_entry_in_the_last_twelve_bytes_is_read() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("probe")).expect("mkdir probe");
    std::fs::write(tree.join("probe/z"), b"tail\n").expect("write probe/z");

    // ext2, 1 KiB blocks: no checksums, block-mapped, and a one-block directory that is
    // simple to rewrite by hand.
    let image = dir.path().join("tail.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext2", "-b", "1024", "-I", "256"])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("16M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Locate /probe (its inode number and its single data block) and /probe/z's inode.
    let (probe_no, probe_block, z_no, block_size) = {
        let file = std::fs::File::open(&image).expect("open");
        let mut r =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let (probe_no, probe) = r.lookup(b"/probe").expect("lookup /probe");
        let (z_no, _) = r.lookup(b"/probe/z").expect("lookup /probe/z");
        // ext2 is block-mapped, so i_block[0] is the directory's first data block.
        let block = u32::from_le_bytes(probe.block[0..4].try_into().unwrap());
        (probe_no, block, z_no, r.feature().block_size as usize)
    };
    assert!(
        probe_block != 0,
        "the directory has no data block to rewrite"
    );

    // Rewrite /probe's block to a valid tiling: "." and ".." at the front, one unused
    // slot spanning the middle, and "z" as the final entry beginning at block_size - 12.
    let mut bytes = std::fs::read(&image).expect("read image");
    let base = probe_block as usize * block_size;
    {
        let block = &mut bytes[base..base + block_size];
        block.fill(0);
        put_dirent(block, 0, probe_no, 12, FT_DIR, b"."); // self
        put_dirent(block, 12, 2, 12, FT_DIR, b".."); // parent is root (inode 2)
        // An unused slot (inode 0) spanning the gap, as a deleted entry leaves behind.
        put_dirent(block, 24, 0, (block_size - 36) as u16, 0, b"");
        // The real entry, its first byte at block_size - 12.
        put_dirent(block, block_size - 12, z_no, 12, FT_REG, b"z");
    }
    std::fs::write(&image, &bytes).expect("write back");

    // The crafted directory is a valid ext2 directory, not corruption: e2fsck must agree.
    e2fsck_clean(&image).unwrap_or_else(|e| {
        panic!("the crafted directory is not a valid tiling, so this gate proves nothing:\n{e}")
    });

    // The reader must return `z` — the entry a twelve-byte-tail assumption would drop.
    let file = std::fs::File::open(&image).expect("open");
    let mut r =
        Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
    let (_, probe) = r.lookup(b"/probe").expect("lookup /probe");
    let names: Vec<Vec<u8>> = r
        .read_dir(&probe)
        .expect("read_dir /probe")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.iter().any(|n| n == b"z"),
        "read_dir dropped the final entry in the last twelve bytes of the block; \
         it returned {:?}",
        names
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect::<Vec<_>>()
    );
    // And it resolves, with the contents that went in.
    let (found, z) = r
        .lookup(b"/probe/z")
        .expect("the final entry does not resolve");
    assert_eq!(found, z_no, "resolved to the wrong inode");
    assert_eq!(r.read_data(&z).expect("read z"), b"tail\n");
}

/// A directory entry whose name a real ext4 filesystem could not hold — one carrying a
/// path separator.
///
/// A filename holds neither `/` nor NUL (POSIX.1-2017, XBD 3.170 "Filename"), and the
/// pinned `e2fsck` faults a directory entry holding either (asserted below). A crafted image
/// can hold one anyway, and a reader that built a path from it would let
/// `../../etc/cron.d/evil` out of the tree and into an extractor. The reader instead flags such a name as a structural anomaly and builds
/// no path from it: `scan` reports it, and `walk` skips it. This crafts the name (mke2fs
/// cannot write one) and checks both.
#[test]
fn a_directory_entry_name_that_traverses_is_flagged_and_never_walked() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("probe")).expect("mkdir probe");
    std::fs::write(tree.join("probe/z"), b"payload\n").expect("write probe/z");

    let image = dir.path().join("hostile.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext2", "-b", "1024", "-I", "256"])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("16M")
        .output()
        .expect("spawn mke2fs");
    assert!(out.status.success(), "mke2fs failed");

    let (probe_no, probe_block, z_no, block_size) = {
        let file = std::fs::File::open(&image).expect("open");
        let mut r =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let (probe_no, probe) = r.lookup(b"/probe").expect("lookup /probe");
        let (z_no, _) = r.lookup(b"/probe/z").expect("lookup /probe/z");
        let block = u32::from_le_bytes(probe.block[0..4].try_into().unwrap());
        (probe_no, block, z_no, r.feature().block_size as usize)
    };

    // Rewrite /probe with an entry literally named "a/b/../evil": "." and ".." at the
    // front, then the hostile entry, then an unused slot filling the block.
    const HOSTILE: &[u8] = b"a/b/../evil";
    let mut bytes = std::fs::read(&image).expect("read image");
    {
        let base = probe_block as usize * block_size;
        let block = &mut bytes[base..base + block_size];
        block.fill(0);
        put_dirent(block, 0, probe_no, 12, FT_DIR, b".");
        put_dirent(block, 12, 2, 12, FT_DIR, b"..");
        let rec = (8 + HOSTILE.len()).next_multiple_of(4);
        put_dirent(block, 24, z_no, rec as u16, FT_REG, HOSTILE);
        let filler = 24 + rec;
        put_dirent(block, filler, 0, (block_size - filler) as u16, 0, b"");
    }
    std::fs::write(&image, &bytes).expect("write back");

    // The pinned checker faults the name, and the same entry with a NUL in its place.
    assert!(
        e2fsck_clean(&image).is_err(),
        "e2fsck accepts a name holding `/`"
    );
    {
        let mut nul = bytes.clone();
        let at = probe_block as usize * block_size + 24 + 8 + 1;
        assert_eq!(nul[at], b'/');
        nul[at] = 0;
        let copy = dir.path().join("nul.img");
        std::fs::write(&copy, &nul).expect("write the NUL copy");
        assert!(
            e2fsck_clean(&copy).is_err(),
            "e2fsck accepts a name holding NUL"
        );
    }

    let file = std::fs::File::open(&image).expect("open");
    let mut r =
        Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");

    // The scan reports the hostile name as a structural fault filed against /probe.
    let report = r.scan();
    assert!(
        report
            .anomalies()
            .iter()
            .any(|a| a.location.inode == Some(probe_no)
                && a.category == ferrosys::ext::Category::Directory
                && a.severity == Severity::Structural),
        "scan did not flag the traversing directory-entry name; it reported: {:?}",
        report
            .anomalies()
            .iter()
            .map(|a| a.detail.clone())
            .collect::<Vec<_>>()
    );

    // And no walked path is built from the hostile name at all: the entry is skipped, not
    // turned into a traversing member path an extractor would honor.
    //
    // The assertion is against the *inode*, not against a substring of the name. A reader
    // that sanitized `a/b/../evil` down to `evil` and yielded `/probe/evil` would carry no
    // `a/b` and would pass a substring check while having done the one thing this gate
    // exists to forbid: turning a name the kernel calls impossible into a walked path.
    // The name's only entry points at `z_no`, so a walked path reaching that inode is a
    // path built from it. `/probe/z` itself was replaced, so nothing legitimate does.
    let paths = r.walk().expect("walk");
    let from_hostile: Vec<_> = paths
        .iter()
        .filter(|e| e.number == z_no)
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .collect();
    assert!(
        from_hostile.is_empty(),
        "walk() yielded a path built from the traversing name: {from_hostile:?}"
    );
}

/// A filesystem whose in-use inodes are scattered, not numbered densely from one.
///
/// A fresh format fills inodes densely, but a live filesystem does not: the allocator
/// spreads new files across block groups, so the first inode of a later group is in use
/// while lower numbers are free. A scan that assumes `inodes_count - free_inodes_count`
/// in-use inodes numbered from one never reaches the scattered ones, so their checksums,
/// extent trees, and directory tails go unchecked while the report still reads "clean."
/// This builds the scattered layout with debugfs — fill a group, spill into the next,
/// then free the bridge — and proves the scan reaches an inode stranded above the dense
/// cutoff by faulting it once its checksum is broken.
#[test]
fn a_scattered_inode_above_the_dense_cutoff_is_scanned() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let image = dir.path().join("scattered.img");
    let src = dir.path().join("src");
    std::fs::write(&src, b"scattered\n").expect("write src");

    // Small groups (-g) and few inodes per group (-N) so a handful of files fill the
    // first group and spill into the second.
    let out = tool("mke2fs")
        .args([
            "-q", "-F", "-t", "ext4", "-b", "1024", "-g", "1024", "-N", "64", "-I", "256",
        ])
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("4M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Twelve files fill the first group and spill into the second; freeing the first ten
    // leaves the last two stranded in the later group, above where the dense count reaches.
    let fill: String = (1..=12)
        .map(|i| format!("write {} f{i}\n", src.display()))
        .collect();
    run_debugfs(&image, dir.path(), "fill.txt", &fill);
    let del: String = (1..=10).map(|i| format!("rm f{i}\n")).collect();
    run_debugfs(&image, dir.path(), "del.txt", &del);

    // debugfs maintains the bitmaps and counts through libext2fs, so the scattered image
    // is valid: e2fsck must agree before the reader is asked to scan it.
    e2fsck_clean(&image).unwrap_or_else(|e| {
        panic!("the scattered image is not valid, so this proves nothing:\n{e}")
    });

    // Locate the stranded inode, and confirm it really is above the dense cutoff.
    let (high_no, cutoff, offset) = {
        let file = std::fs::File::open(&image).expect("open");
        let mut r =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let (high_no, _) = r.lookup(b"/f12").expect("lookup /f12 (the stranded file)");
        let sb = r.superblock();
        let cutoff = sb.inodes_count.saturating_sub(sb.free_inodes_count);
        let ipg = sb.inodes_per_group;
        let isize = u64::from(sb.inode_size);
        let bs = u64::from(r.feature().block_size);
        let group = (high_no - 1) / ipg;
        let index = u64::from((high_no - 1) % ipg);
        let table = r.group_descriptor(group).expect("desc").inode_table;
        (high_no, cutoff, (table * bs + index * isize) as usize)
    };
    assert!(
        high_no > cutoff,
        "the stranded inode {high_no} is within the dense cutoff {cutoff}, so the \
         fill-spill-delete did not scatter it and this gate proves nothing"
    );

    // The pristine scattered image reads clean.
    scan_clean(&image, "a scattered filesystem");

    // Break the stranded inode's checksum. A scan that reaches it faults it against that
    // inode; a scan that stops at the dense cutoff never sees the corruption at all.
    let mut bytes = std::fs::read(&image).expect("read image");
    // i_atime is at inode offset 0x08 — inside the inode checksum's coverage, and clear
    // of every field the parse depends on.
    bytes[offset + 0x08] ^= 0xff;
    std::fs::write(&image, &bytes).expect("write back");

    let file = std::fs::File::open(&image).expect("open");
    let mut r =
        Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
    let report = r.scan();
    assert!(
        report
            .anomalies()
            .iter()
            .any(|a| a.location.inode == Some(high_no) && a.severity >= Severity::Integrity),
        "scan did not fault the corrupted inode {high_no} scattered above the dense \
         cutoff {cutoff}; a dense-from-one enumeration never reaches it. It reported: {:?}",
        report
            .anomalies()
            .iter()
            .map(|a| a.detail.clone())
            .collect::<Vec<_>>()
    );
}

/// Run a multi-command `debugfs` script against `image`. debugfs exits zero even when a
/// command it was given failed, so a passing status proves only that it ran; the
/// `e2fsck` that follows is what certifies the result.
fn run_debugfs(image: &Path, dir: &Path, name: &str, script: &str) {
    let script_path = dir.join(name);
    std::fs::write(&script_path, script).expect("write debugfs script");
    let out = tool("debugfs")
        .args(["-w", "-f"])
        .arg(&script_path)
        .arg(image)
        .output()
        .expect("spawn debugfs");
    assert!(
        out.status.success(),
        "debugfs did not run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The on-disk file-type byte for a directory and a regular file (the `filetype`
/// feature, which the vendored config enables).
const FT_DIR: u8 = 2;
const FT_REG: u8 = 1;

/// Write one `struct ext4_dir_entry_2` into `block` at `off`.
fn put_dirent(block: &mut [u8], off: usize, inode: u32, rec_len: u16, file_type: u8, name: &[u8]) {
    block[off..off + 4].copy_from_slice(&inode.to_le_bytes());
    block[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
    block[off + 6] = name.len() as u8;
    block[off + 7] = file_type;
    block[off + 8..off + 8 + name.len()].copy_from_slice(name);
}

/// Sparse files, whose logical size and logical offsets outrun the filesystem.
///
/// A hole costs no block, so a file's size can exceed the filesystem it lives on and a
/// valid extent can sit at a logical offset past the last physical block. A reader that
/// bounds a *logical* range by the *physical* block count reads both wrong: it truncates
/// the oversized file's tail to zero-length and rejects the high-offset extent as out of
/// range — silent-wrong-reads of an image e2fsck calls clean. `mke2fs -d` writes these
/// directly, so no crafting is needed: a `truncate`d all-hole file larger than the
/// filesystem, and a marker written at a block past its last.
#[test]
fn sparse_files_read_to_their_full_logical_size() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    // Both mapping kinds: extent-mapped ext4 and block-mapped ext2.
    for (fs_type, block_size) in [("ext4", 4096u32), ("ext2", 1024u32)] {
        sparse_case(fs_type, block_size);
    }
}

/// `mke2fs -d` under `inline_data` writes a source file that is all zeros as an inline inode
/// recording the file's whole length over the sixty zero bytes of its block area, whatever
/// the length, and `e2fsck` passes it. The bytes past what the inode stores read as zeros,
/// which is what the source file held.
#[test]
fn an_inline_file_longer_than_what_it_stores_reads_zeros_to_its_size() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("mkdir tree");
    // A hole and written zeros, each past the sixty bytes an inode's block area holds, one
    // of them past a block as well, and a file whose content is all stored.
    let lengths: [(&str, u64); 3] = [("hole100", 100), ("zeros100", 100), ("hole5000", 5000)];
    std::fs::File::create(tree.join("hole100"))
        .and_then(|f| f.set_len(100))
        .expect("hole100");
    std::fs::write(tree.join("zeros100"), [0u8; 100]).expect("zeros100");
    std::fs::File::create(tree.join("hole5000"))
        .and_then(|f| f.set_len(5000))
        .expect("hole5000");
    std::fs::write(tree.join("real"), b"hello").expect("real");
    let case = Case {
        what: "inline_data, with all-zero files written inline at their whole length",
        fs_type: "ext4",
        block_size: 1024,
        inode_size: 256,
        features: "inline_data",
    };
    let image = mke2fs(&case, &tree, dir.path());
    e2fsck_clean(&image).unwrap_or_else(|e| panic!("e2fsck rejected mke2fs's image: {e}"));

    let mut reader = scan_clean(&image, case.what);
    assert!(
        reader.scan().is_clean(),
        "a filesystem e2fsck passes has nothing to report: {:?}",
        reader.scan().anomalies()
    );
    for (name, length) in lengths {
        let path = format!("/{name}");
        let (_, inode) = reader.lookup(path.as_bytes()).expect("lookup");
        // The fixture is the case: an inline inode whose size is past its block area, with
        // nothing in `system.data` to carry the rest.
        assert!(
            inode
                .flags
                .contains(ferrosys::ext::ondisk::InodeFlags::INLINE_DATA),
            "{name}: mke2fs wrote it inline"
        );
        assert_eq!(inode.size, length, "{name}");
        assert_eq!(inode.blocks, 0, "{name}: it maps no block");
        let data = reader.read_data(&inode).expect("read");
        assert_eq!(data, vec![0u8; length as usize], "{name}");
        let mut streamed = Vec::new();
        assert_eq!(
            reader.read_data_to(&inode, &mut streamed).expect("stream"),
            length
        );
        assert_eq!(streamed, data, "{name}");
        // A range straddling the stored bytes' end, and one wholly past it.
        let mut buf = [0xffu8; 32];
        assert_eq!(reader.read_into(&inode, 50, &mut buf).expect("range"), 32);
        assert_eq!(buf, [0u8; 32], "{name}");
        let mut buf = [0xffu8; 32];
        let tail = (length - 90).min(32) as usize;
        assert_eq!(reader.read_into(&inode, 90, &mut buf).expect("range"), tail);
        assert_eq!(&buf[..tail], &vec![0u8; tail][..], "{name}");
        assert_eq!(reader.read_into(&inode, length, &mut buf).expect("end"), 0);
    }
    let (_, real) = reader.lookup(b"/real").expect("lookup");
    assert_eq!(reader.read_data(&real).expect("read"), b"hello");

    // Every walk of the tree yields the file at its whole length, so an archive's header
    // and the bytes after it agree.
    let listed: BTreeMap<Vec<u8>, u64> = reader
        .walk()
        .expect("walk")
        .into_iter()
        .map(|e| (e.path, e.inode.size))
        .collect();
    assert_eq!(listed[&b"/hole5000".to_vec()], 5000);

    // The zeros a size adds cost an image nothing, so what bounds it is the format: the largest
    // file a block map reaches, which at a 1 KiB block is twelve blocks and the three powers
    // of 256. `e2fsck` takes a size up to that and refuses the next byte.
    let reach = (12 + 256 + 256 * 256 + 256 * 256 * 256) * 1024u64;
    for (size, sound) in [(reach, true), (reach + 1, false)] {
        let out = tool("debugfs")
            .args(["-w", "-R", &format!("sif /hole5000 size {size}")])
            .arg(&image)
            .output()
            .expect("spawn debugfs");
        assert!(out.status.success());
        let mut reader = Reader::open(std::fs::File::open(&image).expect("open")).expect("open");
        let held = reader.lookup(b"/hole5000").expect("lookup").1.size;
        assert_eq!(held, size, "the fixture records the size");
        assert_eq!(e2fsck_clean(&image).is_ok(), sound, "{size}");
        assert_eq!(reader.scan().is_clean(), sound, "{size}");
        assert_eq!(reader.walk().is_ok(), sound, "{size}");
    }
}

const SPARSE_MARKER: &[u8] = b"FERROSYS-SPARSE-TAIL";

fn sparse_case(fs_type: &str, block_size: u32) {
    use std::io::{Seek, SeekFrom, Write};

    let what = format!("{fs_type} sparse");
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("mkdir tree");

    // An 8 MiB filesystem, and files whose logical extent is larger than it.
    let fs_mib: u64 = 8;
    let fs_bytes = fs_mib * 1024 * 1024;
    let fs_blocks = fs_bytes / u64::from(block_size);
    // A logical offset a few blocks past the last physical one.
    let data_block = fs_blocks + 64;
    let data_offset = data_block * u64::from(block_size);
    let highdata_size = data_offset + SPARSE_MARKER.len() as u64;
    // An all-hole file, larger than the filesystem, with no data at all.
    let allhole_size = fs_bytes + 1024 * 1024;

    std::fs::File::create(tree.join("allhole"))
        .and_then(|f| f.set_len(allhole_size))
        .expect("truncate allhole");
    {
        let mut f = std::fs::File::create(tree.join("highdata")).expect("create highdata");
        f.seek(SeekFrom::Start(data_offset)).expect("seek");
        f.write_all(SPARSE_MARKER).expect("write marker");
    }

    let image = dir.path().join(format!("sparse-{fs_type}.img"));
    let out = tool("mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            fs_type,
            "-b",
            &block_size.to_string(),
            "-I",
            "256",
        ])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg(format!("{fs_mib}M"))
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{what}: mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    e2fsck_clean(&image)
        .unwrap_or_else(|e| panic!("{what}: mke2fs built an image e2fsck rejects:\n{e}"));

    let mut reader = scan_clean(&image, &what);

    // The filesystem really is smaller than the files' logical reach — otherwise the
    // bug this gate exists for could not fire.
    let blocks_count = reader.superblock().blocks_count;
    assert!(
        data_block > blocks_count,
        "{what}: the data block {data_block} is within the {blocks_count}-block \
         filesystem, so this case does not exercise a logical offset past it"
    );

    // The all-hole file reads back its full size, all zeros — not truncated at the
    // filesystem's last block.
    let (_, allhole) = reader.lookup(b"/allhole").expect("lookup /allhole");
    let got = reader.read_data(&allhole).expect("read /allhole");
    assert_eq!(
        got.len() as u64,
        allhole_size,
        "{what}: the all-hole file was truncated to the physical size"
    );
    assert!(
        got.iter().all(|&b| b == 0),
        "{what}: the all-hole file is not all zeros"
    );

    // The high-offset extent is read, not rejected: the marker comes back at its offset.
    let (_, highdata) = reader.lookup(b"/highdata").expect("lookup /highdata");
    let got = reader
        .read_data(&highdata)
        .expect("read /highdata past the fs");
    assert_eq!(
        got.len() as u64,
        highdata_size,
        "{what}: the high-offset file read back the wrong length"
    );
    assert_eq!(
        &got[data_offset as usize..],
        SPARSE_MARKER,
        "{what}: the marker past the last physical block did not read back"
    );
    assert!(
        got[..data_offset as usize].iter().all(|&b| b == 0),
        "{what}: the hole before the marker did not read back as zeros"
    );
}

#[test]
fn a_revision_zero_filesystem_reads() {
    // A revision-0 filesystem defines no `s_inode_size` and no `s_first_ino`: those
    // words sit outside the superblock that revision describes, and the values they
    // would hold are fixed by the revision itself — the 128-byte classic inode, and
    // inode 11. Reading the zero as an inode stride puts every inode at the wrong
    // offset, so a reader that does not resolve the revision cannot open the
    // filesystem at all.
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");

    // Revision 0 has no feature words, so the filesystem is made under a configuration that
    // turns none on. (`-O none` is itself a list of features, and is refused beside it.)
    let config = dir.path().join("mke2fs.conf");
    std::fs::write(&config, "[defaults]\n\tblocksize = 1024\n").expect("write the configuration");
    let image = dir.path().join("rev0.img");
    let out = tool("mke2fs")
        .env("MKE2FS_CONFIG", &config)
        .args(["-q", "-F", "-E", "revision=0", "-b", "1024", "-I", "128"])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("16M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "mke2fs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `mke2fs` fills both words in even at revision 0. Zeroing them is what an older
    // formatter left behind and what the revision means; `e2fsck` below reads the
    // filesystem the same either way, which is what certifies the image is healthy and
    // so that anything the reader objects to is the reader's fault.
    let mut bytes = std::fs::read(&image).expect("read image");
    bytes[1024 + 0x54..1024 + 0x58].fill(0); // s_first_ino
    bytes[1024 + 0x58..1024 + 0x5a].fill(0); // s_inode_size
    std::fs::write(&image, &bytes).expect("write image");

    let what = "revision-0 ext2";
    e2fsck_clean(&image).unwrap_or_else(|e| panic!("{what}: {e}"));

    let mut reader = scan_clean(&image, what);
    assert_eq!(reader.superblock().rev_level, 0);
    assert_eq!(
        reader.superblock().inode_size,
        128,
        "the inode size the revision fixes"
    );
    assert_eq!(
        reader.superblock().first_ino,
        11,
        "and the first inode it fixes"
    );
    read_back(&mut reader, what);
}

/// The attributes as a name-to-value map, for order-free assertions.
fn xattr_map(attrs: Vec<Xattr>) -> BTreeMap<Vec<u8>, Vec<u8>> {
    attrs.into_iter().map(|x| (x.name, x.value)).collect()
}

/// The access ACL the gate plants: the shape `setfacl -m u:1000:r` leaves behind, with
/// the named user that makes the mask entry mandatory.
fn access_entries() -> Vec<AclEntry> {
    vec![
        AclEntry {
            who: AclQualifier::UserObj,
            perm: Acl::READ | Acl::WRITE,
        },
        AclEntry {
            who: AclQualifier::User(1000),
            perm: Acl::READ,
        },
        AclEntry {
            who: AclQualifier::GroupObj,
            perm: Acl::READ,
        },
        AclEntry {
            who: AclQualifier::Mask,
            perm: Acl::READ | Acl::WRITE,
        },
        AclEntry {
            who: AclQualifier::Other,
            perm: 0,
        },
    ]
}

/// A minimal default ACL for a directory: no named entries, so no mask.
fn default_entries() -> Vec<AclEntry> {
    vec![
        AclEntry {
            who: AclQualifier::UserObj,
            perm: Acl::READ | Acl::WRITE | Acl::EXEC,
        },
        AclEntry {
            who: AclQualifier::GroupObj,
            perm: Acl::READ | Acl::EXEC,
        },
        AclEntry {
            who: AclQualifier::Other,
            perm: 0,
        },
    ]
}

/// Encode ACL entries in the userspace extended-attribute form: version 2, then one
/// eight-byte record per entry — what `setfacl` hands the kernel, and what `debugfs`'s
/// `ea_set` expects for the `system.posix_acl_*` names before libext2fs converts it to
/// the on-disk encoding. The tag values are the POSIX ACL ABI's; an entry that names
/// nobody carries the undefined id.
fn acl_xattr_v2(entries: &[AclEntry]) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    for e in entries {
        let (tag, id) = match e.who {
            AclQualifier::UserObj => (0x01u16, None),
            AclQualifier::User(id) => (0x02, Some(id)),
            AclQualifier::GroupObj => (0x04, None),
            AclQualifier::Group(id) => (0x08, Some(id)),
            AclQualifier::Mask => (0x10, None),
            AclQualifier::Other => (0x20, None),
        };
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&e.perm.to_le_bytes());
        out.extend_from_slice(&id.unwrap_or(u32::MAX).to_le_bytes());
    }
    out
}

/// Extended attributes and POSIX ACLs written by another implementation.
///
/// Every attribute block and inline set the xattr parsers had read before this gate
/// was written by this crate, so a parser that merely inverted the writer would pass
/// every other gate while misreading a foreign layout. Here `debugfs` (libext2fs)
/// places the attributes on the checksummed default profile: a small value in the
/// inode, a large one spilled to an attribute block, a value on a directory, and both
/// POSIX ACLs. The ACLs are fed to `debugfs` in the userspace encoding and libext2fs
/// *converts* them, so the value bytes on disk are its converter's output — which must
/// equal what this crate's own encoder produces for the same entries, and must decode
/// back to them.
#[test]
fn foreign_xattrs_and_acls_read_back() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("etc")).expect("mkdir etc");
    std::fs::write(tree.join("etc/hostname"), HOSTNAME).expect("write hostname");
    std::fs::write(tree.join("etc/fstab"), FSTAB).expect("write fstab");
    std::fs::write(tree.join("probe"), b"inline only\n").expect("write probe");

    let image = mke2fs(&DEFAULT_EXT4, &tree, dir.path());

    // A value too large for the 256-byte inode's attribute region, so libext2fs
    // spills it to an external attribute block. A pattern, so a truncated or shifted
    // read cannot compare equal.
    let big: Vec<u8> = (0..400).map(|i| (i % 253) as u8).collect();
    let big_path = dir.path().join("big.bin");
    std::fs::write(&big_path, &big).expect("write value file");
    let access_path = dir.path().join("access.bin");
    std::fs::write(&access_path, acl_xattr_v2(&access_entries())).expect("write access ACL");
    let default_path = dir.path().join("default.bin");
    std::fs::write(&default_path, acl_xattr_v2(&default_entries())).expect("write default ACL");

    let script = format!(
        "ea_set /etc/hostname user.origin ferrosys-foreign\n\
         ea_set -f {} /etc/hostname user.big\n\
         ea_set /probe user.small probe-value\n\
         ea_set /etc user.dirattr on-a-directory\n\
         ea_set -f {} /etc/fstab system.posix_acl_access\n\
         ea_set -f {} /etc system.posix_acl_default\n",
        big_path.display(),
        access_path.display(),
        default_path.display(),
    );
    run_debugfs(&image, dir.path(), "ea.txt", &script);
    e2fsck_clean(&image).unwrap_or_else(|e| {
        panic!("debugfs left the image damaged, so this gate proves nothing:\n{e}")
    });

    // The scan must stay clean — under this profile that includes verifying the
    // foreign attribute block's checksum against its own bytes.
    let mut r = scan_clean(&image, "foreign xattrs and ACLs");

    // /etc/hostname carries both regions: the small value inline, the large one in
    // the attribute block.
    let (_, hostname) = r.lookup(b"/etc/hostname").expect("lookup /etc/hostname");
    assert_ne!(
        hostname.file_acl, 0,
        "the large value did not spill to an attribute block, so this case no longer \
         reads a foreign block at all"
    );
    let attrs = xattr_map(r.xattrs(&hostname).expect("xattrs of /etc/hostname"));
    assert_eq!(attrs[b"user.origin".as_slice()], b"ferrosys-foreign");
    assert_eq!(attrs[b"user.big".as_slice()], big);

    // /probe carries only the inline region — the foreign in-inode layout, isolated
    // from the block parser.
    let (_, probe) = r.lookup(b"/probe").expect("lookup /probe");
    assert_eq!(
        probe.file_acl, 0,
        "/probe's small attribute should fit in the inode; an attribute block here \
         means the inline case is no longer isolated"
    );
    let attrs = xattr_map(r.xattrs(&probe).expect("xattrs of /probe"));
    assert_eq!(attrs[b"user.small".as_slice()], b"probe-value");

    // A directory inode carries attributes the same way.
    let (_, etc) = r.lookup(b"/etc").expect("lookup /etc");
    let etc_attrs = xattr_map(r.xattrs(&etc).expect("xattrs of /etc"));
    assert_eq!(etc_attrs[b"user.dirattr".as_slice()], b"on-a-directory");

    // The ACLs come back in the boundary form, from bytes libext2fs's converter wrote in
    // ext's own. That is the strongest statement this gate makes about an ACL: libext2fs
    // narrowed the value on the way in, this crate widened it on the way out, and the two
    // are inverses across implementations that share no code.
    let (_, fstab) = r.lookup(b"/etc/fstab").expect("lookup /etc/fstab");
    let fstab_attrs = xattr_map(r.xattrs(&fstab).expect("xattrs of /etc/fstab"));
    let access = Acl::new(access_entries()).expect("a valid access ACL");
    let on_disk = &fstab_attrs[Acl::ACCESS_NAME];
    assert_eq!(
        *on_disk,
        access.encode(),
        "libext2fs and this crate disagree on the access ACL that round trips"
    );
    let default = Acl::new(default_entries()).expect("a valid default ACL");
    let on_disk = &etc_attrs[Acl::DEFAULT_NAME];
    assert_eq!(
        *on_disk,
        default.encode(),
        "libext2fs and this crate disagree on the default ACL that round trips"
    );
}

/// An attribute block shared between two inodes (`h_refcount > 1`).
///
/// A running kernel deduplicates identical attribute blocks, so a real filesystem can
/// hold one block referenced by two inodes — a layout this crate's writer never
/// produces, which is exactly why the reader must be proven on it. `debugfs` writes
/// the block for `/a`; the second reference is crafted: `/b`'s `i_file_acl` points at
/// the same block, `/b` is charged the block's sectors in `i_blocks`, and the block's
/// `h_refcount` becomes 2 — on the profile without `metadata_csum`, so no checksum
/// needs recomputing. `e2fsck` genuinely checks every field this crafting touches,
/// which is proven mid-flight: with the refcount still 1 it must refuse the image, and
/// only after the bump must it call the sharing clean.
#[test]
fn a_shared_xattr_block_reads_on_both_files() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("mkdir tree");
    std::fs::write(tree.join("a"), b"first\n").expect("write a");
    std::fs::write(tree.join("b"), b"second\n").expect("write b");

    let image = mke2fs(&NO_CSUM_EXT4, &tree, dir.path());
    let block_size = u64::from(NO_CSUM_EXT4.block_size);

    // Too large for the inode's attribute region, well within one block.
    let value: Vec<u8> = (0..800).map(|i| (i % 251) as u8).collect();
    let value_path = dir.path().join("val.bin");
    std::fs::write(&value_path, &value).expect("write value file");
    run_debugfs(
        &image,
        dir.path(),
        "ea.txt",
        &format!("ea_set -f {} /a user.shared\n", value_path.display()),
    );

    // Where the block landed, and /b's accounting before the second reference.
    let (ea_block, b_blocks) = {
        let file = std::fs::File::open(&image).expect("open");
        let mut r =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let (_, a) = r.lookup(b"/a").expect("lookup /a");
        assert_ne!(
            a.file_acl, 0,
            "the value did not spill to an attribute block, so there is nothing to share"
        );
        let (_, b) = r.lookup(b"/b").expect("lookup /b");
        (a.file_acl, b.blocks)
    };

    // The second reference: /b points at the same block and, as the kernel would, is
    // charged the block's 512-byte sectors in `i_blocks`. debugfs recomputes what
    // depends on the inode; the refcount is the block's own and comes below.
    run_debugfs(
        &image,
        dir.path(),
        "share.txt",
        &format!(
            "sif /b file_acl {ea_block}\nsif /b blocks {}\n",
            b_blocks + block_size / 512
        ),
    );

    // Two references against a refcount of 1 is an inconsistency, and e2fsck must say
    // so — the proof that its clean verdict below actually covers the fields this
    // crafting touched.
    assert!(
        e2fsck_clean(&image).is_err(),
        "e2fsck accepted two references against a refcount of 1, so its verdict \
         certifies nothing about this crafting"
    );

    // The refcount word sits at bytes 4..8 of the attribute-block header.
    let mut bytes = std::fs::read(&image).expect("read image");
    let base = (ea_block * block_size) as usize;
    assert_eq!(
        bytes[base..base + 4],
        0xEA02_0000u32.to_le_bytes(),
        "the pointer does not lead to an attribute block"
    );
    assert_eq!(
        u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap()),
        1,
        "the block is not in the single-reference state this crafting starts from"
    );
    bytes[base + 4..base + 8].copy_from_slice(&2u32.to_le_bytes());
    std::fs::write(&image, &bytes).expect("write back");

    e2fsck_clean(&image).unwrap_or_else(|e| {
        panic!("the shared attribute block is not valid, so this gate proves nothing:\n{e}")
    });

    // The reader agrees the sharing is healthy, and both files read the attribute.
    let mut r = scan_clean(&image, "a shared attribute block");
    let (_, a) = r.lookup(b"/a").expect("lookup /a");
    let (_, b) = r.lookup(b"/b").expect("lookup /b");
    assert_eq!(
        a.file_acl, b.file_acl,
        "the two files no longer share one attribute block"
    );
    for (path, inode) in [("/a", &a), ("/b", &b)] {
        let attrs = xattr_map(
            r.xattrs(inode)
                .unwrap_or_else(|e| panic!("xattrs of {path}: {e}")),
        );
        assert_eq!(
            attrs.get(b"user.shared".as_slice()),
            Some(&value),
            "{path} did not read the shared attribute back"
        );
    }
}

/// A feature word promises what the filesystem's structures look like, so an inode that
/// carries a structure the word denies makes the image self-contradictory — and every one
/// of these is something `e2fsck` faults.
///
/// The writer refuses to emit such a pair, which means an image carrying one always came
/// from somewhere else. That is what this gate builds: `mke2fs` writes a filesystem whose
/// feature words genuinely lack the feature, `debugfs` gives one inode the structure those
/// words deny, and then the two judges must agree — `e2fsck` faults the image, and the
/// scan reports the same disagreement rather than calling it clean.
#[test]
fn feature_incoherent_foreign_images_are_flagged() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }

    /// One incoherence: the feature to build without, the `debugfs` edit that introduces
    /// the structure that feature would have covered, and a phrase from the anomaly it
    /// must produce.
    struct Incoherence {
        what: &'static str,
        /// `-O` argument: the feature cleared, so the words really do lack it.
        without: &'static str,
        /// The `debugfs -R` request that gives an inode the denied structure.
        request: &'static str,
        /// A phrase the reported anomaly's detail carries.
        detail: &'static str,
        severity: Severity,
    }

    let cases = [
        Incoherence {
            what: "an attribute block on a filesystem without ext_attr",
            without: "^ext_attr",
            // Any block inside the filesystem: what makes this an incoherence is the
            // pointer existing at all, not where it points.
            request: "sif /etc/hostname file_acl 500",
            detail: "attribute block",
            severity: Severity::Structural,
        },
        Incoherence {
            what: "a 2 GiB regular file on a filesystem without large_file",
            without: "^large_file",
            request: "sif /etc/hostname size 0x80000000",
            detail: "regular file",
            severity: Severity::Conformance,
        },
        Incoherence {
            what: "a hash-indexed directory on a filesystem without dir_index",
            without: "^dir_index",
            request: "sif /etc flags 0x1000",
            detail: "hash-indexed",
            severity: Severity::Conformance,
        },
        Incoherence {
            what: "an extent-mapped file on a filesystem without extents",
            without: "^extent",
            request: "sif /etc/hostname flags 0x80000",
            detail: "extent format",
            severity: Severity::Structural,
        },
        Incoherence {
            what: "a hash-index flag on a regular file",
            // The feature is there: what denies the flag is the inode's own type.
            without: "^extent",
            request: "sif /etc/hostname flags 0x1000",
            detail: "hash-index",
            severity: Severity::Conformance,
        },
    ];

    for case in cases {
        let dir = tempfile::tempdir().expect("temp dir");
        let tree = dir.path().join("tree");
        build_tree(&tree).expect("build source tree");
        // A 1024-byte block keeps `mke2fs` from reasserting `large_file` for its own
        // resize inode, so each of these filesystems really is written without the
        // feature the case is about.
        let case_fs = Case {
            what: case.what,
            fs_type: "ext2",
            block_size: 1024,
            inode_size: 256,
            features: case.without,
        };
        let image = mke2fs(&case_fs, &tree, dir.path());

        // The filesystem is sound before the edit, so what follows is the edit's doing.
        e2fsck_clean(&image)
            .unwrap_or_else(|e| panic!("{}: the image was already faulted:\n{e}", case.what));
        {
            let file = std::fs::File::open(&image).expect("open image");
            let mut reader =
                Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient))
                    .expect("open");
            assert!(
                reader.scan().is_clean(),
                "{}: the image was already anomalous",
                case.what
            );
        }

        run_debugfs(&image, dir.path(), "incoherence.txt", case.request);

        // `e2fsck` faults it, which is what makes this an incoherence rather than a
        // preference.
        assert!(
            e2fsck_clean(&image).is_err(),
            "{}: e2fsck accepts the edit, so there is nothing to flag",
            case.what
        );

        let file = std::fs::File::open(&image).expect("open image");
        let mut reader =
            Reader::open_with(file, &OpenOptions::new().policy(ReadPolicy::Lenient)).expect("open");
        let report = reader.scan();
        let found = report
            .anomalies()
            .iter()
            .find(|a| a.detail.contains(case.detail))
            .unwrap_or_else(|| {
                panic!(
                    "{}: the scan calls this image clean where e2fsck faults it:\n{}",
                    case.what,
                    report.to_report().to_table()
                )
            });
        assert_eq!(found.severity, case.severity, "{}", case.what);
        assert!(
            found.location.inode.is_some(),
            "{}: the anomaly names the inode it was found on",
            case.what
        );
    }
}

/// The size at which a regular file needs `large_file` is the checker's: one byte short of 2 GiB
/// needs nothing, and 2 GiB does.
#[test]
fn a_file_needs_large_file_from_the_byte_the_checker_says() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    for (size, needs) in [("0x7fffffff", false), ("0x80000000", true)] {
        let dir = tempfile::tempdir().expect("temp dir");
        let tree = dir.path().join("tree");
        build_tree(&tree).expect("build source tree");
        let case = Case {
            what: "ext2 without large_file",
            fs_type: "ext2",
            block_size: 1024,
            inode_size: 256,
            features: "^large_file",
        };
        let image = mke2fs(&case, &tree, dir.path());
        let request = format!("sif /etc/hostname size {size}");
        run_debugfs(&image, dir.path(), "size.txt", &request);
        let checked = e2fsck_clean(&image);
        assert_eq!(checked.is_err(), needs, "{size}: {checked:?}");
        let file = std::fs::File::open(&image).expect("open image");
        let mut reader = Reader::open(file).expect("open");
        assert_eq!(reader.scan().is_clean(), !needs, "{size}");
    }
}

/// The superblock geometry a strict open refuses is geometry the pinned tools refuse: each field
/// set to one value the format does not give it, on an image they and this crate accept.
#[test]
fn a_superblock_geometry_the_tools_refuse_is_refused() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    build_tree(&tree).expect("build source tree");
    let image = |block_size: u32| -> Vec<u8> {
        let case = Case {
            what: "ext2, whose superblock carries no checksum",
            fs_type: "ext2",
            block_size,
            inode_size: 256,
            features: "",
        };
        let path = mke2fs(&case, &tree, dir.path());
        e2fsck_clean(&path).expect("sound before the edit");
        std::fs::read(path).expect("read the image")
    };
    let (small, large) = (image(1024), image(4096));
    let inodes = u32::from_le_bytes(small[1024..1028].try_into().expect("four bytes"));
    // The field, its offset in the superblock, its width, and the value.
    let edits: [(&str, &[u8], usize, usize, u32); 9] = [
        ("an inode size between two powers", &small, 0x58, 2, 192),
        ("another", &small, 0x58, 2, 384),
        ("a first data block of 0 at 1 KiB", &small, 0x14, 4, 0),
        ("a first data block of 2 at 1 KiB", &small, 0x14, 4, 2),
        ("a first data block of 1 at 4 KiB", &large, 0x14, 4, 1),
        (
            "an inode fewer than the groups hold",
            &small,
            0,
            4,
            inodes - 1,
        ),
        (
            "an inode more than the groups hold",
            &small,
            0,
            4,
            inodes + 1,
        ),
        ("no blocks in a group", &small, 0x20, 4, 0),
        ("no inodes in a group", &small, 0x28, 4, 0),
    ];
    for (what, base, at, width, value) in edits {
        let mut bytes = base.to_vec();
        bytes[1024 + at..][..width].copy_from_slice(&value.to_le_bytes()[..width]);
        let path = dir.path().join("edited.img");
        std::fs::write(&path, &bytes).expect("write");
        assert!(e2fsck_clean(&path).is_err(), "{what}: e2fsck accepts it");
        let opened = Reader::open(std::io::Cursor::new(bytes));
        assert!(opened.is_err(), "{what}: a strict open accepts it");
    }
}

/// An extent node's checksum is after the last entry its header says it has room for, and not in
/// the block's last word: `e2fsck` accepts a node one entry short of its block in the first place
/// and faults it in the second, and so does a scan.
#[test]
fn an_extent_nodes_checksum_is_where_its_declared_capacity_ends() {
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("create the tree");
    // Twelve runs apart, past the four an inode holds, so the entries are in a block.
    let mut file = std::fs::File::create(tree.join("f")).expect("create the file");
    for run in 0..12u64 {
        file.seek(SeekFrom::Start(run * 8192)).expect("seek");
        file.write_all(&[b'd'; 1024]).expect("write");
    }
    drop(file);
    let case = Case {
        what: "a file in twelve runs",
        fs_type: "ext4",
        block_size: 1024,
        inode_size: 256,
        features: "^metadata_csum_seed",
    };
    let path = mke2fs(&case, &tree, dir.path());
    e2fsck_clean(&path).expect("sound before the edit");
    let bytes = std::fs::read(&path).expect("read the image");

    let mut reader = Reader::open(std::io::Cursor::new(bytes.clone())).expect("open");
    let (number, inode) = reader.lookup(b"/f").expect("the file");
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("four"));
    let node_at = word(&inode.block, 16) as usize * 1024;
    let node = &bytes[node_at..node_at + 1024];
    let capacity = u16::from_le_bytes([node[4], node[5]]);
    assert_eq!(capacity, 84, "what a 1 KiB block holds beside its checksum");
    let uuid = &bytes[1024 + 0x68..][..16];
    let seed = ferrosys::crc32c(
        ferrosys::crc32c(ferrosys::crc32c(!0, uuid), &number.to_le_bytes()),
        &inode.generation.to_le_bytes(),
    );
    let after = |capacity: u16| 12 * (usize::from(capacity) + 1);
    assert_eq!(
        ferrosys::crc32c(seed, &node[..after(capacity)]),
        word(node, after(capacity)),
        "the checksum as it was written"
    );

    for (at, sound) in [(after(capacity - 1), true), (1020, false)] {
        let mut node = node.to_vec();
        node[4..6].copy_from_slice(&(capacity - 1).to_le_bytes());
        let sum = ferrosys::crc32c(seed, &node[..at]);
        node[at..at + 4].copy_from_slice(&sum.to_le_bytes());
        let mut edited = bytes.clone();
        edited[node_at..node_at + 1024].copy_from_slice(&node);
        std::fs::write(&path, &edited).expect("write");
        let checked = e2fsck_clean(&path);
        assert_eq!(checked.is_ok(), sound, "a checksum at {at}: {checked:?}");
        let mut reader = Reader::open(std::io::Cursor::new(edited)).expect("open");
        assert_eq!(reader.scan().is_clean(), sound, "a checksum at {at}");
    }
}

/// A filesystem with multiple-mount protection reads, and what its block records is reported
/// as the pinned `e2fsck` reads it.
///
/// The block's layout is the ext4 documentation's; the clean and checker sequences and the
/// checksum's seed are what the pinned `mke2fs` writes and `e2fsck` judges (observed).
#[test]
fn a_filesystem_with_multiple_mount_protection_reads_and_reports_its_record() {
    if !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("d")).expect("mkdir");
    std::fs::write(tree.join("d/f"), b"held\n").expect("write");
    let image = dir.path().join("mmp.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-O", "mmp"])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("32M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let clean = std::fs::read(&image).expect("read the image");

    let open = |bytes: &[u8]| Reader::open(std::io::Cursor::new(bytes.to_vec()));
    let mut r = open(&clean).expect("a strict open of a clean mmp filesystem");
    r.verify_checksums()
        .expect("its checksums, the record's among them");
    let (_, file) = r.lookup(b"/d/f").expect("the file");
    assert_eq!(r.read_data(&file).unwrap(), b"held\n");
    assert!(
        r.scan().anomalies().is_empty(),
        "{:?}",
        r.scan().anomalies()
    );

    let sb = r.superblock().clone();
    let block_size = r.feature().block_size as usize;
    let at = sb.mmp_block as usize * block_size;
    let seed = sb.checksum_seed;
    // A copy of the image whose record is changed by `change` and resealed, or left unsealed.
    let altered = |change: &dyn Fn(&mut [u8]), reseal: bool| {
        let mut bytes = clean.clone();
        let record = &mut bytes[at..at + 1024];
        change(record);
        if reseal {
            let sum = ferrosys::crc32c(seed, &record[..0x3FC]);
            record[0x3FC..].copy_from_slice(&sum.to_le_bytes());
        }
        bytes
    };
    let with_sequence = |sequence: u32| {
        altered(
            &|record: &mut [u8]| record[4..8].copy_from_slice(&sequence.to_le_bytes()),
            true,
        )
    };

    // A host's sequence and a checker's: a strict open goes on, and a scan names the state.
    for (sequence, says) in [
        (0x1234_5678u32, "a host had the filesystem open"),
        (0xE24D_4D50, "a checker was running"),
    ] {
        let bytes = with_sequence(sequence);
        let mut r = open(&bytes).expect("a strict open reads past the state");
        r.verify_checksums().expect("the record is sound");
        let findings = r.scan();
        let found: Vec<_> = findings.anomalies().iter().collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].severity, Severity::Cosmetic);
        assert!(found[0].detail.contains(says), "{}", found[0].detail);
    }
    // The pinned checker refuses the checker's sequence, which is what the state means.
    let fsck = dir.path().join("fsck.img");
    std::fs::write(&fsck, with_sequence(0xE24D_4D50)).expect("write");
    assert!(
        e2fsck_clean(&fsck).is_err(),
        "e2fsck accepted a checker's sequence"
    );

    // A record without its magic, and one whose checksum does not match: damage.
    let no_magic = altered(&|record: &mut [u8]| record[0] ^= 0xFF, true);
    let mut r = open(&no_magic).expect("open");
    assert!(matches!(
        r.verify_checksums(),
        Err(ReadError::BadMmpBlock { .. })
    ));
    assert!(
        r.scan()
            .anomalies()
            .iter()
            .any(|a| a.severity == Severity::Structural)
    );
    let unsealed = altered(&|record: &mut [u8]| record[0x20] ^= 0xFF, false);
    let mut r = open(&unsealed).expect("open");
    assert!(matches!(
        r.verify_checksums(),
        Err(ReadError::ChecksumMismatch { .. })
    ));
    assert!(
        r.scan()
            .anomalies()
            .iter()
            .any(|a| a.severity == Severity::Integrity)
    );
}

/// The block counts `says` names as wrong: each inode, what it records and what it holds, where
/// `words` are what stands between the three.
fn block_counts(says: &str, words: [&str; 3]) -> BTreeMap<u32, (u64, u64)> {
    let number = |text: &str| {
        let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u64>().expect("a number")
    };
    says.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once(words[0])?;
            let (inode, rest) = rest.split_once(words[1])?;
            let (recorded, found) = rest.split_once(words[2])?;
            Some((number(inode) as u32, (number(recorded), number(found))))
        })
        .collect()
}

#[test]
fn what_an_inode_holds_is_what_e2fsck_counts() {
    // Every file of a filesystem of each layout, and the journal and the resize inode, given a
    // block count none of them has. The checker names what each holds, and so does a scan. The
    // files are the ones a count has a term for: a map kept in blocks of its own, a hole, blocks
    // set aside and unwritten, an attribute block, and a target in a block. Under `bigalloc` the
    // count is of clusters, which neighbouring runs of one file share.
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let layouts: [(&str, &str, &[&str]); 6] = [
        ("ext4", "1024", &[]),
        ("ext3", "1024", &[]),
        ("ext4", "4096", &["-O", "bigalloc", "-C", "16384"]),
        ("ext4", "1024", &["-O", "inline_data"]),
        ("ext4", "1024", &["-O", "ea_inode"]),
        ("ext4", "4096", &["-O", "bigalloc,ea_inode", "-C", "65536"]),
    ];
    for (k, (fs, block, more)) in layouts.into_iter().enumerate() {
        let what = format!("{fs} -b {block} {more:?}");
        let bs: usize = block.parse().unwrap();
        let tree = dir.path().join(format!("tree{k}"));
        std::fs::create_dir_all(tree.join("d")).expect("create the tree");
        let sparse = |name: &str, blocks: usize, every: usize| {
            use std::os::unix::fs::FileExt;
            let file = std::fs::File::create(tree.join(name)).expect("create");
            file.set_len((blocks * bs) as u64).expect("set the length");
            for at in (0..blocks).step_by(every) {
                file.write_all_at(&vec![0x5a; bs], (at * bs) as u64)
                    .expect("write");
            }
        };
        sparse("runs", 1500, 2);
        sparse("far", 1500, 11);
        sparse("whole", 40, 1);
        for name in ["empty", "small", "attributes", "value", "set-aside"] {
            std::fs::write(
                tree.join(name),
                &b"content"[..usize::from(name != "empty") * 7],
            )
            .expect("write");
        }
        std::os::unix::fs::symlink("t".repeat(200), tree.join("link")).expect("symlink");
        std::fs::write(dir.path().join("attribute"), [b'v'; 700]).expect("write");
        std::fs::write(dir.path().join("large"), vec![b'w'; bs]).expect("write");

        let image = dir.path().join(format!("counts{k}.img"));
        let out = tool("mke2fs")
            .args(["-q", "-F", "-t", fs, "-b", block])
            .args(more)
            .arg("-d")
            .arg(&tree)
            .arg(&image)
            .arg("64M")
            .output()
            .expect("spawn mke2fs");
        assert!(
            out.status.success(),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        scan_clean(&image, &what);

        let mut script = format!(
            "ea_set -f {} /attributes user.a\n",
            dir.path().join("attribute").display()
        );
        if fs == "ext4" {
            script.push_str("fallocate /set-aside 3 40\n");
        }
        if more.iter().any(|word| word.contains("ea_inode")) {
            script.push_str(&format!(
                "ea_set -f {} /value user.b\n",
                dir.path().join("large").display()
            ));
        }
        run_debugfs(&image, dir.path(), "fill", &script);
        let held: Vec<u32> = Reader::open(std::fs::File::open(&image).expect("open"))
            .expect("open")
            .walk()
            .expect("walk")
            .iter()
            .map(|entry| entry.number)
            .chain([7, 8])
            .collect();
        let wrong: String = held
            .iter()
            .map(|inode| format!("sif <{inode}> blocks 7777\n"))
            .collect();
        run_debugfs(&image, dir.path(), "miscount", &wrong);

        let out = tool("e2fsck")
            .args(["-f", "-n"])
            .arg(&image)
            .output()
            .expect("spawn e2fsck");
        let counted = block_counts(
            &String::from_utf8_lossy(&out.stdout),
            ["Inode ", ", i_blocks is ", ", should be "],
        );
        assert!(
            counted.len() > 10 && counted.contains_key(&8),
            "{what}: {counted:?}"
        );
        let mut reader = Reader::open(std::fs::File::open(&image).expect("open")).expect("open");
        let said: String = reader
            .scan()
            .anomalies()
            .iter()
            .filter(|a| a.severity == Severity::Integrity)
            .map(|a| format!("{}\n", a.detail))
            .collect();
        let scanned = block_counts(
            &said,
            ["inode ", " records ", " sectors of 512 bytes and holds "],
        );
        assert_eq!(scanned, counted, "{what}");
    }
}

#[test]
fn a_journal_file_that_is_no_journals_is_named() {
    // What the pinned `e2fsck` calls an invalid journal, or a corrupt one, each made of a
    // filesystem it passes: an inode of no links, one longer than what it maps, one whose last
    // block is a hole, and a fast-commit area that leaves the log too few blocks. The checker
    // holds the last to that limit alone; the block below it is one it passes.
    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let sound = dir.path().join("sound.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "1024", "-J", "size=4"])
        .args(["-O", "^metadata_csum,^metadata_csum_seed"])
        .arg(&sound)
        .arg("32M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut reader = scan_clean(&sound, "the fixture");
    let inode = reader.inode(8).expect("the journal");
    assert_eq!(inode.size, 4096 * 1024);
    let pristine = std::fs::read(&sound).expect("read");
    // The first block of the magic number and the type a journal's superblock has.
    let log = (0..pristine.len())
        .step_by(1024)
        .find(|&at| pristine[at..at + 8] == [0xc0, 0x3b, 0x39, 0x98, 0, 0, 0, 4])
        .expect("the journal's superblock");

    // The words at 0x28 and 0x54 of the journal's superblock.
    let area = |blocks: u32| {
        let mut bytes = pristine.clone();
        bytes[log + 0x28..log + 0x2c].copy_from_slice(&0x20u32.to_be_bytes());
        bytes[log + 0x54..log + 0x58].copy_from_slice(&blocks.to_be_bytes());
        bytes
    };
    let short = "a fast-commit area that leaves the log fewer than 1024 blocks";
    let unmapped = "a journal file that does not map every block of its length";
    let cases: [(&str, Vec<u8>, &str, Option<&str>); 6] = [
        ("an area of 3072", area(3072), "", None),
        ("an area of 3073", area(3073), "", Some(short)),
        (
            "no links",
            pristine.clone(),
            "sif <8> links_count 0\n",
            Some("a journal file with no links"),
        ),
        (
            "a block too long",
            pristine.clone(),
            "sif <8> size 4195328\n",
            Some(unmapped),
        ),
        (
            "a hole at the end",
            pristine.clone(),
            "punch <8> 4095 4095\n",
            Some(unmapped),
        ),
        ("nothing", pristine.clone(), "", None),
    ];
    for (what, bytes, script, expected) in cases {
        let image = dir.path().join("journal.img");
        std::fs::write(&image, bytes).expect("write");
        if !script.is_empty() {
            run_debugfs(&image, dir.path(), "journal", script);
        }
        let refused = refused_by_e2fsck(&image);
        assert_eq!(refused.is_some(), expected.is_some(), "{what}: {refused:?}");
        // The filesystem asks for no recovery, so no read rests on its journal.
        let mut reader =
            Reader::open(std::fs::File::open(&image).expect("open")).expect("a strict open");
        let report = reader.scan();
        match expected {
            None => assert!(report.is_clean(), "{what}: {:?}", report.anomalies()),
            Some(detail) => assert!(
                report
                    .anomalies()
                    .iter()
                    .any(|a| a.severity == Severity::Structural && a.detail.contains(detail)),
                "{what}: {:?}",
                report.anomalies()
            ),
        }
    }
}

/// What the pinned `e2fsck` refuses that neither a scan nor a strict read does, by the words of
/// its first complaint, and why each is left to it. A complaint outside this list is a fault
/// this crate reads past in silence.
const LEFT_TO_E2FSCK: &[(&str, &str)] = &[
    (
        "blocks claimed by more than one inode",
        "which file a block belongs to takes an account of every block every file maps, which a \
         scan does not hold; a block the filesystem keeps for itself is told without one",
    ),
    (
        "Block bitmap differences",
        "the same account, held against the bitmap; the bitmap's own count and the \
         filesystem's structures are held to it without one",
    ),
    (
        "is not NULL terminated",
        "the bytes after a dot entry's name, which its length leaves out",
    ),
    (
        "has a hash (",
        "an attribute entry's own hash, which no read looks one up by",
    ),
    (
        "e2fsck: aborted",
        "the same hash, on the `system.data` of an inline inode: the checker gives up on it",
    ),
    (
        "has unsupported feature(s)",
        "a feature the checker does not know, in a word a reader may ignore",
    ),
    (
        "desc_size",
        "the descriptor size of a filesystem without `64bit`, which has one size and no field \
         for it",
    ),
];

/// The first thing the pinned `e2fsck` says against `image`, or `None` where it exits zero.
fn refused_by_e2fsck(image: &Path) -> Option<String> {
    let out = tool("e2fsck")
        .args(["-f", "-n"])
        .arg(image)
        .output()
        .expect("spawn e2fsck");
    if out.status.success() {
        return None;
    }
    let said = [&out.stdout[..], &out.stderr].concat();
    let said = String::from_utf8_lossy(&said).into_owned();
    let complaint = said.lines().find(|line| {
        !line.is_empty()
            && !line.starts_with("Pass ")
            && !line.starts_with("e2fsck 1.")
            && !line
                .split_once(": ")
                .is_some_and(|(by, _)| by.contains('_') && !by.contains(' '))
            && !line.contains("WARNING: Filesystem still has errors")
            && !line.contains(" non-contiguous), ")
    });
    Some(complaint.unwrap_or("nothing").to_string())
}

/// Whether a strict reader takes the whole of the filesystem in `bytes`: its tree, each name
/// looked up again, every attribute, every file and every link.
fn reads_strictly(bytes: &[u8]) -> bool {
    let options = OpenOptions::new().limits(ferrosys::Limits::new().max_file_bytes(1 << 20));
    let Ok(mut reader) = Reader::open_with(std::io::Cursor::new(bytes), &options) else {
        return false;
    };
    let Ok(entries) = reader.walk() else {
        return false;
    };
    entries.iter().all(|entry| {
        let content = match entry.inode.mode & 0o170000 {
            // A size the cap is for is one this sweep makes and no fault of the file's.
            0o100000 if entry.inode.size <= 1 << 20 => {
                reader.read_data_to(&entry.inode, std::io::sink()).map(drop)
            }
            0o120000 => reader.read_symlink(&entry.inode).map(drop),
            _ => Ok(()),
        };
        content.is_ok()
            && reader.lookup_no_follow(&entry.path).is_ok()
            && reader.xattrs(&entry.inode).is_ok()
    })
}

/// The bytes of `image` a tree is read from, each a range: the superblock's fields, the
/// descriptors, the ends of the bitmaps, the inodes in use, and the head of each block a
/// directory or an attribute set occupies.
fn structures_of(image: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut reader = Reader::open(std::io::Cursor::new(image)).expect("open the fixture");
    let sb = reader.superblock().clone();
    let block = 1024usize << sb.log_block_size;
    let desc = reader.group_descriptor(0).expect("the first descriptor");
    let table = (1 + sb.first_data_block as usize) * block;
    let mut ranges = vec![1024..1024 + 0x180, table..table + 64];
    for bitmap in [desc.block_bitmap, desc.inode_bitmap] {
        let at = bitmap as usize * block;
        ranges.extend([at..at + 16, at + block - 8..at + block]);
    }
    let size = usize::from(sb.inode_size);
    let inode = |number: u32| {
        let at = desc.inode_table as usize * block + (number as usize - 1) * size;
        at..at + size.min(200)
    };
    ranges.push(inode(2));
    let mut heads = std::collections::BTreeSet::new();
    let root = reader.inode(2).expect("the root");
    for entry in std::iter::once((2, root)).chain(
        reader
            .walk()
            .expect("walk the fixture")
            .into_iter()
            .map(|entry| (entry.number, entry.inode)),
    ) {
        let (number, inode_of) = entry;
        ranges.push(inode(number));
        if inode_of.mode & 0o170000 == 0o040000 && inode_of.flags.bits() & 0x1000_0000 == 0 {
            heads.extend(first_blocks(&inode_of));
        }
        if inode_of.file_acl != 0 {
            heads.insert(inode_of.file_acl);
        }
    }
    ranges.extend(heads.into_iter().map(|at| {
        let at = at as usize * block;
        at..at + 160
    }));
    ranges.sort_by_key(|range| range.start);
    ranges.dedup();
    ranges
}

/// The first data blocks of a directory whose map fits its inode: an extent root's first leaf,
/// or the first direct blocks.
fn first_blocks(inode: &Inode) -> Vec<u64> {
    let word = |at: usize| u32::from_le_bytes(inode.block[at..at + 4].try_into().unwrap());
    if inode.flags.bits() & 0x0008_0000 != 0 {
        let blocks = u64::from(word(16) & 0xffff);
        (0..blocks.min(3))
            .map(|k| u64::from(word(20)) + k)
            .collect()
    } else {
        (0..3)
            .map(|k| u64::from(word(k * 4)))
            .filter(|&b| b != 0)
            .collect()
    }
}

#[test]
fn what_e2fsck_refuses_is_named_by_a_scan_or_refused_by_a_strict_read() {
    // The other half of the rule that a scan names whatever a strict read refuses. A strict
    // read of a whole filesystem that succeeds says the filesystem holds what it handed out,
    // and a clean scan says nothing is wrong with it; where the checker disagrees, the two said
    // it of a filesystem with something missing.
    //
    // Held over damage to every structure a small tree is made of: each byte inverted, raised
    // and lowered by one and raised by four, and each word set to the numbers a reference could
    // hold by mistake, which are the inodes the format keeps, the root, the files and
    // directories in the tree, and the blocks around them. Without checksums, which would name
    // every one of them.
    //
    // The images are the same bytes on every run, so the cases are: three this crate writes,
    // and one a Linux kernel wrote files into, whose checksums the pinned `tune2fs` takes off.
    if !available("e2fsck") || !available("tune2fs") {
        return;
    }
    // The checker waits for each change to reach the disk before it looks, so the images are
    // kept in memory where the host has somewhere to.
    let dir = tempfile::tempdir_in("/dev/shm")
        .or_else(|_| tempfile::tempdir())
        .expect("temp dir");
    let images = [
        ("ext2", small_filesystem(Profile::Ext2)),
        ("ext4", small_filesystem(Profile::Ext4)),
        ("ext4 with an index", indexed_filesystem()),
        ("ext4 with inline_data", inline_filesystem(dir.path())),
    ];

    // One case of each complaint outside the list, the numbers in it aside.
    let mut unnamed = BTreeMap::new();
    let mut met = std::collections::BTreeSet::new();
    let (mut cases, mut silent) = (0, 0);
    for (what, image) in images {
        let path = dir.path().join("damaged");
        std::fs::write(&path, &image).expect("write the fixture");
        assert_eq!(refused_by_e2fsck(&path), None, "{what}");
        assert!(reads_strictly(&image), "{what}: the fixture reads");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open the fixture");
        let clean = |bytes: &[u8]| {
            let options = OpenOptions::new().policy(ReadPolicy::Lenient);
            Reader::open_with(std::io::Cursor::new(bytes), &options)
                .is_ok_and(|mut reader| reader.scan().is_clean())
        };
        assert!(clean(&image), "{what}: the fixture scans clean");

        let mut damaged = image.clone();
        let damage = damage_to(&image);
        // An odd step, so the cases taken cover every kind of change over every structure.
        let step = (damage.len() / DAMAGE_CASES) | 1;
        for (at, with) in damage.into_iter().step_by(step) {
            let range = at..at + with.len();
            damaged[range.clone()].copy_from_slice(&with);
            cases += 1;
            if clean(&damaged) && reads_strictly(&damaged) {
                silent += 1;
                let mut put = |bytes: &[u8]| {
                    file.seek(SeekFrom::Start(at as u64)).expect("seek");
                    file.write_all(bytes).expect("write the damage");
                };
                put(&with);
                if let Some(complaint) = refused_by_e2fsck(&path) {
                    match LEFT_TO_E2FSCK
                        .iter()
                        .find(|(words, _)| complaint.contains(words))
                    {
                        Some((words, _)) => {
                            met.insert(*words);
                        }
                        None => {
                            let shape: String =
                                complaint.chars().filter(|c| !c.is_ascii_digit()).collect();
                            unnamed
                                .entry(shape)
                                .or_insert((what, at, with.clone(), complaint));
                        }
                    }
                }
                put(&image[range.clone()]);
            }
            damaged[range.clone()].copy_from_slice(&image[range]);
        }
    }
    assert!(
        unnamed.is_empty(),
        "e2fsck refuses what scans clean and reads strictly: {:?}",
        unnamed.values().collect::<Vec<_>>()
    );
    assert!(cases > 5_000, "only {cases} cases");
    assert!(silent > 500, "only {silent} cases reached the checker");
    // An entry of the list nothing meets is one that says nothing about this crate.
    let unmet: Vec<_> = LEFT_TO_E2FSCK
        .iter()
        .map(|(words, _)| *words)
        .filter(|words| !met.contains(words))
        .collect();
    assert!(unmet.is_empty(), "never met: {unmet:?}");
}

/// About how many of the changes [`damage_to`] lists are made to one image.
const DAMAGE_CASES: usize = 3_000;

/// Every change the sweep makes to `image`, as where it is and what is put there.
fn damage_to(image: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let ranges = structures_of(image);
    let mut reader = Reader::open(std::io::Cursor::new(image)).expect("open the fixture");
    let mut numbers: std::collections::BTreeSet<u32> = (0..=12).collect();
    numbers.extend(reader.walk().expect("walk").iter().map(|e| e.number));
    let desc = reader.group_descriptor(0).expect("the first descriptor");
    numbers.extend([desc.block_bitmap, desc.inode_bitmap, desc.inode_table].map(|b| b as u32));
    numbers.extend([reader.superblock().inodes_count, 0x2000, u32::MAX]);

    let mut out = Vec::new();
    for range in ranges {
        for at in range.clone() {
            let byte = image[at];
            let beside = image[at - 1] | image.get(at + 1).copied().unwrap_or(0);
            // A field of zeros beside a set one is damaged too, and a run of them is not.
            if byte != 0 || beside != 0 {
                for with in [
                    !byte,
                    byte.wrapping_add(1),
                    byte.wrapping_sub(1),
                    byte.wrapping_add(4),
                ] {
                    out.push((at, vec![with]));
                }
            }
            if at.is_multiple_of(4) && at + 4 <= range.end {
                let word = &image[at..at + 4];
                for number in &numbers {
                    let with = number.to_le_bytes();
                    if word != with {
                        out.push((at, with.to_vec()));
                    }
                }
            }
        }
    }
    out
}

/// `profile` at a 1 KiB block and without checksums or a journal, for a sweep that damages it.
fn swept_options(profile: Profile) -> ferrosys::ext::FormatOptions {
    use ferrosys::ext::{FormatOptions, Timestamp};
    let mut options = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [7; 16])
        .profile(profile);
    options.feature = [
        "metadata_csum",
        "metadata_csum_seed",
        "orphan_file",
        "has_journal",
    ]
    .into_iter()
    .try_fold(options.feature, |set, name| set.with_feature(name, false))
    .expect("features by name");
    options.feature.block_size = 1024;
    options
}

/// A megabyte holding one of each thing a tree holds: files of no blocks, one and more than a
/// block map's direct pointers, a second name, a directory in a directory, and a link in its
/// inode and one in a block.
fn small_filesystem(profile: Profile) -> Vec<u8> {
    use ferrosys::ext::{Metadata, Timestamp, TreeBuilder, format};
    let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
    let source = TreeBuilder::new()
        .file(b"/big".to_vec(), vec![b'b'; 20_000], m(0o644))
        .file(b"/small".to_vec(), b"small".to_vec(), m(0o644))
        .file(b"/empty".to_vec(), Vec::new(), m(0o600))
        .directory(b"/d".to_vec(), m(0o755))
        .hardlink(b"/d/second".to_vec(), b"/small".to_vec(), m(0o644))
        .directory(b"/d/sub".to_vec(), m(0o755))
        .file(b"/d/sub/deep".to_vec(), vec![b'd'; 3000], m(0o644))
        .symlink(b"/link".to_vec(), b"d/sub".to_vec(), m(0o777))
        .symlink(b"/long".to_vec(), vec![b'l'; 100], m(0o777));
    format(source, 1 << 20, swept_options(profile))
        .expect("format the fixture")
        .into_bytes()
}

/// A megabyte holding an indexed directory and an attribute block.
fn indexed_filesystem() -> Vec<u8> {
    use ferrosys::ext::{Metadata, Timestamp, TreeBuilder, format};
    let m = |mode| Metadata::new(mode, Timestamp::from_secs(1_700_000_000));
    let mut source = TreeBuilder::new()
        .file(b"/noted".to_vec(), b"noted".to_vec(), m(0o644))
        .xattr(b"user.short".to_vec(), b"kept in the inode".to_vec())
        .xattr(b"user.long".to_vec(), vec![b'v'; 300])
        .directory(b"/indexed".to_vec(), m(0o755));
    for i in 0..24 {
        let mut name = format!("/indexed/{i:02}").into_bytes();
        name.resize(name.len() + 120, b'n');
        source = source.file(name, Vec::new(), m(0o644));
    }
    format(source, 1 << 20, swept_options(Profile::Ext4))
        .expect("format the fixture")
        .into_bytes()
}

/// The filesystem a Linux kernel kept small files, directories and links inline on, with its
/// checksums taken off.
fn inline_filesystem(dir: &Path) -> Vec<u8> {
    let path = dir.join("inline");
    util::unsparse_to(include_bytes!("fixtures/ext4-kernel-inline.sparse"), &path);
    let out = tool("tune2fs")
        .env("E2FSPROGS_FAKE_TIME", "1700000000")
        .args(["-O", "^metadata_csum,^metadata_csum_seed"])
        .arg(&path)
        .output()
        .expect("spawn tune2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(path).expect("read the image")
}

/// Read the whole of the filesystem a reader is open over, as an extraction does: its tree,
/// each file's content and link's target, each node's attributes, and each name looked up
/// again. The first thing that stops it is the answer.
fn read_whole(reader: &mut Reader<std::io::Cursor<&[u8]>>) -> Result<(), ReadError> {
    for entry in reader.walk()? {
        match entry.inode.mode & 0o170000 {
            0o100000 => drop(reader.read_data_to(&entry.inode, std::io::sink())?),
            0o120000 => drop(reader.read_symlink(&entry.inode)?),
            _ => {}
        }
        reader.xattrs(&entry.inode)?;
        reader.lookup_no_follow(&entry.path)?;
    }
    Ok(())
}

/// Each object a read loads is held to its checksum as the read loads it: the superblock,
/// an inode, an extent node in a block of its own, a block of directory entries, a hash
/// index's root, and an attribute block. A strict read refuses one whose checksum does not
/// hold, naming the object; a lenient one reads the object as its bytes stand and keeps the
/// checksum among what it went on past.
///
/// Each change is to a byte its object's checksum covers and nothing else reads — a field no
/// read follows, slack between records, a slot past a node's last entry — so what the checker
/// refuses is the checksum, and what a read meets is the checksum alone.
#[test]
fn a_checksum_a_read_loads_is_held_where_it_is_read() {
    use ferrosys::FsTree as _;

    if !available("mke2fs") || !available("e2fsck") || !available("debugfs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("d")).expect("mkdir d");
    std::fs::write(tree.join("d/f.txt"), b"hello").expect("write f.txt");
    std::fs::write(tree.join("x"), b"attributed\n").expect("write x");
    // Six runs of data with holes between them: more extents than an inode's own root holds,
    // so the root indexes a leaf in a block of its own.
    {
        let mut file = std::fs::File::create(tree.join("frag.bin")).expect("create frag.bin");
        for k in 0..6u8 {
            file.seek(SeekFrom::Start(u64::from(k) * 65_536))
                .expect("seek");
            file.write_all(&[b'A' + k; 4096]).expect("write a run");
        }
    }
    // Names enough for several leaves, which the checker's `-D` indexes.
    std::fs::create_dir_all(tree.join("bigdir")).expect("mkdir bigdir");
    for i in 0..40 {
        let name = String::from_utf8(htree_name(i)).expect("an ASCII name");
        std::fs::write(tree.join("bigdir").join(name), b"").expect("write a name");
    }

    let image = dir.path().join("sealed.img");
    let out = tool("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-b", "1024", "-I", "256"])
        .arg("-d")
        .arg(&tree)
        .args(["-U", "f0e17055-0000-4000-8000-000000000000"])
        .arg(&image)
        .arg("16M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let indexed = tool("e2fsck")
        .args(["-f", "-y", "-D"])
        .arg(&image)
        .output()
        .expect("spawn e2fsck -D");
    assert!(matches!(indexed.status.code(), Some(0 | 1)));
    let value: Vec<u8> = (0..800).map(|i| (i % 251) as u8).collect();
    let value_path = dir.path().join("value.bin");
    std::fs::write(&value_path, &value).expect("write the value");
    run_debugfs(
        &image,
        dir.path(),
        "ea.txt",
        &format!("ea_set -f {} /x user.big\n", value_path.display()),
    );
    e2fsck_clean(&image).expect("the fixture is clean");
    let pristine = std::fs::read(&image).expect("read the fixture");

    // Where each object is, out of the fixture as a strict read finds it.
    let block = 1024usize;
    let (inode_at, extent_node, dir_block, index_root, xattr_block) = {
        let mut reader = Reader::open(std::io::Cursor::new(pristine.as_slice())).expect("open");
        assert!(
            reader.feature().has_metadata_csum(),
            "the fixture is checksummed"
        );
        read_whole(&mut reader).expect("the fixture reads strictly");
        let inode_size = usize::from(reader.superblock().inode_size);
        let per_group = reader.superblock().inodes_per_group;
        let (number, _) = reader.lookup(b"/d/f.txt").expect("lookup /d/f.txt");
        let table = reader
            .group_descriptor((number - 1) / per_group)
            .expect("its group")
            .inode_table as usize;
        let inode_at = table * block + ((number - 1) % per_group) as usize * inode_size;
        let (_, frag) = reader.lookup(b"/frag.bin").expect("lookup /frag.bin");
        let word =
            |area: &[u8], at: usize| u32::from_le_bytes(area[at..at + 4].try_into().unwrap());
        assert!(
            u16::from_le_bytes([frag.block[6], frag.block[7]]) >= 1,
            "the file's extents are in a leaf of their own"
        );
        let extent_node = u64::from(word(&frag.block, 16));
        let (_, d) = reader.lookup(b"/d").expect("lookup /d");
        let (_, bigdir) = reader.lookup(b"/bigdir").expect("lookup /bigdir");
        assert_ne!(
            bigdir.flags.bits() & 0x1000,
            0,
            "the checker indexed /bigdir"
        );
        let (_, x) = reader.lookup(b"/x").expect("lookup /x");
        assert_ne!(x.file_acl, 0, "the value is in an attribute block");
        (
            inode_at,
            extent_node as usize,
            first_blocks(&d)[0] as usize,
            first_blocks(&bigdir)[0] as usize,
            x.file_acl as usize,
        )
    };
    let extent_room = {
        let at = extent_node * block;
        usize::from(u16::from_le_bytes([pristine[at + 4], pristine[at + 5]]))
    };
    let cases: [(&str, usize, &str); 6] = [
        // The time the filesystem was last written.
        ("superblock", 1024 + 0x30, "superblock"),
        // The file's modification time.
        ("inode", inode_at + 0x10, "inode"),
        // The last slot of the leaf, past its entries.
        (
            "extent node",
            extent_node * block + 12 * extent_room,
            "extent node",
        ),
        // Slack in the last record, before the block's tail.
        (
            "directory block",
            dir_block * block + block - 13,
            "directory block",
        ),
        // The index root's flags word, which no read follows.
        ("index root", index_root * block + 31, "directory block"),
        // Between the attribute block's entries and its values.
        ("attribute block", xattr_block * block + 128, "xattr block"),
    ];
    for (what, at, object) in cases {
        let mut damaged = pristine.clone();
        damaged[at] ^= 0x02;
        std::fs::write(&image, &damaged).expect("write the damage");
        assert!(
            e2fsck_clean(&image).is_err(),
            "{what}: the checker refuses it"
        );

        let strictly = Reader::open(std::io::Cursor::new(damaged.as_slice()))
            .and_then(|mut reader| read_whole(&mut reader));
        assert!(
            matches!(
                &strictly,
                Err(ReadError::ChecksumMismatch { object: o, .. }) if *o == object
            ),
            "{what}: a strict read refuses it, got {strictly:?}"
        );

        let options = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut reader = Reader::open_with(std::io::Cursor::new(damaged.as_slice()), &options)
            .unwrap_or_else(|e| panic!("{what}: a lenient open: {e}"));
        read_whole(&mut reader).unwrap_or_else(|e| panic!("{what}: a lenient read: {e}"));
        let kept = reader.passed_deviations().findings();
        assert!(
            kept.iter()
                .any(|f| f.detail.starts_with(object) && f.detail.contains("checksum mismatch")),
            "{what}: a lenient read keeps it, kept {kept:?}"
        );
    }
}
