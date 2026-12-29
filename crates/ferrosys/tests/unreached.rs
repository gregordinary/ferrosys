//! The files no path reaches, held to what the whole filesystem says they are.
//!
//! Each filesystem here is read whole, then something its paths go through is overwritten: a
//! directory's block, an inode, a block of the inode table, any block at all. What no path
//! reaches afterwards is then the files whose way in went, each with the content and the
//! metadata it had, under the names that are left.
#![cfg(feature = "ext")]

mod util;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Seek};
use std::path::Path;

use ferrosys::ext::ondisk::InodeFlags;
use ferrosys::ext::{
    FormatOptions, OpenOptions, Profile, ReadError, ReadPolicy, Reader, Timestamp, TreeBuilder,
    Unreached, format,
};
use ferrosys::{FsTree, Metadata, NodeKind, Synthesis, TreeEntry, TreeError};
use util::{available, tool};

/// What a lost byte holds.
const LOST: u8 = 0xee;

/// The five-group ext4 a Linux 7.1 kernel filled, whose files are the kernel's own.
const KERNEL_USED: &[u8] = include_bytes!("fixtures/ext4-kernel-used-groups.sparse");

/// Filesystems a Linux 7.1 kernel wrote with a feature that changes where a directory's names
/// are, how they are read, or which inodes are files: directories kept in their inodes, an
/// index over a directory's blocks, and attribute values in inodes of their own.
const KERNEL_WROTE: &[(&str, &[u8])] = &[
    ("a kernel's", KERNEL_USED),
    (
        "a kernel's inline",
        include_bytes!("fixtures/ext4-kernel-inline.sparse"),
    ),
    (
        "a kernel's index",
        include_bytes!("fixtures/ext4-kernel-htree.sparse"),
    ),
    (
        "a kernel's ea_inode",
        include_bytes!("fixtures/ext4-kernel-ea-inode.sparse"),
    ),
];

type Image<'a> = Reader<Cursor<&'a [u8]>>;

fn strict(image: &[u8]) -> Result<Image<'_>, ReadError> {
    Reader::open(Cursor::new(image))
}

fn lenient(image: &[u8]) -> Result<Image<'_>, ReadError> {
    let options = OpenOptions::new().policy(ReadPolicy::Lenient);
    Reader::open_with(Cursor::new(image), &options)
}

/// A file as a tree gives it: its kind, its attributes, and its content or its target.
fn said<T: FsTree>(tree: &mut T, node: &T::Node, kind: NodeKind) -> String {
    let attributes = tree
        .stat(node, &Synthesis::new())
        .expect("the attributes read");
    let data = match kind {
        NodeKind::File { size } => {
            let mut data = vec![0u8; size as usize];
            let mut at = 0;
            while at < data.len() {
                let n = tree
                    .read_bytes(node, at as u64, &mut data[at..])
                    .expect("the file reads");
                assert!(n > 0, "a short file");
                at += n;
            }
            data
        }
        NodeKind::Symlink => tree.link_target(node).expect("the link reads"),
        _ => Vec::new(),
    };
    format!("{kind:?} {attributes:?} {}", util::hex(&data))
}

/// Each inode a whole filesystem's paths lead to, with its paths and what it holds.
fn whole(image: &[u8]) -> BTreeMap<u32, (Vec<String>, String)> {
    let mut out: BTreeMap<u32, (Vec<String>, String)> = BTreeMap::new();
    let mut reader = strict(image).expect("the whole filesystem opens");
    reader
        .walk_tree::<TreeError, _>(|reader, entry| {
            let number = entry.node.number().expect("an inode a reader loaded");
            let holds = said(reader, &entry.node, entry.kind);
            let path = String::from_utf8(entry.path).expect("a name in ASCII");
            out.entry(number)
                .or_insert_with(|| (Vec::new(), holds))
                .0
                .push(path);
            Ok(())
        })
        .expect("the tree walks");
    out
}

/// Each path of a tree of the unreached, its root left out, with its inode and what it holds.
fn view<R: Read + Seek>(tree: &mut Unreached<'_, R>) -> BTreeMap<String, (u32, String)> {
    let mut out = BTreeMap::new();
    let mut root = 0;
    tree.walk_tree::<TreeError, _>(|tree, entry: TreeEntry<_>| {
        let Some(number) = entry.node.inode().map(|inode| inode.number().unwrap()) else {
            assert_eq!(
                (entry.path.as_slice(), entry.kind),
                (&b""[..], NodeKind::Directory)
            );
            root += 1;
            return Ok(());
        };
        let holds = said(tree, &entry.node, entry.kind);
        let path = String::from_utf8(entry.path).expect("a name in ASCII");
        assert!(out.insert(path, (number, holds)).is_none(), "a path twice");
        Ok(())
    })
    .expect("the tree walks");
    assert_eq!(root, 1);
    out
}

/// The byte range of the first block of the directory at `path`, or `None` for one kept in its
/// inode, which has no block.
fn block_of(image: &[u8], path: &str) -> Option<std::ops::Range<usize>> {
    let mut reader = strict(image).expect("open");
    let (_, inode) = reader.lookup(path.as_bytes()).expect("the directory");
    if inode.flags.contains(InodeFlags::INLINE_DATA) {
        return None;
    }
    let held = reader.read_data(&inode).expect("its blocks");
    let size = 1024usize << reader.superblock().log_block_size;
    let at = (0..image.len())
        .step_by(size)
        .find(|&at| image[at..at + size] == held[..size])
        .expect("the block is in the image");
    Some(at..at + size)
}

/// [`block_of`], for a directory that has blocks.
fn first_block(image: &[u8], path: &str) -> std::ops::Range<usize> {
    block_of(image, path).expect("a directory with a block")
}

/// Where the entry named `name` begins in the first block of the directory at `path`.
fn entry_at(image: &[u8], path: &str, name: &str) -> usize {
    first_block(image, path)
        .find(|&at| image[at..].starts_with(name.as_bytes()))
        .expect("the entry")
        - 8
}

/// The byte range of inode `number`'s record.
fn record(image: &[u8], number: u32) -> std::ops::Range<usize> {
    let mut reader = strict(image).expect("open");
    let sb = reader.superblock().clone();
    let (group, index) = (
        (number - 1) / sb.inodes_per_group,
        (number - 1) % sb.inodes_per_group,
    );
    let table = reader.group_descriptor(group).expect("group").inode_table;
    let size = usize::from(sb.inode_size);
    let at = (table as usize * (1024 << sb.log_block_size)) + index as usize * size;
    at..at + size
}

fn number(image: &[u8], path: &str) -> u32 {
    let mut reader = strict(image).expect("open");
    reader
        .lookup_no_follow(path.as_bytes())
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .0
}

fn lose(image: &[u8], range: std::ops::Range<usize>) -> Vec<u8> {
    let mut damaged = image.to_vec();
    damaged[range].fill(LOST);
    damaged
}

/// This crate's own filesystem: three levels, a file with two names in two directories, a link,
/// and an attribute.
fn own(profile: Profile) -> Vec<u8> {
    let time = Timestamp::from_secs(1_700_000_000);
    let mut options = FormatOptions::new([0x42; 16], time, [0u8; 16]).profile(profile);
    options.feature = options.feature.with_block_size(1024);
    let (file, dir) = (Metadata::new(0o640, time), Metadata::new(0o750, time));
    let path = |path: &str| path.as_bytes().to_vec();
    let mut source = TreeBuilder::new()
        .directory(path("/a"), dir)
        .directory(path("/a/b"), dir)
        .directory(path("/a/b/c"), dir)
        .directory(path("/other"), dir)
        .file(path("/top"), vec![1; 3000], file)
        .file(path("/a/one"), vec![2; 5000], file)
        .xattr(b"user.k".to_vec(), vec![7; 30])
        .file(path("/a/b/two"), vec![3; 70_000], file)
        .file(path("/a/b/c/three"), vec![4; 10], file)
        .hardlink(path("/other/second"), path("/a/one"), file)
        .symlink(path("/a/link"), path("b/two"), Metadata::new(0o777, time));
    for i in 0..30u8 {
        source = source.file(path(&format!("/other/f{i:02}")), vec![i; 100], file);
    }
    format(source, 16 << 20, options)
        .expect("format")
        .into_bytes()
}

/// `mke2fs`'s filesystem over a host tree of two levels.
fn mke2fs(dir: &Path, options: &[&str]) -> Vec<u8> {
    let source = dir.join("source");
    if !source.exists() {
        for i in 0..6u32 {
            let sub = source.join(format!("d{i}/deeper"));
            std::fs::create_dir_all(&sub).expect("mkdir");
            for j in 0..5u32 {
                let body: Vec<u8> = (0..(i * 5 + j) * 997).map(|n| (n * 31 + i) as u8).collect();
                std::fs::write(source.join(format!("d{i}/f{j}")), &body).expect("write");
                std::fs::write(sub.join(format!("g{j}")), &body[..body.len() / 2]).expect("write");
            }
        }
    }
    let image = dir.join("volume.img");
    let _ = std::fs::remove_file(&image);
    let out = tool("mke2fs")
        .args(["-q", "-F", "-d"])
        .arg(&source)
        .args(options)
        .arg(&image)
        .arg("8M")
        .output()
        .expect("spawn mke2fs");
    assert!(
        out.status.success(),
        "{options:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&image).expect("read the image")
}

/// Every layout a record is judged differently on: with checksums and without, by extents and by
/// block maps, in one group and in several, at 128-byte inodes and at 256.
fn layouts() -> Vec<(String, Vec<u8>)> {
    let mut out = vec![
        ("this crate's".to_string(), own(Profile::Ext4)),
        ("this crate's ext2".to_string(), own(Profile::Ext2)),
    ];
    if available("mke2fs") {
        let dir = tempfile::tempdir().expect("temp dir");
        for options in [
            &["-t", "ext4", "-b", "1024", "-g", "2048"][..],
            &["-t", "ext4", "-b", "4096"],
            &["-t", "ext4", "-b", "1024", "-O", "^metadata_csum,uninit_bg"],
            &["-t", "ext3", "-b", "1024", "-g", "2048"],
            &["-t", "ext2", "-b", "1024", "-I", "128"],
        ] {
            out.push((format!("{options:?}"), mke2fs(dir.path(), options)));
        }
    }
    for (what, sparse) in KERNEL_WROTE {
        out.push(((*what).to_string(), util::unsparse(sparse)));
    }
    out
}

#[test]
fn a_filesystem_whose_paths_all_hold_has_nothing_unreached() {
    let mut images = layouts();
    // Names that are ciphertext, and names folded beside others that are, say where they lead
    // all the same.
    let encrypted = include_bytes!("fixtures/ext4-kernel-encrypt.sparse");
    let folded = include_bytes!("fixtures/ext4-kernel-casefold.sparse");
    images.push(("a kernel's encrypt".to_string(), util::unsparse(encrypted)));
    images.push(("a kernel's casefold".to_string(), util::unsparse(folded)));
    for (what, image) in images {
        let mut reader = strict(&image).expect("open");
        let mut tree = reader.unreached().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(tree.tops(), [], "{what}");
        assert_eq!((tree.unread(), tree.unlinked()), (0, 0), "{what}");
        assert_eq!(view(&mut tree).len(), 0, "{what}");
        assert!(tree.passed_deviations().is_empty(), "{what}");
    }
}

#[test]
fn a_lost_root_leaves_each_of_its_entries_under_its_number_and_all_below_under_their_names() {
    for (what, image) in layouts() {
        let was = whole(&image);
        // The root's names by the number of what each leads to.
        let mut tops = BTreeMap::new();
        for (&number, (paths, _)) in &was {
            for path in paths {
                if path.rfind('/') == Some(0) {
                    tops.insert(path[1..].to_string(), number);
                }
            }
        }
        // Every path of the whole tree, with its first name the number of what it leads to.
        let mut expected = BTreeMap::new();
        for (&number, (paths, holds)) in &was {
            for path in paths.iter().filter(|path| !path.is_empty()) {
                let (top, rest) = match path[1..].split_once('/') {
                    Some((top, rest)) => (top, format!("/{rest}")),
                    None => (&path[1..], String::new()),
                };
                let path = format!("/#{}{rest}", tops[top]);
                expected.insert(path, (number, holds.clone()));
            }
        }

        // The root's record, and its first block, each lost alone.
        for (lost, range, unread) in [
            ("record", Some(record(&image, 2)), 1),
            ("block", block_of(&image, "/"), 0),
        ] {
            let Some(range) = range else {
                continue;
            };
            let damaged = lose(&image, range);
            let mut reader = lenient(&damaged).expect("open");
            let mut tree = reader.unreached().expect("a lenient read");
            assert!(view(&mut tree) == expected, "{what}: the root's {lost}");
            assert_eq!(tree.unread(), unread, "{what}: the root's {lost}");
            assert_eq!(tree.held(), was.len() as u64 - unread, "{what}: {lost}");
            for top in tree.tops() {
                let is_dir = was[&top.inode].1.starts_with("Directory");
                assert_eq!(top.parent, is_dir.then_some(2), "{what}: {top:?}");
                assert_eq!(top.marked_in_use, Some(true), "{what}: {top:?}");
            }
            assert!(!tree.passed_deviations().is_empty(), "{what}");

            // A strict read refuses what a lenient one went past.
            let mut reader = strict(&damaged).expect("open");
            assert!(reader.unreached().is_err(), "{what}: the root's {lost}");
        }
    }
}

#[test]
fn a_filesystem_whose_inode_tables_are_lost_holds_no_record() {
    for (what, image) in layouts() {
        let mut reader = strict(&image).expect("open");
        let sb = reader.superblock().clone();
        let block = 1024usize << sb.log_block_size;
        let table = sb.inodes_per_group as usize * usize::from(sb.inode_size);
        for fill in [LOST, 0] {
            let mut damaged = image.clone();
            for group in 0..reader.group_count() {
                let desc = reader.group_descriptor(group).expect("a descriptor");
                let at = desc.inode_table as usize * block;
                damaged[at..at + table].fill(fill);
            }
            let mut reader = lenient(&damaged).expect("the superblock is whole");
            let tree = reader.unreached().expect("a lenient read");
            assert_eq!((tree.tops(), tree.held()), (&[][..], 0), "{what}");
            assert!(tree.unread() > 0, "{what}");
            assert!(!tree.passed_deviations().is_empty(), "{what}");
        }
    }
}

/// Lose each block of `image` in turn, and hold what a lenient reader finds unreached to what
/// its paths still lead to: between them they are every inode the damage left, each as it was.
fn hold_each_loss(what: &str, image: &[u8]) {
    let was = whole(image);
    let mut reader = strict(image).expect("open");
    let sb = reader.superblock().clone();
    let size = 1024usize << sb.log_block_size;
    let mut tables: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
    for &number in was.keys() {
        let at = record(image, number).start / size;
        tables.entry(at).or_default().insert(number);
    }
    // Every block of the metadata, and of what the directories hold: the first of each group,
    // and the directories' own. A file's block changes no path.
    let mut blocks: BTreeSet<usize> = tables.keys().copied().collect();
    for group in 0..reader.group_count() {
        let desc = reader.group_descriptor(group).expect("a descriptor");
        blocks.insert(desc.inode_bitmap as usize);
        blocks.insert(desc.block_bitmap as usize);
    }
    for (paths, holds) in was.values() {
        // An index is followed by a lookup and not by a read of every name, so what the two
        // reach differs where one is lost.
        let path = format!("{}/", paths[0]);
        let indexed = |reader: &mut Image<'_>| {
            let (_, inode) = reader.lookup(path.as_bytes()).expect("the directory");
            inode.flags.contains(InodeFlags::INDEX)
        };
        if holds.starts_with("Directory") && !indexed(&mut reader) {
            blocks.extend(block_of(image, &path).map(|at| at.start / size));
        }
    }

    let (mut unreached, mut unread) = (0, 0);
    for block in blocks {
        for fill in [LOST, 0] {
            let mut damaged = image.to_vec();
            damaged[block * size..(block + 1) * size].fill(fill);
            let mut reader = lenient(&damaged).expect("the superblock is whole");
            let gone = tables.get(&block).cloned().unwrap_or_default();
            // What a path of the whole tree still leads to, by a lookup of each.
            let mut led = BTreeSet::new();
            for (&number, (paths, _)) in &was {
                for path in paths {
                    let found = reader.lookup_no_follow(path.as_bytes());
                    if !gone.contains(&number) && found.is_ok_and(|(n, _)| n == number) {
                        led.insert(number);
                    }
                }
            }
            let mut tree = reader.unreached().expect("a lenient read");
            unread += tree.unread();
            let found = view(&mut tree);
            for (path, (number, holds)) in &found {
                assert_eq!(holds, &was[number].1, "{what}: block {block}: {path}");
            }
            let found: BTreeSet<u32> = found.values().map(|(number, _)| *number).collect();
            unreached += found.len();
            let left: BTreeSet<u32> = was
                .keys()
                .copied()
                .filter(|n| !gone.contains(n) && !led.contains(n))
                .collect();
            // A file with one name in each half is in both.
            let missing: Vec<_> = left.difference(&found).collect();
            assert!(
                missing.is_empty(),
                "{what}: block {block} of {fill:#x}: {missing:?}"
            );
            for number in found.difference(&left) {
                assert!(
                    was[number].0.len() > 1,
                    "{what}: block {block} of {fill:#x}: {number} has a path"
                );
            }
        }
    }
    assert!(unreached > 0 && unread > 0, "{what}: a loss that shows");
}

#[test]
fn between_the_paths_that_hold_and_the_unreached_is_every_file_a_lost_block_left() {
    let layouts = layouts();
    std::thread::scope(|scope| {
        for (what, image) in &layouts {
            // The index's one directory of note is thousands of files, and has its own gate.
            if !what.contains("index") {
                scope.spawn(|| hold_each_loss(what, image));
            }
        }
    });
}

#[test]
fn a_lost_directory_block_leaves_its_files_as_tops_and_its_directories_whole() {
    let image = own(Profile::Ext4);
    let (a, b, one) = (
        number(&image, "/a"),
        number(&image, "/a/b"),
        number(&image, "/a/one"),
    );
    let link = number(&image, "/a/link");
    let damaged = lose(&image, first_block(&image, "/a"));
    let mut reader = lenient(&damaged).expect("open");
    let mut tree = reader.unreached().expect("a lenient read");
    let paths: Vec<String> = view(&mut tree).into_keys().collect();
    // `/a/one` is `/other/second` too, so a path reaches it.
    let mut expected = vec![
        format!("/#{b}"),
        format!("/#{b}/c"),
        format!("/#{b}/c/three"),
        format!("/#{b}/two"),
        format!("/#{link}"),
    ];
    expected.sort();
    assert_eq!(paths, expected);
    assert_eq!(tree.top(b).expect("a top").parent, Some(a));
    assert_eq!(tree.top(link).expect("a top").parent, None);
    assert_eq!(tree.top(one), None);

    // A path in the tree resolves, a listing lists what the walk walks, and neither finds what
    // the filesystem's own paths reach.
    let found = tree
        .find(format!("/#{b}/c/../two").as_bytes())
        .expect("a path");
    assert_eq!(
        (found.name.as_slice(), found.kind),
        (&b"two"[..], NodeKind::File { size: 70_000 })
    );
    let root = tree.find(b"/").expect("the root");
    assert!(root.node.inode().is_none());
    let listed: Vec<Vec<u8>> = tree
        .list(&root.node)
        .expect("the root lists")
        .into_iter()
        .map(|child| child.name)
        .collect();
    assert_eq!(
        listed,
        [
            format!("#{b}").into_bytes(),
            format!("#{link}").into_bytes()
        ]
    );
    for nothing in ["/a", "/top", &format!("/#{one}"), &format!("/#0{b}"), "/#2"] {
        let missed = tree.find(nothing.as_bytes());
        assert!(
            matches!(missed, Err(TreeError::NotFound { .. })),
            "{nothing}: {missed:?}"
        );
    }
    let file = tree.find(format!("/#{b}/two").as_bytes()).expect("a path");
    assert!(tree.list(&file.node).is_err(), "a file lists nothing");
}

#[test]
fn a_directory_block_that_is_another_directorys_leads_to_nothing() {
    // The block `/a` keeps its names in, over the one `/other` does, and `/a`'s own lost: its
    // names read, in a block that is not the directory's, and what they name is unreached.
    for (what, image) in layouts().into_iter().take(2) {
        let (from, to) = (first_block(&image, "/a"), first_block(&image, "/other"));
        let mut damaged = image.clone();
        damaged.copy_within(from.clone(), to.start);
        damaged[from].fill(LOST);
        let mut reader = lenient(&damaged).expect("open");
        let tree = reader.unreached().expect("a lenient read");
        for lost in ["/a/b", "/a/link", "/a/one", "/other/f00"] {
            let number = number(&image, lost);
            assert!(tree.top(number).is_some(), "{what}: {lost}");
        }
        for reached in ["/other", "/a", "/top"] {
            assert_eq!(tree.top(number(&image, reached)), None, "{what}: {reached}");
        }
    }
}

#[test]
fn a_directory_block_with_one_byte_wrong_is_believed_where_nothing_can_say_so() {
    // One letter of a name: a checksum speaks for it, and without one the name is a name.
    for (what, image) in layouts().into_iter().take(2) {
        let mut damaged = image.clone();
        damaged[entry_at(&image, "/other", "f07") + 8] ^= 1;
        let mut reader = lenient(&damaged).expect("open");
        let sealed = reader.feature().has_metadata_csum();
        let tree = reader.unreached().expect("a lenient read");
        let lost = if sealed { 31 - 1 } else { 0 };
        assert_eq!(tree.tops().len(), lost, "{what}: {:?}", tree.tops());
    }
}

#[test]
fn a_name_of_another_type_than_its_inode_leads_to_nothing() {
    let image = own(Profile::Ext2);
    let mut damaged = image.clone();
    // `/top`, a file, recorded as a directory.
    damaged[entry_at(&image, "/", "top") + 7] = 2;
    let mut reader = lenient(&damaged).expect("open");
    let tree = reader.unreached().expect("a lenient read");
    let tops: Vec<u32> = tree.tops().iter().map(|top| top.inode).collect();
    assert_eq!(tops, [number(&image, "/top")]);
}

#[test]
fn a_directory_a_path_reaches_is_not_shown_again_below_a_lost_one() {
    let image = own(Profile::Ext2);
    let mut damaged = lose(&image, first_block(&image, "/a/b"));
    // `/a/b/c/three` made an entry for `/other`, which the root names.
    let at = entry_at(&image, "/a/b/c", "three");
    let other = number(&image, "/other");
    damaged[at..at + 4].copy_from_slice(&other.to_le_bytes());
    damaged[at + 7] = 2;
    let c = number(&image, "/a/b/c");
    let mut reader = lenient(&damaged).expect("open");
    let mut tree = reader.unreached().expect("a lenient read");
    let paths: Vec<String> = view(&mut tree).into_keys().collect();
    assert!(paths.contains(&format!("/#{c}")), "{paths:?}");
    assert!(!paths.contains(&format!("/#{c}/three")), "{paths:?}");
    let said = format!("/#{c}/three: ");
    let passed = tree.passed_deviations().findings();
    assert!(
        passed.iter().any(|f| f.detail.contains(&said)),
        "{passed:?}"
    );
}

/// The free slot after the last inode of `group` in use, with a copy of `/top`'s record in it
/// that `change` is made to, and the bitmap marking it in use where `marked`.
fn planted(
    image: &[u8],
    group: u32,
    marked: bool,
    change: impl FnOnce(&mut [u8]),
) -> (Vec<u8>, u32) {
    let mut reader = strict(image).expect("open");
    let sb = reader.superblock().clone();
    let number = (group + 1) * sb.inodes_per_group;
    let bitmap = reader.group_descriptor(group).expect("group").inode_bitmap as usize
        * (1024 << sb.log_block_size);
    let index = sb.inodes_per_group as usize - 1;
    let mut out = image.to_vec();
    let (from, to) = (
        record(image, self::number(image, "/top")),
        record(image, number),
    );
    assert!(
        image[to.clone()].iter().all(|&byte| byte == 0),
        "a free slot"
    );
    out.copy_within(from, to.start);
    change(&mut out[to]);
    let bit = &mut out[bitmap + index / 8];
    *bit = *bit & !(1 << (index % 8)) | u8::from(marked) << (index % 8);
    (out, number)
}

#[test]
fn without_a_checksum_a_record_is_a_file_where_its_fields_are_ones_a_file_has() {
    let image = own(Profile::Ext2);
    // Unchanged, it is a file in use by its record, whatever the bitmap says.
    for marked in [false, true] {
        let (damaged, number) = planted(&image, 0, marked, |_| {});
        let mut reader = strict(&damaged).expect("open");
        let tree = reader.unreached().expect("the records hold");
        let top = tree.top(number).expect("a file");
        assert_eq!(top.marked_in_use, Some(marked));
        assert_eq!((tree.tops().len(), tree.unread()), (1, 0));
    }
    type Change = fn(&mut [u8]);
    let changes: [(&str, Change); 6] = [
        ("no type of file", |raw| raw[1] = 0xf0),
        ("a time of deletion", |raw| raw[0x14] = 1),
        ("a fragment address", |raw| raw[0x70] = 1),
        ("a block past the end", |raw| raw[0x28 + 3] = 0x7f),
        ("an attribute block past the end", |raw| {
            raw[0x68 + 3] = 0x7f
        }),
        ("an extra area of three bytes", |raw| raw[0x80] = 3),
    ];
    for (what, change) in changes {
        for marked in [false, true] {
            let (damaged, _) = planted(&image, 0, marked, change);
            let mut reader = lenient(&damaged).expect("open");
            let tree = reader.unreached().expect("a lenient read");
            assert_eq!(tree.tops(), [], "{what}");
            // Only what the bitmap marks in use is a file that was lost.
            assert_eq!(tree.unread(), u64::from(marked), "{what}");
        }
    }
}

#[test]
fn a_slot_its_groups_descriptor_says_was_never_given_out_holds_no_file() {
    if !available("mke2fs") {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    // Descriptors with a checksum and inodes without: the flag and the count are believed, and
    // the slots they leave out are not asked. `/top` is not in this tree, so `/d0/f1` stands.
    let options = [
        "-t",
        "ext4",
        "-b",
        "1024",
        "-g",
        "2048",
        "-O",
        "^metadata_csum,uninit_bg",
    ];
    let image = mke2fs(dir.path(), &options);
    let from = record(&image, number(&image, "/d0/f1"));
    let mut reader = strict(&image).expect("open");
    let sb = reader.superblock().clone();
    let (mut counted, mut flagged) = (0, 0);
    for group in 0..reader.group_count() {
        let desc = reader.group_descriptor(group).expect("a descriptor");
        if desc.itable_unused == 0 {
            continue;
        }
        *if desc.flags & 1 != 0 {
            &mut flagged
        } else {
            &mut counted
        } += 1;
        let mut damaged = image.clone();
        let slot = record(&image, (group + 1) * sb.inodes_per_group);
        damaged.copy_within(from.clone(), slot.start);
        let mut reader = strict(&damaged).expect("open");
        let tree = reader.unreached().expect("the records hold");
        assert_eq!((tree.tops(), tree.unread()), (&[][..], 0), "group {group}");
    }
    assert!(counted > 0 && flagged > 0, "{counted} and {flagged}");
}

/// A directory's size says how many blocks it has, and what names it holds is in the blocks
/// themselves. One that is as large as the filesystem takes no name from a search.
#[test]
fn a_directorys_size_past_its_blocks_costs_no_name() {
    let image = own(Profile::Ext2);
    let resized = |paths: &[(&str, u32)]| {
        let mut resized = image.clone();
        for &(path, blocks) in paths {
            let at = record(&image, number(&image, path)).start;
            resized[at + 4..at + 8].copy_from_slice(&(blocks << 10).to_le_bytes());
        }
        resized
    };
    // Sixteen thousand blocks. The root's size alone passes them, and so do the others together.
    for sizes in [
        &[("/", 20_000)][..],
        &[("/a", 10_000), ("/a/b", 10_000), ("/other", 10_000)],
    ] {
        let damaged = resized(sizes);
        let mut reader = lenient(&damaged).expect("open");
        let mut tree = reader.unreached().expect("a lenient read");
        assert_eq!(view(&mut tree), BTreeMap::new(), "{sizes:?}");
        assert!(!tree.passed_deviations().is_empty());

        // With the root's block lost as well, all that was below it is there by name.
        let lost = block_of(&image, "/").expect("a block");
        let (mut without, mut damaged) = (lose(&image, lost.clone()), lose(&damaged, lost));
        let names = |image: &mut Vec<u8>| -> Vec<String> {
            let mut reader = lenient(image).expect("open");
            let mut tree = reader.unreached().expect("a lenient read");
            view(&mut tree).into_keys().collect()
        };
        let held = names(&mut without);
        assert!(held.len() > 5, "{held:?}");
        assert_eq!(names(&mut damaged), held, "{sizes:?}");
    }
}

#[test]
fn an_index_that_is_lost_takes_no_name_with_it() {
    let image = util::unsparse(include_bytes!("fixtures/ext4-kernel-htree.sparse"));
    let was = whole(&image);
    let mut reader = strict(&image).expect("open");
    let mut held = 0;
    for (paths, holds) in was
        .values()
        .filter(|(_, holds)| holds.starts_with("Directory"))
    {
        let path = format!("{}/", paths[0]);
        let (_, inode) = reader.lookup(path.as_bytes()).expect("the directory");
        if !inode.flags.contains(InodeFlags::INDEX) {
            continue;
        }
        held += 1;
        // The block the index begins in holds `.` and `..` and no other name.
        let damaged = lose(&image, first_block(&image, &path));
        let mut reader = lenient(&damaged).expect("open");
        let tree = reader.unreached().expect("a lenient read");
        assert_eq!(
            (tree.tops(), tree.unread()),
            (&[][..], 0),
            "{path}: {holds}"
        );
        assert!(!tree.passed_deviations().is_empty(), "{path}");
    }
    assert!(held > 0, "a directory with an index");
}

#[test]
fn directories_that_name_each_other_in_a_ring_are_under_the_lowest_numbered() {
    let image = own(Profile::Ext2);
    let (a, b, c) = (
        number(&image, "/a"),
        number(&image, "/a/b"),
        number(&image, "/a/b/c"),
    );
    // `/a/b/c/three` made a directory entry for `/a`, and the root's names lost: nothing leads
    // into the three, and each leads to the next.
    let mut damaged = lose(&image, first_block(&image, "/"));
    let at = entry_at(&image, "/a/b/c", "three");
    damaged[at..at + 4].copy_from_slice(&a.to_le_bytes());
    damaged[at + 7] = 2;
    let mut reader = lenient(&damaged).expect("open");
    let mut tree = reader.unreached().expect("a lenient read");
    let lowest = a.min(b).min(c);
    let ring: Vec<u32> = tree
        .tops()
        .iter()
        .map(|top| top.inode)
        .filter(|n| [a, b, c].contains(n))
        .collect();
    assert_eq!(ring, [lowest]);
    // The walk goes once round and names the return.
    let numbers: Vec<u32> = view(&mut tree)
        .values()
        .map(|(number, _)| *number)
        .collect();
    for number in [a, b, c, self::number(&image, "/a/b/two")] {
        assert!(numbers.contains(&number), "{number}");
    }
}

#[test]
fn what_a_bitmap_says_of_a_file_is_said_and_does_not_hide_it() {
    // Without checksums a bitmap is believed for nothing: cleared, every file is still found.
    // With them, one that does not hold says nothing at all.
    for (what, image) in layouts().into_iter().take(2) {
        let mut reader = strict(&image).expect("open");
        let bitmap = reader.group_descriptor(0).expect("group 0").inode_bitmap as usize * 1024;
        let sealed = reader.feature().has_metadata_csum();
        let mut damaged = lose(&image, record(&image, 2));
        damaged[bitmap..bitmap + 1024].fill(0);
        let mut reader = lenient(&damaged).expect("open");
        let tree = reader.unreached().expect("a lenient read");
        let top = number(&image, "/top");
        let found = tree
            .top(top)
            .unwrap_or_else(|| panic!("{what}: {:?}", tree.tops()));
        assert_eq!(found.marked_in_use, (!sealed).then_some(false), "{what}");
    }
}

#[test]
fn a_kernels_files_are_found_by_a_copy_of_a_superblock_whose_flags_are_older() {
    let image = util::unsparse(KERNEL_USED);
    let was = whole(&image);
    // The start of the volume through the root's record: the superblock, the descriptors, and
    // the first group's bitmaps with them.
    let end = record(&image, 2).end;
    let damaged = lose(&image, 0..end);
    let options = OpenOptions::new()
        .policy(ReadPolicy::Lenient)
        .superblock((1 + 8192) * 1024);
    let mut reader = Reader::open_with(Cursor::new(&damaged[..]), &options).expect("open");
    let mut tree = reader.unreached().expect("a lenient read");
    let found = view(&mut tree);
    let mut expected = BTreeMap::new();
    for (&number, (paths, holds)) in was.iter().filter(|(number, _)| **number != 2) {
        for path in paths {
            let top = path[1..].split('/').next().expect("a name");
            let rest = &path[1 + top.len()..];
            let top = self::number(&image, &format!("/{top}"));
            expected.insert(format!("/#{top}{rest}"), (number, holds.clone()));
        }
    }
    assert_eq!(
        found.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    assert!(found == expected);
}

#[test]
fn a_file_deleted_while_it_was_open_is_counted_and_not_shown() {
    // `/top` with no link and no name, and its bit still set, as a crash leaves one.
    let image = own(Profile::Ext2);
    let mut damaged = image.clone();
    let at = record(&image, number(&image, "/top")).start;
    damaged[at + 0x1a..at + 0x1c].fill(0);
    let name = entry_at(&image, "/", "top");
    damaged[name..name + 4].fill(0);
    let mut reader = strict(&damaged).expect("open");
    let tree = reader.unreached().expect("nothing here is a deviation");
    assert_eq!(
        (tree.tops(), tree.unlinked(), tree.unread()),
        (&[][..], 1, 0)
    );
}
