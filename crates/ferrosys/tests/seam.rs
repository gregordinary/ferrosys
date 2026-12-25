//! The gate for the crate's family-agnostic surface: what a caller reaches without naming
//! a family, driven against every family this crate writes.
//!
//! Everything here is written in root vocabulary alone — `ferrosys::open`, `ferrosys::FsTree`,
//! `ferrosys::Finding` — and never in a family's own. That is the point: these cases pass only
//! while the shared surface is genuinely usable without knowing which format answered, and each
//! family runs the same cases against itself.
//!
//! The one thing here that does name a family is each fixture: an image has to be written by
//! something, and each family's module formats its own with that family's writer. The ext
//! cases sit at the top of the file and the FAT, exFAT, btrfs and APFS cases in a module each, so
//! the target needs ext and each module needs its own family besides. What a build carrying some
//! other set of families reaches is pinned by the API snapshots instead, which is the
//! instrument that notices an item gated on the wrong family.
#![cfg(feature = "ext")]

mod util;

use std::io::Cursor;

use ferrosys::{
    Attributes, Direction, Family, FidelityReport, Filesystem, FsReader, FsTree, Metadata,
    NodeKind, OpenOptions, Property, ReadPolicy, Severity, Synthesis, Timestamp, TreeEntry,
    TreeError, open, open_with,
};

/// A formatted image holding a small tree, built through the ext writer. Nothing below reads it
/// through ext vocabulary.
fn image() -> Vec<u8> {
    use ferrosys::ext::{FormatOptions, TreeBuilder, format};

    let time = Timestamp::from_secs(1_700_000_000);
    let source = TreeBuilder::new()
        .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
        .file(
            b"/etc/hostname".to_vec(),
            b"ferrosys\n".to_vec(),
            Metadata::new(0o644, time).owned_by(0, 42),
        )
        .file(
            b"/etc/issue".to_vec(),
            b"welcome\n".to_vec(),
            Metadata::new(0o600, time),
        )
        .xattr(b"user.note".to_vec(), b"hello".to_vec())
        .symlink(
            b"/etc/mtab".to_vec(),
            b"/proc/mounts".to_vec(),
            Metadata::new(0o777, time),
        )
        .file(
            b"/one".to_vec(),
            b"shared\n".to_vec(),
            Metadata::new(0o644, time),
        )
        .hardlink(
            b"/two".to_vec(),
            b"/one".to_vec(),
            Metadata::new(0o644, time),
        );

    format(
        source,
        16 << 20,
        FormatOptions::new([0x33; 16], time, [0; 16]),
    )
    .expect("format")
    .into_bytes()
}

/// One name a walk reached, as this file compares them.
type Name = (String, NodeKind);
/// One name that shares its node with another, and the identity they share.
type Shared = (String, u64);

/// Hold a lookup, a listing and a filesystem's room to its walk, through the shared surface
/// alone.
///
/// Every name the walk reaches is found at its path, as the kind the walk gave it — a symbolic
/// link aside, which a lookup follows to wherever it leads. Every directory lists exactly the
/// names the walk reached directly below it, in byte order, each as the same kind. A path that
/// names nothing is [`TreeError::NotFound`], a file is no directory to list, and the room the
/// filesystem reports is some of it in use and none of it more than it holds.
fn hold_lookup_and_listing_to_the_walk<T: FsTree>(tree: &mut T) {
    let (names, _) = walk(tree);
    let at = |path: &str| {
        if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        }
    };
    let mut first_file = None;
    for (path, kind) in &names {
        if *kind == NodeKind::Symlink {
            continue;
        }
        let found = tree
            .find(at(path).as_bytes())
            .unwrap_or_else(|e| panic!("{path} is found: {e}"));
        assert_eq!(
            &found.kind, kind,
            "{path} is found as the kind the walk gave it"
        );
        let last = path.rsplit('/').next().unwrap_or("");
        assert_eq!(found.name, last.as_bytes(), "{path}: the name it ends at");
        if matches!(kind, NodeKind::File { .. }) && first_file.is_none() {
            first_file = Some(found.node);
        }
    }
    for (dir, kind) in &names {
        if *kind != NodeKind::Directory {
            continue;
        }
        let node = tree.find(at(dir).as_bytes()).expect("the directory").node;
        let listed: Vec<(String, NodeKind)> = tree
            .list(&node)
            .unwrap_or_else(|e| panic!("{dir} lists: {e}"))
            .into_iter()
            .map(|child| {
                (
                    String::from_utf8_lossy(&child.name).into_owned(),
                    child.kind,
                )
            })
            .collect();
        let mut below: Vec<(String, NodeKind)> = names
            .iter()
            .filter_map(|(path, kind)| {
                let rest = path.strip_prefix(dir.as_str())?.strip_prefix('/')?;
                (!rest.is_empty() && !rest.contains('/')).then(|| (rest.to_string(), *kind))
            })
            .collect();
        below.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        assert_eq!(
            listed, below,
            "{dir}: the names the walk reached below it, in byte order"
        );
    }
    assert!(matches!(
        tree.find(b"/no/such/path"),
        Err(TreeError::NotFound { .. })
    ));
    let file = first_file.expect("the tree holds a file");
    assert!(
        matches!(tree.list(&file), Err(TreeError::Malformed { .. })),
        "a file is no directory to list"
    );
    let usage = tree.usage().expect("the filesystem's room");
    assert!(usage.unit > 0, "{usage:?}");
    assert!(
        usage.free < usage.total,
        "a formatted filesystem uses some of its room: {usage:?}"
    );
}

/// Every name a walk reached, plus whichever of them share a node.
fn walk<T: FsTree>(tree: &mut T) -> (Vec<Name>, Vec<Shared>) {
    let mut names: Vec<Name> = Vec::new();
    let mut shared: Vec<Shared> = Vec::new();
    tree.walk_tree::<TreeError, _>(|_, entry: TreeEntry<T::Node>| {
        let path = String::from_utf8_lossy(&entry.path).into_owned();
        if let Some(id) = entry.shared {
            shared.push((path.clone(), id));
        }
        names.push((path, entry.kind));
        Ok(())
    })
    .expect("the walk succeeds");
    (names, shared)
}

/// A tree nested past the longest path a walk builds, 4,096 bytes: a hundred and twenty
/// directories of 37-byte names, each inside the one before, and a file at the bottom.
fn deep_tree() -> ferrosys::TreeBuilder {
    let time = Timestamp::from_secs(1_700_000_000);
    let mut source = ferrosys::TreeBuilder::new();
    let mut path = Vec::new();
    for level in 0..120 {
        path.extend_from_slice(format!("/{level:03}-a-component-of-substantial-length").as_bytes());
        source = source.directory(path.clone(), Metadata::new(0o755, time));
    }
    assert!(path.len() > 4096, "the tree reaches past the bound");
    path.extend_from_slice(b"/bottom");
    source.file(path, b"deep\n".to_vec(), Metadata::new(0o644, time))
}

/// Hold a filesystem holding [`deep_tree`]'s tree, and its scan, to what a tree that deep is:
/// well-formed. A walk hands out paths to the bound and stops at the first past it, as a limit
/// on the path rather than a verdict about the filesystem, and a scan reads the tree whole and
/// finds nothing.
fn hold_a_deep_tree_to_the_path_bound<T: FsTree>(tree: &mut T, scanned: &ferrosys::FindingReport) {
    let mut longest = 0;
    let walked = tree.walk_tree::<TreeError, _>(|_, entry: TreeEntry<T::Node>| {
        longest = longest.max(entry.path.len());
        Ok(())
    });
    assert!(
        matches!(
            walked,
            Err(TreeError::LimitExceeded {
                bound: ferrosys::Bound::PathBytes,
                ..
            })
        ),
        "{walked:?}"
    );
    assert!((4096 - 2 * 38..=4096).contains(&longest), "{longest}");
    assert!(scanned.is_clean(), "{}", scanned.to_table());
}

#[test]
fn a_tree_deeper_than_a_walk_builds_is_a_limit_to_the_walk_and_whole_to_the_scan() {
    use ferrosys::ext::{FormatOptions, format};

    let bytes = format(
        deep_tree(),
        16 << 20,
        FormatOptions::new([0x33; 16], Timestamp::from_secs(1_700_000_000), [0; 16]),
    )
    .expect("format")
    .into_bytes();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };
    let scanned = reader.scan().to_report();
    hold_a_deep_tree_to_the_path_bound(&mut reader, &scanned);
}

#[test]
fn opening_an_image_without_naming_a_family_hands_back_the_family_that_claimed_it() {
    let bytes = image();
    let reader = open(Cursor::new(&bytes)).expect("open");
    assert_eq!(reader.family(), Family::Ext);
    // The variant matches what detection says about the same bytes, so the two answers
    // about one image cannot disagree.
    assert_eq!(
        ferrosys::detect(Cursor::new(&bytes)).expect("detect"),
        Filesystem::Ext(ferrosys::ext::Profile::Ext4)
    );
    // The enum is `#[non_exhaustive]`, so a caller matches with a wildcard and adding a
    // family later is not a breaking change.
    match reader {
        FsReader::Ext(mut r) => {
            assert_eq!(r.inode(2).expect("root inode").mode & 0o170000, 0o040000);
        }
        _ => panic!("the ext family claimed the image"),
    }
}

#[test]
fn a_filesystem_inside_a_larger_source_opens_at_the_offset_it_was_given() {
    const BASE: u64 = 1 << 20;
    let mut disk = vec![0u8; BASE as usize];
    disk.extend_from_slice(&image());

    // At the start of the source there is nothing to open, and the failure says so rather
    // than a family's own refusal.
    match open(Cursor::new(&disk)) {
        Err(ferrosys::OpenError::Detect(_)) => {}
        Err(other) => panic!("expected a detection failure, got {other}"),
        Ok(_) => panic!("the head of the disk is not a filesystem"),
    }

    let reader = open_with(Cursor::new(&disk), &OpenOptions::new().base(BASE)).expect("open");
    assert_eq!(reader.family(), Family::Ext);
}

#[test]
fn a_walk_yields_the_root_first_and_then_the_tree_in_order() {
    let bytes = image();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };

    let (names, shared) = walk(&mut reader);
    let paths: Vec<&str> = names.iter().map(|(p, _)| p.as_str()).collect();

    // The root comes first, under the empty path: a sink that has to apply the root's own
    // metadata needs no second way of asking for it.
    assert_eq!(paths[0], "", "the root is the walk's first entry");
    assert_eq!(names[0].1, NodeKind::Directory);

    // Then the tree, parent before child, which is what lets a sink hold one open handle
    // per directory on the current path rather than one per directory in the tree.
    assert!(paths.contains(&"/etc"), "{paths:?}");
    let etc = paths.iter().position(|p| *p == "/etc").expect("/etc");
    let hostname = paths
        .iter()
        .position(|p| *p == "/etc/hostname")
        .expect("/etc/hostname");
    assert!(etc < hostname, "a parent precedes its children: {paths:?}");

    // Each kind reaches the shared frame as itself, sizes and link targets included.
    let kind = |path: &str| names.iter().find(|(p, _)| p == path).expect(path).1;
    assert_eq!(kind("/etc"), NodeKind::Directory);
    assert_eq!(kind("/etc/hostname"), NodeKind::File { size: 9 });
    assert_eq!(kind("/etc/mtab"), NodeKind::Symlink);

    // The two names for one file both carry the same identity, and nothing else carries
    // one — which is what keeps a sink's hard-link table down to the tree's actual links.
    assert_eq!(
        shared.len(),
        2,
        "exactly the two names for one node: {shared:?}"
    );
    assert_eq!(shared[0].1, shared[1].1, "both names name one node");
    let linked: Vec<&str> = shared.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(linked, ["/one", "/two"]);
}

#[test]
fn a_lookup_a_listing_and_the_room_agree_with_the_walk() {
    let FsReader::Ext(mut reader) = open(Cursor::new(image())).expect("opens") else {
        panic!("an ext filesystem");
    };
    hold_lookup_and_listing_to_the_walk(&mut reader);
}

#[test]
fn a_stat_is_complete_and_says_nothing_was_invented() {
    let bytes = image();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };

    let mut seen: Vec<(String, Attributes)> = Vec::new();
    reader
        .walk_tree::<TreeError, _>(|tree, entry| {
            let attrs = tree.stat(&entry.node, &Synthesis::new())?;
            seen.push((String::from_utf8_lossy(&entry.path).into_owned(), attrs));
            Ok(())
        })
        .expect("the walk succeeds");

    let at = |path: &str| {
        &seen
            .iter()
            .find(|(p, _)| p == path)
            .unwrap_or_else(|| panic!("{path} was walked"))
            .1
    };

    // ext records every property the shared frame names, so nothing is invented — whatever
    // synthesis inputs the caller supplied.
    for (path, attrs) in &seen {
        assert!(
            attrs.synthesized.is_empty(),
            "{path} reported an invented property: {:?}",
            attrs.synthesized
        );
    }

    let hostname = at("/etc/hostname");
    assert_eq!(hostname.meta.mode, 0o644);
    assert_eq!((hostname.meta.uid, hostname.meta.gid), (0, 42));
    assert_eq!(hostname.meta.mtime, Timestamp::from_secs(1_700_000_000));

    // Attributes come back through the same call, in the boundary form, so a sink never
    // asks a second question to get them.
    let issue = at("/etc/issue");
    assert_eq!(issue.xattrs.len(), 1);
    assert_eq!(issue.xattrs[0].name, b"user.note");
    assert_eq!(issue.xattrs[0].value, b"hello");
    assert!(at("/etc/hostname").xattrs.is_empty());
}

/// A source written outside the crate builds its entries through the constructors, since
/// neither `SourceEntry` nor `Metadata` can be written as a literal here, and what it built
/// is what the image holds.
#[test]
fn a_source_written_outside_the_crate_builds_its_entries_through_the_constructors() {
    use ferrosys::ext::{FormatOptions, format};
    use ferrosys::{EntryKind, FileContent, Source, SourceEntry, Xattr};

    struct Listed(Vec<SourceEntry>);
    impl Source for Listed {
        fn into_entries(self) -> Vec<SourceEntry> {
            self.0
        }
    }

    let time = Timestamp::from_secs(1_700_000_000);
    let later = Timestamp::from_secs(1_700_000_100);
    let mut meta = Metadata::new(0o640, time).with_times(later, later, time);
    meta.uid = 7;
    let source = Listed(vec![
        SourceEntry::new(
            b"/etc".to_vec(),
            EntryKind::Directory,
            Metadata::new(0o755, time),
        ),
        SourceEntry::new(
            b"/etc/motd".to_vec(),
            EntryKind::File(FileContent::from(b"hello\n".to_vec())),
            meta,
        )
        .with_xattrs(vec![Xattr {
            name: b"user.origin".to_vec(),
            value: b"listed".to_vec(),
        }]),
    ]);
    let bytes = format(
        source,
        16 << 20,
        FormatOptions::new([0x34; 16], time, [0; 16]),
    )
    .expect("format")
    .into_bytes();

    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };
    let mut motd = None;
    reader
        .walk_tree::<TreeError, _>(|tree, entry| {
            if entry.path == b"/etc/motd" {
                motd = Some(tree.stat(&entry.node, &Synthesis::new())?);
            }
            Ok(())
        })
        .expect("the walk succeeds");
    let motd = motd.expect("/etc/motd was walked");
    // A source stating no birth time is written the modification time in its place.
    assert_eq!(motd.meta, meta.with_birth_time(meta.mtime));
    assert_eq!(motd.xattrs.len(), 1);
    assert_eq!(motd.xattrs[0].name, b"user.origin");
    assert_eq!(motd.xattrs[0].value, b"listed");
}

#[test]
fn a_synthesis_input_never_overrides_what_the_image_holds() {
    // The inputs answer for a format that records nothing. A family that records a property
    // ignores them, so an ext image extracts as itself however permissive a caller asked to
    // be — otherwise naming a mode would silently rewrite a whole tree's permissions.
    let bytes = image();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };
    let permissive = Synthesis::new().owner(1000, 1000).modes(0o777, 0o777);

    let root = reader.inode(2).expect("root inode");
    let attrs = reader.stat(&root, &permissive).expect("stat the root");
    assert_eq!(attrs.meta.mode, 0o755, "the image's mode, not the input's");
    assert_eq!((attrs.meta.uid, attrs.meta.gid), (0, 0));
    assert!(attrs.synthesized.is_empty());
}

#[test]
fn a_files_bytes_stream_through_the_shared_surface() {
    let bytes = image();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };

    let mut read: Option<Vec<u8>> = None;
    let mut target: Option<Vec<u8>> = None;
    reader
        .walk_tree::<TreeError, _>(|tree, entry| {
            match entry.kind {
                NodeKind::File { size } if entry.path == b"/etc/hostname" => {
                    // Filled a window at a time, which is what keeps a sink's memory the
                    // size of its buffer rather than of the largest file in the tree.
                    let mut out = Vec::new();
                    let mut buf = [0u8; 4];
                    let mut offset = 0u64;
                    while offset < size {
                        let filled = tree.read_bytes(&entry.node, offset, &mut buf)?;
                        if filled == 0 {
                            break;
                        }
                        out.extend_from_slice(&buf[..filled]);
                        offset += filled as u64;
                    }
                    read = Some(out);
                }
                NodeKind::Symlink => target = Some(tree.link_target(&entry.node)?),
                _ => {}
            }
            Ok(())
        })
        .expect("the walk succeeds");

    assert_eq!(read.expect("/etc/hostname was read"), b"ferrosys\n");
    assert_eq!(target.expect("the symlink was resolved"), b"/proc/mounts");
}

#[test]
fn the_wrong_operation_for_a_node_is_a_typed_error_rather_than_a_wrong_answer() {
    let bytes = image();
    let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
        panic!("the ext family claimed the image")
    };
    // A directory is not a symbolic link, and asking for its target must not read its block
    // area as a path — which is the shape of bug that turns a block pointer into a filename.
    let root = reader.inode(2).expect("root inode");
    let err = reader
        .link_target(&root)
        .expect_err("the root is not a symbolic link");
    assert!(
        matches!(
            err,
            TreeError::Malformed {
                family: Family::Ext,
                ..
            }
        ),
        "expected a malformed-node error, got {err}"
    );
}

#[test]
fn an_inode_naming_no_file_type_stops_the_walk_rather_than_being_guessed_at() {
    // The type nibble of a mode names one of seven things. An image opened leniently — which
    // is what every extraction does, so that a report describes a bad image rather than
    // refusing it — reaches the walk with whatever the bytes said, so a nibble naming none
    // of the seven is the image's claim and not a fact. Resolving it to the nearest kind
    // would turn an unreadable inode into a socket a sink then goes and creates.
    let mut bytes = image();

    // The root inode is the second in the table, and `S_IFDIR` sits in the high nibble of
    // its first field. Find where the table begins the way the image itself says to: the
    // first group descriptor's `bg_inode_table` at offset 0x08, times the block size.
    let block_size = 1usize << (10 + u32::from(bytes[1024 + 0x18]));
    let desc = block_size.max(1024) + if block_size == 1024 { 1024 } else { 0 };
    let table = u32::from_le_bytes([
        bytes[desc + 0x08],
        bytes[desc + 0x09],
        bytes[desc + 0x0a],
        bytes[desc + 0x0b],
    ]) as usize;
    let inode_size = u16::from_le_bytes([bytes[1024 + 0x58], bytes[1024 + 0x59]]) as usize;
    // Inode numbers are one-based, so inode 2 is the second entry in the table.
    let root = table * block_size + inode_size;
    let mode = u16::from_le_bytes([bytes[root], bytes[root + 1]]);
    assert_eq!(mode & 0o170000, 0o040000, "the root inode was located");
    // `0o030000` is not one of the seven types a mode names.
    let broken = (mode & 0o7777) | 0o030000;
    bytes[root..root + 2].copy_from_slice(&broken.to_le_bytes());

    let FsReader::Ext(mut reader) = open_with(
        Cursor::new(&bytes),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .expect("the image still classifies and opens") else {
        panic!("the ext family claimed the image")
    };

    let err = reader
        .walk_tree::<TreeError, _>(|_, _| Ok(()))
        .expect_err("a node naming no file type stops the walk");
    match err {
        TreeError::Malformed {
            family, ref detail, ..
        } => {
            assert_eq!(family, Family::Ext);
            assert!(detail.contains("file type"), "{detail}");
        }
        other => panic!("expected a malformed-node error, got {other}"),
    }
}

#[test]
fn a_scan_projects_into_the_shared_findings_frame() {
    let bytes = image();
    let FsReader::Ext(mut reader) = open_with(
        Cursor::new(&bytes),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .expect("open") else {
        panic!("the ext family claimed the image")
    };

    // A sound image this crate wrote is clean in the shared frame as well as in ext's own.
    let report = reader.scan().to_report();
    assert!(report.is_clean(), "{}", report.to_table());
    assert_eq!(report.worst_severity(), None);
    assert!(!report.has_fatal(ReadPolicy::Strict));
    assert_eq!(report.to_table(), "no findings\n");

    // A superblock field the checksum covers, changed: the image parses and is no longer
    // self-consistent, so the scan has something to report through the shared frame.
    let mut damaged = bytes.clone();
    damaged[1024 + 0x30] ^= 0xff;
    let FsReader::Ext(mut reader) = open_with(
        Cursor::new(&damaged),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .expect("open") else {
        panic!("the ext family claimed the image")
    };
    let report = reader.scan().to_report();
    assert!(!report.is_clean());
    let finding = &report.findings()[0];
    assert_eq!(finding.family, Family::Ext);
    assert_eq!(finding.severity, Severity::Integrity);
    // The subsystem is ext's own word, carried as a string so a later family carries its
    // own rather than borrowing one that means nothing about it.
    assert_eq!(finding.category, "superblock");
    assert!(report.has_fatal(ReadPolicy::Strict));
    // And the rendered documents are the shared ones, so one parser reads every family.
    assert!(report.to_json().contains("\"family\":\"ext\""));
    assert!(
        report
            .to_sarif(None)
            .contains("\"ruleId\":\"ext/superblock\"")
    );
}

#[test]
fn an_extraction_from_a_family_that_records_everything_invents_nothing() {
    // The write side of the fidelity report has no producer for ext, and the read side has
    // one that produces nothing, so an ext extraction is faithful by construction. That is
    // the claim a caller draining an image wants to be able to make.
    let report = FidelityReport::new();
    assert!(report.is_faithful());
    assert_eq!(report.count(Direction::Synthesized, Property::Ownership), 0);

    #[cfg(feature = "tar")]
    {
        use ferrosys::ArchiveSink;

        let bytes = image();
        let FsReader::Ext(mut reader) = open(Cursor::new(&bytes)).expect("open") else {
            panic!("the ext family claimed the image")
        };
        let mut archive = Vec::new();
        let fidelity = ArchiveSink::new(&mut archive)
            // Named deliberately: an image that records everything must report nothing
            // invented even when a caller has said what to invent.
            .synthesis(Synthesis::new().owner(1000, 1000).modes(0o777, 0o777))
            .write_tree(&mut reader)
            .expect("write the archive");
        assert!(
            fidelity.is_faithful(),
            "an ext image lost nothing:\n{}",
            fidelity.to_table()
        );
        assert!(!archive.is_empty());
    }
}

#[test]
fn every_committed_fuzz_seed_still_opens_and_walks_without_naming_a_family() {
    // A seed is the one part of the fuzzing setup with no compiler to catch its drift, so
    // it is checked rather than assumed. Written in root vocabulary, which is what lets one
    // case cover every family's seeds: whichever claims an image, the walk is the same four
    // operations.
    if !util::in_repository("the fuzz corpus") {
        return;
    }

    // The corpora and the feature each needs to be read. The directories themselves are
    // committed files and always present; what varies by build is whether the family that
    // claims a corpus's images is compiled in, and only that is a reason to skip one — a
    // corpus that has vanished must fail here, not read as a build without the family.
    let corpora: &[(&str, bool)] = &[
        ("reader_scan", true),
        ("reader_inspect", true),
        ("fat_reader", cfg!(feature = "fat")),
        ("exfat_reader", cfg!(feature = "exfat")),
        ("btrfs_reader", cfg!(feature = "btrfs")),
        ("apfs_reader", cfg!(feature = "apfs")),
    ];
    // Every corpus is read by some gate: these here, the archive's by its own script, the
    // partition target's disks by `tests/partition.rs`, which holds each to the bytes its row
    // writes, and the manifests and the lists of bad ranges by their own targets, which hold
    // what is answered of each to what it holds. A corpus none of them names is one nothing
    // reads.
    let elsewhere = [
        "archive_parse",
        "bad_ranges",
        "manifest_check",
        "partition_locate",
    ];
    let mut present: Vec<String> = std::fs::read_dir("fuzz/seeds")
        .expect("the fuzz corpus")
        .map(|e| {
            e.expect("a corpus")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    present.sort();
    let mut named: Vec<String> = corpora
        .iter()
        .map(|(corpus, _)| *corpus)
        .chain(elsewhere)
        .map(String::from)
        .collect();
    named.sort();
    assert_eq!(
        present, named,
        "a corpus no gate reads, or a gate's corpus gone"
    );

    let mut checked = 0usize;
    for &(corpus, compiled) in corpora {
        if !compiled {
            continue;
        }
        let dir = std::path::Path::new("fuzz/seeds").join(corpus);
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: a committed corpus is unreadable: {e}", dir.display()));
        let mut in_corpus = 0usize;
        for entry in entries {
            let path = entry.expect("read the seed directory").path();
            if path.extension().is_none_or(|e| e != "img") {
                continue;
            }
            let bytes = std::fs::read(&path).expect("read the seed");
            let name = path.display().to_string();
            // A repository host refuses a file of 100 MB or more, and a seed is committed
            // whole however much of it is zeros.
            assert!(
                bytes.len() < 100_000_000,
                "{name} is {} bytes, more than a repository host accepts in one file",
                bytes.len()
            );
            let reader = open_with(
                Cursor::new(&bytes),
                // Leniently, because a seed may deliberately be an image a strict read
                // refuses — that is the whole point of some of them.
                &OpenOptions::new().policy(ReadPolicy::Lenient),
            )
            .unwrap_or_else(|e| panic!("{name} is no longer a readable image: {e}"));
            let names = match reader {
                FsReader::Ext(mut r) => walk(&mut r).0,
                #[cfg(feature = "fat")]
                FsReader::Fat(mut r) => walk(&mut r).0,
                #[cfg(feature = "exfat")]
                FsReader::ExFat(mut r) => walk(&mut r).0,
                #[cfg(feature = "btrfs")]
                FsReader::Btrfs(mut r) => walk(&mut r).0,
                #[cfg(feature = "apfs")]
                FsReader::Apfs(mut r) => walk(&mut r).0,
                _ => panic!("{name}: no compiled-in family claimed a committed seed"),
            };
            assert_eq!(names[0].0, "", "{name}: the root is the walk's first entry");
            in_corpus += 1;
        }
        // Per-corpus, so one whole family's seeds cannot vanish inside an aggregate.
        assert!(
            in_corpus > 0,
            "{corpus}: the committed corpus holds no image"
        );
        checked += in_corpus;
    }
    let full = cfg!(all(
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ));
    if full {
        assert!(checked >= 20, "only {checked} seeds were checked");
    }
}

/// The report a lenient scan makes through the shared frame once every read of its source
/// fails, the source having opened soundly.
fn scan_through_a_failing_source(bytes: &[u8]) -> ferrosys::FindingReport {
    let (source, failing) = util::Failing::new(Cursor::new(bytes));
    let reader = open_with(source, &OpenOptions::new().policy(ReadPolicy::Lenient))
        .unwrap_or_else(|e| panic!("open: {e}"));
    failing.set(true);
    match reader {
        FsReader::Ext(mut r) => r.scan().to_report(),
        #[cfg(feature = "fat")]
        FsReader::Fat(mut r) => r.scan().to_report(),
        #[cfg(feature = "exfat")]
        FsReader::ExFat(mut r) => r.scan().to_report(),
        #[cfg(feature = "btrfs")]
        FsReader::Btrfs(mut r) => r.scan().to_report(),
        #[cfg(feature = "apfs")]
        FsReader::Apfs(mut r) => r.scan().to_report(),
        _ => panic!("no compiled-in family claimed the image"),
    }
}

/// What every family's scan promises of a source that fails a read rather than ending: the
/// failure is recorded, as the family's own, apart from the findings; no finding comes of it;
/// and no verdict counts it, though the report is not clean.
fn assert_source_failures_held_apart(report: &ferrosys::FindingReport, family: Family) {
    assert!(
        !report.source_failures().is_empty(),
        "{family:?}: no source failure recorded"
    );
    for failure in report.source_failures() {
        assert_eq!(failure.family, family);
        assert_eq!(failure.category, "source");
        assert!(
            failure.detail.contains("the medium failed"),
            "{}",
            failure.detail
        );
    }
    assert!(
        report.findings().is_empty(),
        "{family:?}: a failing source was reported as a fault in the filesystem: {}",
        report.to_table()
    );
    assert_eq!(report.worst_severity(), None);
    assert!(!report.has_fatal(ReadPolicy::Strict));
    assert!(!report.is_clean());
    assert!(report.to_json().contains("\"source_failures\":[{"));
    assert!(report.to_table().contains("source failure"));
    assert!(
        report
            .to_sarif(None)
            .contains("\"executionSuccessful\":false")
    );
}

/// The report a lenient scan makes of what `source` holds.
fn scan_of<R: std::io::Read + std::io::Seek>(
    source: R,
) -> Result<ferrosys::FindingReport, ferrosys::OpenError> {
    let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
    Ok(match open_with(source, &lenient)? {
        FsReader::Ext(mut r) => r.scan().to_report(),
        #[cfg(feature = "fat")]
        FsReader::Fat(mut r) => r.scan().to_report(),
        #[cfg(feature = "exfat")]
        FsReader::ExFat(mut r) => r.scan().to_report(),
        #[cfg(feature = "btrfs")]
        FsReader::Btrfs(mut r) => r.scan().to_report(),
        #[cfg(feature = "apfs")]
        FsReader::Apfs(mut r) => r.scan().to_report(),
        _ => panic!("no compiled-in family claimed the image"),
    })
}

/// Every entry of what `source` holds with the SHA-256 of each file, or how reading it failed.
fn manifest_of<R: std::io::Read + std::io::Seek>(
    source: R,
    policy: ReadPolicy,
) -> Result<Vec<u8>, String> {
    let mut manifest = ferrosys::Manifest::new(Vec::new());
    let filled = Synthesis::default();
    match open_with(source, &OpenOptions::new().policy(policy)).map_err(|e| e.to_string())? {
        FsReader::Ext(mut r) => manifest.tree(&mut r, &filled),
        #[cfg(feature = "fat")]
        FsReader::Fat(mut r) => manifest.tree(&mut r, &filled),
        #[cfg(feature = "exfat")]
        FsReader::ExFat(mut r) => manifest.tree(&mut r, &filled),
        #[cfg(feature = "btrfs")]
        FsReader::Btrfs(mut r) => manifest.tree(&mut r, &filled),
        #[cfg(feature = "apfs")]
        FsReader::Apfs(mut r) => manifest.tree(&mut r, &filled),
        _ => panic!("no compiled-in family claimed the image"),
    }
    .map_err(|e| e.to_string())?;
    Ok(manifest.finish().expect("a manifest in memory"))
}

/// Read `bytes` once whole, and again with each block that read needed failing in turn, and
/// hold every answer to being the source's failure and nothing else.
///
/// - A scan records the failure and is not clean, or the open refuses and says so. No finding
///   is in its report that is not in the one over the whole image: a check that could not look
///   has nothing to say.
/// - An extraction fails and says so, or gives what the whole image gives, where the block was
///   one it had no need of.
fn assert_each_bad_block_is_the_sources(name: &str, bytes: &[u8]) {
    let details = |report: &ferrosys::FindingReport| -> Vec<String> {
        report.findings().iter().map(ToString::to_string).collect()
    };
    let is_the_sources = |refusal: &str| refusal.contains("the medium failed");

    let (source, read) = util::BadBlock::new(Cursor::new(bytes), None);
    let whole = scan_of(source).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(whole.source_failures().is_empty(), "{name}: read whole");
    let met = details(&whole);
    assert!(!read.borrow().is_empty());
    for &bad in read.borrow().iter() {
        let at = format!("{name}: a scan with block {bad} bad");
        let (source, _) = util::BadBlock::new(Cursor::new(bytes), Some(bad));
        let report = match scan_of(source) {
            Ok(report) => report,
            Err(e) => {
                assert!(is_the_sources(&e.to_string()), "{at}: {e}");
                continue;
            }
        };
        assert!(
            !report.source_failures().is_empty() && !report.is_clean(),
            "{at}: no source failure recorded"
        );
        for finding in details(&report) {
            assert!(met.contains(&finding), "{at}: reported {finding}");
        }
    }

    for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
        let (source, read) = util::BadBlock::new(Cursor::new(bytes), None);
        // An image a strict read refuses, or one holding what this build does not decode.
        let Ok(whole) = manifest_of(source, policy) else {
            continue;
        };
        for &bad in read.borrow().iter() {
            let (source, _) = util::BadBlock::new(Cursor::new(bytes), Some(bad));
            let at = format!("{name}: a {policy:?} extraction with block {bad} bad");
            match manifest_of(source, policy) {
                Ok(manifest) => assert!(manifest == whole, "{at}: gave another tree"),
                Err(e) => assert!(is_the_sources(&e), "{at}: {e}"),
            }
        }
    }
}

#[test]
fn one_bad_block_is_a_failure_of_the_source_and_never_a_finding() {
    assert_each_bad_block_is_the_sources("the ext image", &image());
}

/// The same over the committed images, which hold what the small one above does not: a journal
/// to replay, descriptors across `meta_bg`, a damaged copy of a tree block, a long directory.
#[test]
fn one_bad_block_in_any_committed_seed_is_a_failure_of_the_source() {
    if !util::in_repository("the fuzz corpus") {
        return;
    }
    let corpora: &[(&str, bool)] = &[
        ("reader_scan", true),
        ("reader_inspect", true),
        ("fat_reader", cfg!(feature = "fat")),
        ("exfat_reader", cfg!(feature = "exfat")),
        ("btrfs_reader", cfg!(feature = "btrfs")),
        ("apfs_reader", cfg!(feature = "apfs")),
    ];
    for &(corpus, _) in corpora.iter().filter(|(_, compiled)| *compiled) {
        let mut images = 0usize;
        for entry in std::fs::read_dir(format!("fuzz/seeds/{corpus}")).expect("a corpus") {
            let path = entry.expect("read the seed directory").path();
            if path.extension().is_some_and(|e| e == "img") {
                let bytes = std::fs::read(&path).expect("read the seed");
                assert_each_bad_block_is_the_sources(&path.display().to_string(), &bytes);
                images += 1;
            }
        }
        assert!(images > 0, "{corpus}: the committed corpus holds no image");
    }
}

#[test]
fn a_scan_whose_source_fails_holds_the_failure_apart_from_its_findings() {
    let report = scan_through_a_failing_source(&image());
    assert_source_failures_held_apart(&report, Family::Ext);
}

/// The same claims the cases above make of the ext family, made of the FAT family.
///
/// This is what the shared surface was built for and the only way to find out whether it
/// holds: the two families agree on almost nothing — one has inodes, link counts, owners,
/// modes, symbolic links, and extended attributes, and the other has none of the six — so a
/// surface that reads both without a `match` is a surface that abstracted the right things.
#[cfg(feature = "fat")]
mod fat {
    use super::{
        Name, Shared, assert_each_bad_block_is_the_sources, assert_source_failures_held_apart,
        scan_through_a_failing_source, walk,
    };
    use ferrosys::{
        Family, FsReader, FsTree, Metadata, NodeKind, OpenOptions, Property, ReadPolicy, Severity,
        Synthesis, Timestamp, TreeBuilder, TreeError, open, open_with,
    };
    use std::io::Cursor;

    /// The same shape of tree the ext fixture holds, less what FAT cannot represent: no
    /// symbolic link, no hard link, no extended attribute, and no ownership.
    fn image() -> Vec<u8> {
        use ferrosys::fat::{FatType, FatTypeRequest, FormatOptions, PlanRequest, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/etc/hostname".to_vec(),
                b"ferrosys\n".to_vec(),
                Metadata::new(0o644, time),
            )
            .file(
                b"/etc/issue".to_vec(),
                b"welcome\n".to_vec(),
                // Read-only, which is the one permission bit the format holds.
                Metadata::new(0o444, time),
            );

        format(
            source,
            16 << 20,
            FormatOptions::new(0x1234_abcd, time)
                .plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format")
        .into_bytes()
    }

    fn reader(bytes: &[u8]) -> ferrosys::fat::Reader<Cursor<&[u8]>> {
        match open(Cursor::new(bytes)).expect("open") {
            FsReader::Fat(r) => r,
            _ => panic!("the FAT family claimed the image"),
        }
    }

    #[test]
    fn a_tree_deeper_than_a_walk_builds_is_a_limit_to_the_walk_and_whole_to_the_scan() {
        use ferrosys::fat::{FatType, FatTypeRequest, FormatOptions, PlanRequest, format};

        let options = FormatOptions::new(0x1234_abcd, Timestamp::from_secs(1_700_000_000))
            .plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16)));
        let bytes = format(super::deep_tree(), 16 << 20, options)
            .expect("format")
            .into_bytes();
        let mut reader = reader(&bytes);
        let scanned = reader.scan().to_report();
        super::hold_a_deep_tree_to_the_path_bound(&mut reader, &scanned);
    }

    #[test]
    fn a_lookup_a_listing_and_the_room_agree_with_the_walk() {
        let FsReader::Fat(mut reader) = open(Cursor::new(image())).expect("opens") else {
            panic!("a FAT volume");
        };
        super::hold_lookup_and_listing_to_the_walk(&mut reader);
    }

    #[test]
    fn opening_an_image_without_naming_a_family_hands_back_the_family_that_claimed_it() {
        let bytes = image();
        let handle = open(Cursor::new(&bytes)).expect("open");
        assert_eq!(handle.family(), Family::Fat);
        assert_eq!(
            ferrosys::detect(Cursor::new(&bytes)).expect("detect"),
            ferrosys::Filesystem::Fat(ferrosys::fat::FatType::Fat16)
        );
        // The concrete reader behind the variant is FAT's whole surface, not a narrowed one.
        match handle {
            FsReader::Fat(r) => assert_eq!(r.layout().fat_type, ferrosys::fat::FatType::Fat16),
            _ => panic!("the FAT family claimed the image"),
        }
    }

    #[test]
    fn a_walk_yields_the_root_first_and_then_the_tree_in_order() {
        let bytes = image();
        let mut r = reader(&bytes);
        let (names, shared): (Vec<Name>, Vec<Shared>) = walk(&mut r);
        let paths: Vec<&str> = names.iter().map(|(p, _)| p.as_str()).collect();

        assert_eq!(paths[0], "", "the root is the walk's first entry");
        assert_eq!(names[0].1, NodeKind::Directory);

        let etc = paths.iter().position(|p| *p == "/etc").expect("/etc");
        let hostname = paths
            .iter()
            .position(|p| *p == "/etc/hostname")
            .expect("/etc/hostname");
        assert!(etc < hostname, "a parent precedes its children: {paths:?}");

        let kind = |path: &str| names.iter().find(|(p, _)| p == path).expect(path).1;
        assert_eq!(kind("/etc"), NodeKind::Directory);
        assert_eq!(kind("/etc/hostname"), NodeKind::File { size: 9 });

        // Nothing shares a node, and that is a fact about the format rather than about this
        // tree: FAT has no second name for a file, so a sink's hard-link table stays empty
        // whatever it is draining.
        assert!(shared.is_empty(), "{shared:?}");
    }

    #[test]
    fn a_stat_is_complete_and_says_exactly_what_was_invented() {
        // The mirror of the ext case. ext records every property the frame names and invents
        // nothing; FAT records almost none and must say so, entry by entry — which is what
        // lets one sink write host files out of either without knowing which it drained.
        let bytes = image();
        let mut r = reader(&bytes);
        let synthesis = Synthesis::new().owner(1000, 1000).modes(0o644, 0o755);

        let mut seen = Vec::new();
        r.walk_tree::<TreeError, _>(|tree, entry| {
            let attrs = tree.stat(&entry.node, &synthesis)?;
            seen.push((String::from_utf8_lossy(&entry.path).into_owned(), attrs));
            Ok(())
        })
        .expect("the walk succeeds");

        let at = |path: &str| {
            &seen
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{path} was walked"))
                .1
        };

        // The caller's values, because the volume holds none — and named, so nothing is
        // passed off as read.
        let hostname = at("/etc/hostname");
        assert_eq!((hostname.meta.uid, hostname.meta.gid), (1000, 1000));
        assert_eq!(hostname.meta.mode, 0o644);
        assert!(
            hostname.meta.mtime.secs > 0,
            "the volume does record a time"
        );
        for property in [
            Property::Ownership,
            Property::Permissions,
            Property::ChangeTime,
        ] {
            assert!(
                hostname.synthesized.contains(&property),
                "{property:?} was invented and not reported: {:?}",
                hostname.synthesized
            );
        }
        // A directory takes the directory mode, so a tree does not extract unsearchable.
        assert_eq!(at("/etc").meta.mode, 0o755);

        // The one permission bit the format does hold clears the write bits of whatever the
        // caller named, so a read-only file does not extract writable.
        assert_eq!(at("/etc/issue").meta.mode, 0o444);

        // No extended attributes on any node, which is the format having none rather than
        // this tree having none.
        assert!(seen.iter().all(|(_, a)| a.xattrs.is_empty()));
    }

    #[test]
    fn a_files_bytes_stream_through_the_shared_surface() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut read: Option<Vec<u8>> = None;
        r.walk_tree::<TreeError, _>(|tree, entry| {
            if let NodeKind::File { size } = entry.kind
                && entry.path == b"/etc/hostname"
            {
                let mut out = Vec::new();
                let mut buf = [0u8; 4];
                let mut offset = 0u64;
                while offset < size {
                    let filled = tree.read_bytes(&entry.node, offset, &mut buf)?;
                    if filled == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..filled]);
                    offset += filled as u64;
                }
                read = Some(out);
            }
            Ok(())
        })
        .expect("the walk succeeds");
        assert_eq!(read.expect("/etc/hostname was read"), b"ferrosys\n");
    }

    #[test]
    fn the_wrong_operation_for_a_node_is_a_typed_error_rather_than_a_wrong_answer() {
        // No node a FAT walk yields is a symbolic link, so asking for a target is always the
        // wrong question — and it must be answered as one rather than by reading a directory
        // entry's bytes as a path.
        let bytes = image();
        let mut r = reader(&bytes);
        let root = r.root();
        let err = r
            .link_target(&root)
            .expect_err("a FAT volume holds no symbolic links");
        assert!(
            matches!(
                err,
                TreeError::Malformed {
                    family: Family::Fat,
                    ..
                }
            ),
            "expected a malformed-node error, got {err}"
        );
    }

    #[test]
    fn a_scan_projects_into_the_shared_findings_frame() {
        let bytes = image();
        let mut r = reader(&bytes);
        let report = r.scan().to_report();
        assert!(report.is_clean(), "{}", report.to_table());
        assert_eq!(report.to_table(), "no findings\n");

        // The mirror, damaged: a copy of the allocation table that no longer matches the
        // first. FAT carries no checksums, so this is what integrity means here — and it
        // reaches the shared frame at the same severity an ext checksum failure does.
        let mut damaged = bytes.clone();
        let second = {
            let layout = *reader(&bytes).layout();
            layout.fat_start_sector(1).expect("two tables") as usize
                * layout.bytes_per_sector as usize
        };
        damaged[second + 8] ^= 0xFF;

        let FsReader::Fat(mut r) = open_with(
            Cursor::new(&damaged),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open") else {
            panic!("the FAT family claimed the image")
        };
        let report = r.scan().to_report();
        assert!(!report.is_clean());
        let finding = report
            .findings()
            .iter()
            .find(|f| f.severity == Severity::Integrity)
            .expect("an integrity finding");
        assert_eq!(finding.family, Family::Fat);
        // FAT's own subsystem word, which means nothing about ext — the reason a category
        // stays with its family rather than hoisting into the shared frame.
        assert_eq!(finding.category, "allocation table");
        assert!(report.has_fatal(ReadPolicy::Strict));
        assert!(report.to_json().contains("\"family\":\"fat\""));
        assert!(
            report
                .to_sarif(None)
                .contains("\"ruleId\":\"fat/allocation table\"")
        );
    }

    #[test]
    fn a_scan_whose_source_fails_holds_the_failure_apart_from_its_findings() {
        let report = scan_through_a_failing_source(&image());
        assert_source_failures_held_apart(&report, Family::Fat);
    }

    #[test]
    fn one_bad_block_is_a_failure_of_the_source_and_never_a_finding() {
        assert_each_bad_block_is_the_sources("the FAT image", &image());
    }

    #[test]
    fn a_bad_block_in_the_only_table_is_reported_where_no_chain_reaches_it() {
        // With one table there is no other to compare it with, so what no chain passes through
        // is read by the count of free clusters alone.
        use ferrosys::fat::{FatType, FatTypeRequest, FormatOptions, PlanRequest, format};

        let plan = PlanRequest::new(0)
            .fat_type(FatTypeRequest::Exactly(FatType::Fat32))
            .fats(1);
        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new().file(
            b"/FILE".to_vec(),
            b"content".to_vec(),
            Metadata::new(0o644, time),
        );
        let options = FormatOptions::new(0x1234_abcd, time).plan(plan);
        let bytes = format(source, 64 << 20, options)
            .expect("format")
            .into_bytes();
        assert_eq!(reader(&bytes).layout().fats, 1);
        assert_each_bad_block_is_the_sources("a volume of one table", &bytes);
    }

    #[test]
    fn an_extraction_from_a_family_that_records_nothing_reports_what_it_invented() {
        // The mirror of the ext case, and the reason the fidelity report carries both
        // directions in one type: a caller draining a FAT image into an archive is asking
        // the same question a caller writing a tree into one asks, from the other side.
        #[cfg(feature = "tar")]
        {
            // Named flat, which is the whole point: the sink is generic over `FsTree` and
            // drains any family, so extracting a FAT volume names no family at all.
            use ferrosys::ArchiveSink;
            use ferrosys::Direction;

            let bytes = image();
            let mut r = reader(&bytes);
            let mut archive = Vec::new();
            let fidelity = ArchiveSink::new(&mut archive)
                .synthesis(Synthesis::new().owner(0, 0).modes(0o644, 0o755))
                .write_tree(&mut r)
                .expect("write the archive");
            assert!(!archive.is_empty());
            assert!(
                !fidelity.is_faithful(),
                "a FAT extraction invents an owner and a mode for every node"
            );
            assert!(
                fidelity.count(Direction::Synthesized, Property::Ownership) > 0,
                "{}",
                fidelity.to_table()
            );
        }
    }

    // What this asks of is a sink, so a build carrying neither has nothing to ask.
    #[test]
    #[cfg(any(
        feature = "tar",
        all(feature = "dir", any(target_os = "linux", target_os = "android"))
    ))]
    fn a_lost_and_found_the_volume_holds_is_written_out_like_any_directory() {
        // An ext filesystem makes `/lost+found` for itself, which is why a sink leaves an empty
        // ext one out. A FAT volume makes nothing of the kind, so a directory of that name is the
        // volume's own, and leaving it out would drop it and everything in it in silence.
        use ferrosys::fat::{FatType, FatTypeRequest, FormatOptions, PlanRequest, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/lost+found".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/lost+found/kept".to_vec(),
                b"mine\n".to_vec(),
                Metadata::new(0o644, time),
            );
        let bytes = format(
            source,
            16 << 20,
            FormatOptions::new(0x1234_abcd, time)
                .plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16))),
        )
        .expect("format")
        .into_bytes();

        #[cfg(feature = "tar")]
        {
            let mut archive = Vec::new();
            ferrosys::ArchiveSink::new(&mut archive)
                .write_tree(&mut reader(&bytes))
                .expect("write the archive");
            assert!(
                archive
                    .windows(b"./lost+found/kept".len())
                    .any(|w| w == b"./lost+found/kept"),
                "the archive carries the volume's own lost+found"
            );
        }

        #[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
        {
            let host = tempfile::tempdir().expect("temp dir");
            let out = host.path().join("out");
            std::fs::create_dir(&out).expect("destination");
            // FAT records no owner, so the one synthesized is root's, which an ordinary
            // process may not set; what this asks is which names are written.
            ferrosys::DirectorySink::new(&out)
                .expect("an empty destination")
                .skip_privileged()
                .write_tree(&mut reader(&bytes))
                .expect("extract");
            assert_eq!(
                std::fs::read(out.join("lost+found/kept")).expect("the volume's own file"),
                b"mine\n"
            );
        }
    }

    #[cfg(feature = "tar")]
    #[test]
    fn a_directory_whose_listing_a_lenient_read_went_past_is_named() {
        // A short name in the root and one in `/SUB` carry a byte above ASCII, and the volume
        // names no code page to read it in. A walk lists the root after handing it out and
        // `/SUB` before, and each listing's deviation is put on the directory listed.
        use ferrosys::fat::{FatType, FatTypeRequest, FormatOptions, PlanRequest, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let meta = Metadata::new(0o644, time);
        let source = TreeBuilder::new()
            .file(b"/ROOTA.TXT".to_vec(), b"one".to_vec(), meta)
            .directory(b"/SUB".to_vec(), Metadata::new(0o755, time))
            .file(b"/SUB/BELOWA.TXT".to_vec(), b"two".to_vec(), meta)
            .file(b"/SUB/BELOWB.TXT".to_vec(), b"three".to_vec(), meta);
        let mut options = FormatOptions::new(0x1234_abcd, time)
            .plan(PlanRequest::new(0).fat_type(FatTypeRequest::Exactly(FatType::Fat16)));
        options.accepted_loss = ferrosys::AcceptedLoss::ALL;
        let mut bytes = format(source, 16 << 20, options)
            .expect("format")
            .into_bytes();
        for name in [&b"ROOTA   TXT"[..], b"BELOWA  TXT"] {
            let at = super::only(&bytes, name);
            bytes[at + 4] = 0xc9;
        }
        assert_eq!(super::named_read_past(&bytes), [&b"/"[..], b"/SUB"]);
    }
}

/// The same claims again, made of the third family.
///
/// The second implementation is what turned the surface from a claim into a measurement; the
/// third is what says the shape held rather than being widened to fit. exFAT records neither
/// an owner nor a mode nor a link nor an extended attribute, like FAT — and reaches them
/// through a directory entry set, a name in UTF-16, and an allocation the table may say
/// nothing about, which is none of FAT's machinery.
#[cfg(feature = "exfat")]
mod exfat {
    use super::{
        Name, Shared, assert_each_bad_block_is_the_sources, assert_source_failures_held_apart,
        scan_through_a_failing_source, walk,
    };
    use ferrosys::{
        Family, FsReader, FsTree, Metadata, NodeKind, OpenOptions, Property, ReadPolicy, Severity,
        Synthesis, Timestamp, TreeBuilder, TreeError, open, open_with,
    };
    use std::io::Cursor;

    /// The same shape of tree the other fixtures hold, less what the format cannot represent.
    fn image() -> Vec<u8> {
        use ferrosys::exfat::{FormatOptions, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/etc/hostname".to_vec(),
                b"ferrosys\n".to_vec(),
                Metadata::new(0o644, time),
            )
            .file(
                b"/etc/issue".to_vec(),
                b"welcome\n".to_vec(),
                // Read-only, which is the one permission bit the format holds.
                Metadata::new(0o444, time),
            );

        format(source, 16 << 20, FormatOptions::new(0x1234_abcd))
            .expect("format")
            .into_bytes()
    }

    fn reader(bytes: &[u8]) -> ferrosys::exfat::Reader<Cursor<&[u8]>> {
        match open(Cursor::new(bytes)).expect("open") {
            FsReader::ExFat(r) => r,
            _ => panic!("the exFAT family claimed the image"),
        }
    }

    #[test]
    fn a_tree_deeper_than_a_walk_builds_is_a_limit_to_the_walk_and_whole_to_the_scan() {
        use ferrosys::exfat::{FormatOptions, format};

        let bytes = format(
            super::deep_tree(),
            16 << 20,
            FormatOptions::new(0x1234_abcd),
        )
        .expect("format")
        .into_bytes();
        let mut reader = reader(&bytes);
        let scanned = reader.scan().to_report();
        super::hold_a_deep_tree_to_the_path_bound(&mut reader, &scanned);
    }

    #[test]
    fn a_lookup_a_listing_and_the_room_agree_with_the_walk() {
        let FsReader::ExFat(mut reader) = open(Cursor::new(image())).expect("opens") else {
            panic!("an exFAT volume");
        };
        super::hold_lookup_and_listing_to_the_walk(&mut reader);
    }

    #[test]
    fn opening_an_image_without_naming_a_family_hands_back_the_family_that_claimed_it() {
        let bytes = image();
        let handle = open(Cursor::new(&bytes)).expect("open");
        assert_eq!(handle.family(), Family::ExFat);
        assert_eq!(
            ferrosys::detect(Cursor::new(&bytes)).expect("detect"),
            ferrosys::Filesystem::ExFat
        );
        // The concrete reader behind the variant is this family's whole surface, not a
        // narrowed one: the up-case table it folds through is reachable, and no other family
        // has such a thing to reach.
        match handle {
            FsReader::ExFat(r) => assert!(r.upcase().folded_units() > 0),
            _ => panic!("the exFAT family claimed the image"),
        }
    }

    #[test]
    fn a_walk_yields_the_root_first_and_then_the_tree_in_order() {
        let bytes = image();
        let mut r = reader(&bytes);
        let (names, shared): (Vec<Name>, Vec<Shared>) = walk(&mut r);
        let paths: Vec<&str> = names.iter().map(|(p, _)| p.as_str()).collect();

        assert_eq!(paths[0], "", "the root is the walk's first entry");
        assert_eq!(names[0].1, NodeKind::Directory);

        let etc = paths.iter().position(|p| *p == "/etc").expect("/etc");
        let hostname = paths
            .iter()
            .position(|p| *p == "/etc/hostname")
            .expect("/etc/hostname");
        assert!(etc < hostname, "a parent precedes its children: {paths:?}");

        let kind = |path: &str| names.iter().find(|(p, _)| p == path).expect(path).1;
        assert_eq!(kind("/etc"), NodeKind::Directory);
        assert_eq!(kind("/etc/hostname"), NodeKind::File { size: 9 });

        // Nothing shares a node, and that is a fact about the format rather than about this
        // tree: exFAT has no second name for a file.
        assert!(shared.is_empty(), "{shared:?}");
    }

    #[test]
    fn a_stat_is_complete_and_says_exactly_what_was_invented() {
        let bytes = image();
        let mut r = reader(&bytes);
        let synthesis = Synthesis::new().owner(1000, 1000).modes(0o644, 0o755);

        let mut seen = Vec::new();
        r.walk_tree::<TreeError, _>(|tree, entry| {
            let attrs = tree.stat(&entry.node, &synthesis)?;
            seen.push((String::from_utf8_lossy(&entry.path).into_owned(), attrs));
            Ok(())
        })
        .expect("the walk succeeds");

        let at = |path: &str| {
            &seen
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{path} was walked"))
                .1
        };

        let hostname = at("/etc/hostname");
        assert_eq!((hostname.meta.uid, hostname.meta.gid), (1000, 1000));
        assert_eq!(hostname.meta.mode, 0o644);
        assert!(
            hostname.meta.mtime.secs > 0,
            "the volume does record a time"
        );
        for property in [
            Property::Ownership,
            Property::Permissions,
            Property::ChangeTime,
        ] {
            assert!(
                hostname.synthesized.contains(&property),
                "{property:?} was invented and not reported: {:?}",
                hostname.synthesized
            );
        }
        assert_eq!(at("/etc").meta.mode, 0o755);
        assert_eq!(at("/etc/issue").meta.mode, 0o444);
        assert!(seen.iter().all(|(_, a)| a.xattrs.is_empty()));
    }

    #[test]
    fn a_files_bytes_stream_through_the_shared_surface() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut read: Option<Vec<u8>> = None;
        r.walk_tree::<TreeError, _>(|tree, entry| {
            if let NodeKind::File { size } = entry.kind
                && entry.path == b"/etc/hostname"
            {
                let mut out = Vec::new();
                let mut buf = [0u8; 4];
                let mut offset = 0u64;
                while offset < size {
                    let filled = tree.read_bytes(&entry.node, offset, &mut buf)?;
                    if filled == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..filled]);
                    offset += filled as u64;
                }
                read = Some(out);
            }
            Ok(())
        })
        .expect("the walk succeeds");
        assert_eq!(read.expect("/etc/hostname was read"), b"ferrosys\n");
    }

    #[test]
    fn the_wrong_operation_for_a_node_is_a_typed_error_rather_than_a_wrong_answer() {
        let bytes = image();
        let mut r = reader(&bytes);
        let root = r.root();
        let err = r
            .link_target(&root)
            .expect_err("an exFAT volume holds no symbolic links");
        assert!(
            matches!(
                err,
                TreeError::Malformed {
                    family: Family::ExFat,
                    ..
                }
            ),
            "expected a malformed-node error, got {err}"
        );
    }

    #[test]
    fn a_scan_projects_into_the_shared_findings_frame() {
        let bytes = image();
        let mut r = reader(&bytes);
        let report = r.scan().to_report();
        assert!(report.is_clean(), "{}", report.to_table());

        // Damaged: an entry set whose stored checksum no longer covers its own bytes. Every
        // family has something that stands for integrity — ext a checksum, FAT a mirror — and
        // each reaches the shared frame at the same severity.
        let mut damaged = bytes.clone();
        let root_at = {
            let r = reader(&bytes);
            let layout = r.layout();
            layout
                .cluster_start_byte(layout.first_cluster_of_root)
                .expect("a cluster") as usize
        };
        // The attribute word of the first file entry the root holds, which the four the format
        // writes ahead of the tree are not.
        let set = root_at + 4 * 32;
        assert_eq!(damaged[set], 0x85, "the fifth slot opens a file's set");
        damaged[set + 4] ^= 0x01;

        let FsReader::ExFat(mut r) = open_with(
            Cursor::new(&damaged),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open") else {
            panic!("the exFAT family claimed the image")
        };
        let report = r.scan().to_report();
        assert!(!report.is_clean());
        let finding = report
            .findings()
            .iter()
            .find(|f| f.severity == Severity::Integrity)
            .expect("an integrity finding");
        assert_eq!(finding.family, Family::ExFat);
        // This family's own subsystem word, which means nothing about either other family.
        assert_eq!(finding.category, "directory");
        assert!(report.has_fatal(ReadPolicy::Strict));
        assert!(report.to_json().contains("\"family\":\"exfat\""));
        assert!(
            report
                .to_sarif(None)
                .contains("\"ruleId\":\"exfat/directory\"")
        );
    }

    #[test]
    fn an_extraction_from_a_family_that_records_nothing_reports_what_it_invented() {
        #[cfg(feature = "tar")]
        {
            use ferrosys::ArchiveSink;
            use ferrosys::Direction;

            let bytes = image();
            let mut r = reader(&bytes);
            let mut archive = Vec::new();
            let fidelity = ArchiveSink::new(&mut archive)
                .synthesis(Synthesis::new().owner(0, 0).modes(0o644, 0o755))
                .write_tree(&mut r)
                .expect("write the archive");
            assert!(!archive.is_empty());
            assert!(
                !fidelity.is_faithful(),
                "an exFAT extraction invents an owner and a mode for every node"
            );
            assert!(
                fidelity.count(Direction::Synthesized, Property::Ownership) > 0,
                "{}",
                fidelity.to_table()
            );
        }
    }

    #[test]
    fn a_scan_whose_source_fails_holds_the_failure_apart_from_its_findings() {
        let report = scan_through_a_failing_source(&image());
        assert_source_failures_held_apart(&report, Family::ExFat);
    }

    #[test]
    fn one_bad_block_is_a_failure_of_the_source_and_never_a_finding() {
        assert_each_bad_block_is_the_sources("the exFAT image", &image());
    }

    #[cfg(feature = "tar")]
    #[test]
    fn a_directory_whose_listing_a_lenient_read_went_past_is_named() {
        // A file's entry set in the root and one in `/sub` each carry a checksum one bit off
        // the set's. A walk lists the root after handing it out and `/sub` before, and each
        // listing's deviation is put on the directory listed.
        use ferrosys::exfat::{FormatOptions, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let meta = Metadata::new(0o644, time);
        let source = TreeBuilder::new()
            .file(b"/rootward".to_vec(), b"one".to_vec(), meta)
            .directory(b"/sub".to_vec(), Metadata::new(0o755, time))
            .file(b"/sub/belowward".to_vec(), b"two".to_vec(), meta)
            .file(b"/sub/beside".to_vec(), b"three".to_vec(), meta);
        let mut bytes = format(source, 16 << 20, FormatOptions::new(0x1234_abcd))
            .expect("format")
            .into_bytes();
        for name in ["rootward", "belowward"] {
            let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            // The name is the first entry of its kind after the file entry and the stream
            // extension, two bytes into it; the set's checksum is the file entry's third and
            // fourth bytes.
            let file = super::only(&bytes, &utf16) - 2 - 64;
            assert_eq!(bytes[file], 0x85, "the set's file entry");
            bytes[file + 2] ^= 1;
        }
        assert_eq!(super::named_read_past(&bytes), [&b"/"[..], b"/sub"]);
    }
}

/// The same claims made of the btrfs family, which records nearly everything ext does — owners,
/// modes, links, attributes — through trees rather than tables, and names a node by its
/// subvolume as well as its inode.
#[cfg(feature = "btrfs")]
mod btrfs {
    use super::{
        Name, Shared, assert_each_bad_block_is_the_sources, assert_source_failures_held_apart,
        scan_through_a_failing_source, walk,
    };
    use ferrosys::{
        Family, FsReader, FsTree, Metadata, NodeKind, OpenOptions, ReadPolicy, Severity, Synthesis,
        Timestamp, TreeBuilder, TreeError, open, open_with,
    };
    use std::io::Cursor;

    /// The same tree the ext fixture holds, which this family can hold whole.
    fn image() -> Vec<u8> {
        use ferrosys::btrfs::{FormatOptions, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/etc/hostname".to_vec(),
                b"ferrosys\n".to_vec(),
                Metadata::new(0o644, time).owned_by(0, 42),
            )
            .file(
                b"/etc/issue".to_vec(),
                b"welcome\n".to_vec(),
                Metadata::new(0o600, time),
            )
            .xattr(b"user.note".to_vec(), b"hello".to_vec())
            .symlink(
                b"/etc/mtab".to_vec(),
                b"/proc/mounts".to_vec(),
                Metadata::new(0o777, time),
            )
            .file(
                b"/one".to_vec(),
                b"shared\n".to_vec(),
                Metadata::new(0o644, time),
            )
            .hardlink(
                b"/two".to_vec(),
                b"/one".to_vec(),
                Metadata::new(0o644, time),
            );

        format(source, 128 << 20, FormatOptions::new([0x5b; 16], time))
            .expect("format")
            .into_bytes()
    }

    fn reader(bytes: &[u8]) -> ferrosys::btrfs::Reader<Cursor<&[u8]>> {
        match open(Cursor::new(bytes)).expect("open") {
            FsReader::Btrfs(r) => r,
            _ => panic!("the btrfs family claimed the image"),
        }
    }

    #[test]
    fn a_tree_deeper_than_a_walk_builds_is_a_limit_to_the_walk_and_whole_to_the_scan() {
        use ferrosys::btrfs::{FormatOptions, format};

        let options = FormatOptions::new([0x5b; 16], Timestamp::from_secs(1_700_000_000));
        let bytes = format(super::deep_tree(), 128 << 20, options)
            .expect("format")
            .into_bytes();
        let mut reader = reader(&bytes);
        let scanned = reader.scan().to_report();
        super::hold_a_deep_tree_to_the_path_bound(&mut reader, &scanned);
    }

    #[test]
    fn a_lookup_a_listing_and_the_room_agree_with_the_walk() {
        let FsReader::Btrfs(mut reader) = open(Cursor::new(image())).expect("opens") else {
            panic!("a btrfs filesystem");
        };
        super::hold_lookup_and_listing_to_the_walk(&mut reader);
    }

    #[test]
    fn opening_an_image_without_naming_a_family_hands_back_the_family_that_claimed_it() {
        let bytes = image();
        let handle = open(Cursor::new(&bytes)).expect("open");
        assert_eq!(handle.family(), Family::Btrfs);
        assert_eq!(
            ferrosys::detect(Cursor::new(&bytes)).expect("detect"),
            ferrosys::Filesystem::Btrfs
        );
        // The concrete reader behind the variant is this family's whole surface: the
        // subvolumes it holds are reachable, and no other family has such a thing to reach.
        match handle {
            FsReader::Btrfs(r) => assert!(!r.subvolumes().is_empty()),
            _ => panic!("the btrfs family claimed the image"),
        }
    }

    #[test]
    fn a_walk_yields_the_root_first_and_then_the_tree_in_order() {
        let bytes = image();
        let mut r = reader(&bytes);
        let (names, shared): (Vec<Name>, Vec<Shared>) = walk(&mut r);
        let paths: Vec<&str> = names.iter().map(|(p, _)| p.as_str()).collect();

        assert_eq!(paths[0], "", "the root is the walk's first entry");
        assert_eq!(names[0].1, NodeKind::Directory);
        let etc = paths.iter().position(|p| *p == "/etc").expect("/etc");
        let hostname = paths
            .iter()
            .position(|p| *p == "/etc/hostname")
            .expect("/etc/hostname");
        assert!(etc < hostname, "a parent precedes its children: {paths:?}");

        let kind = |path: &str| names.iter().find(|(p, _)| p == path).expect(path).1;
        assert_eq!(kind("/etc/hostname"), NodeKind::File { size: 9 });
        assert_eq!(kind("/etc/mtab"), NodeKind::Symlink);

        // Two names for one file share one identity, as they do on ext.
        let one = shared.iter().find(|(p, _)| p == "/one").expect("/one");
        let two = shared.iter().find(|(p, _)| p == "/two").expect("/two");
        assert_eq!(one.1, two.1);
    }

    #[test]
    fn a_stat_is_complete_and_says_nothing_was_invented() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut seen = Vec::new();
        r.walk_tree::<TreeError, _>(|tree, entry| {
            let attrs = tree.stat(&entry.node, &Synthesis::new())?;
            seen.push((String::from_utf8_lossy(&entry.path).into_owned(), attrs));
            Ok(())
        })
        .expect("the walk succeeds");
        let at = |path: &str| {
            &seen
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{path} was walked"))
                .1
        };
        let hostname = at("/etc/hostname");
        assert_eq!((hostname.meta.uid, hostname.meta.gid), (0, 42));
        assert_eq!(hostname.meta.mode & 0o7777, 0o644);
        assert!(
            seen.iter().all(|(_, a)| a.synthesized.is_empty()),
            "a family that records everything invents nothing"
        );
        assert!(
            at("/etc/issue")
                .xattrs
                .iter()
                .any(|x| x.name == b"user.note" && x.value == b"hello")
        );
    }

    #[test]
    fn a_files_bytes_stream_through_the_shared_surface() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut read: Option<Vec<u8>> = None;
        r.walk_tree::<TreeError, _>(|tree, entry| {
            if let NodeKind::File { size } = entry.kind
                && entry.path == b"/etc/hostname"
            {
                let mut out = Vec::new();
                let mut buf = [0u8; 4];
                let mut offset = 0u64;
                while offset < size {
                    let filled = tree.read_bytes(&entry.node, offset, &mut buf)?;
                    if filled == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..filled]);
                    offset += filled as u64;
                }
                read = Some(out);
            }
            Ok(())
        })
        .expect("the walk succeeds");
        assert_eq!(read.expect("/etc/hostname was read"), b"ferrosys\n");
    }

    #[test]
    fn the_wrong_operation_for_a_node_is_a_typed_error_rather_than_a_wrong_answer() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut root = None;
        r.walk_tree::<TreeError, _>(|_, entry| {
            if entry.path.is_empty() {
                root = Some(entry.node);
            }
            Ok(())
        })
        .expect("the walk succeeds");
        let root = root.expect("the root was walked");
        // Through the shared surface by name: the reader has a method of its own by the same
        // name, which answers in this family's error rather than the shared one.
        let err = FsTree::link_target(&mut r, &root).expect_err("the root is not a link");
        assert!(
            matches!(
                err,
                TreeError::Malformed {
                    family: Family::Btrfs,
                    ..
                }
            ),
            "expected a malformed-node error, got {err}"
        );
    }

    #[test]
    fn a_scan_projects_into_the_shared_findings_frame() {
        let bytes = image();
        let mut r = reader(&bytes);
        let report = r.scan().to_report();
        assert!(report.is_clean(), "{}", report.to_table());

        // Damaged: the second copy of the superblock, 64 MiB in, no longer covered by its own
        // checksum. Every family has something that stands for integrity, and each reaches the
        // shared frame at the same severity.
        let mut damaged = bytes.clone();
        damaged[(64 << 20) + 0x100] ^= 0xff;
        let FsReader::Btrfs(mut r) = open_with(
            Cursor::new(&damaged),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open") else {
            panic!("the btrfs family claimed the image")
        };
        let report = r.scan().to_report();
        let finding = report
            .findings()
            .iter()
            .find(|f| f.severity == Severity::Integrity)
            .expect("an integrity finding");
        assert_eq!(finding.family, Family::Btrfs);
        assert_eq!(finding.category, "superblock");
        assert!(report.has_fatal(ReadPolicy::Strict));
        assert!(report.to_json().contains("\"family\":\"btrfs\""));
        assert!(
            report
                .to_sarif(None)
                .contains("\"ruleId\":\"btrfs/superblock\"")
        );
    }

    #[test]
    fn a_scan_whose_source_fails_holds_the_failure_apart_from_its_findings() {
        let report = scan_through_a_failing_source(&image());
        assert_source_failures_held_apart(&report, Family::Btrfs);
    }

    #[test]
    fn one_bad_block_is_a_failure_of_the_source_and_never_a_finding() {
        assert_each_bad_block_is_the_sources("the btrfs image", &image());
    }

    #[test]
    fn a_failing_source_is_never_read_past_to_an_older_superblock() {
        // The live transaction's root tree has a copy that is damaged and one the source cannot
        // read, and an earlier transaction's superblock is still there with its own root tree.
        // That one is for a live tree that is known not to read. Here nobody knows.
        use ferrosys::btrfs::ondisk::{Header, MIRRORS, SUPER_INFO_SIZE, SuperBlock, checksum};
        use ferrosys::btrfs::{OpenOptions, Volume};

        let seal = |block: &mut [u8]| {
            let digest = checksum(block);
            block[..4].copy_from_slice(&digest.to_le_bytes());
        };
        let mut bytes = image();
        let volume = Volume::open(Cursor::new(&bytes[..])).expect("healthy");
        let node = volume.node_size() as usize;
        let live = volume.root_tree();
        let chunk = volume.chunk_map().chunk_at(live.bytenr).expect("mapped");
        let places = |logical: u64| -> Vec<usize> {
            let within = logical - chunk.logical;
            chunk.copies.iter().map(|c| (c + within) as usize).collect()
        };
        let (live_at, earlier) = (places(live.bytenr), chunk.logical_end() - node as u64);
        let earlier_at = places(earlier);
        assert_eq!((live_at.len(), earlier_at.len()), (2, 2), "mirrored");
        drop(volume);

        // The earlier root tree: the live one's records, at another address and generation.
        let mut block = bytes[live_at[0]..][..node].to_vec();
        let mut header = Header::read_from(&block).expect("a header");
        (header.bytenr, header.generation) = (earlier, live.generation - 1);
        header.write_to(&mut block);
        seal(&mut block);
        for &at in &earlier_at {
            assert!(bytes[at..][..node].iter().all(|&b| b == 0), "unused");
            bytes[at..][..node].copy_from_slice(&block);
        }
        let record = &mut bytes[MIRRORS[1] as usize..][..SUPER_INFO_SIZE];
        let mut superblock = SuperBlock::read_from(record).expect("the second copy");
        (superblock.root, superblock.generation) = (earlier, live.generation - 1);
        superblock.write_to(record);
        seal(record);

        let opened = |bytes: &[u8], bad: Option<usize>| {
            let bad = bad.map(|at| at as u64 / super::util::BAD_BLOCK);
            let (source, _) = super::util::BadBlock::new(Cursor::new(bytes), bad);
            Volume::open_with(source, &OpenOptions::new().policy(ReadPolicy::Lenient))
                .map(|volume| volume.root_tree().generation)
        };
        let is_the_sources = |answer: Result<u64, ferrosys::btrfs::ReadError>| {
            let refusal = answer.expect_err("the source failed");
            assert!(
                refusal.to_string().contains("the medium failed"),
                "{refusal}"
            );
        };
        bytes[live_at[0] + 200] ^= 0xff;
        let through_the_second = opened(&bytes, None).expect("one copy is whole");
        assert_eq!(through_the_second, live.generation);
        is_the_sources(opened(&bytes, Some(live_at[1])));

        // With both damaged the live tree is known not to read, and the earlier one is what is
        // left. A source that fails there is still the answer.
        bytes[live_at[1] + 200] ^= 0xff;
        let through_the_earlier = opened(&bytes, None).expect("the earlier transaction");
        assert_eq!(through_the_earlier, live.generation - 1);
        is_the_sources(opened(&bytes, Some(earlier_at[0])));
    }

    #[cfg(feature = "tar")]
    #[test]
    fn a_directory_whose_listing_a_lenient_read_went_past_is_named() {
        // The root and `/d` each list a name twice: the copy of an entry a listing reads in
        // order is given the name of the entry before it, in every copy of the leaf holding it,
        // and the leaf sealed again. A walk lists the root after handing it out and `/d` before,
        // and each listing's deviation is put on the directory listed.
        use ferrosys::btrfs::{FormatOptions, Volume, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let meta = Metadata::new(0o644, time);
        let source = TreeBuilder::new()
            .file(b"/twice-at-root-1".to_vec(), b"one".to_vec(), meta)
            .file(b"/twice-at-root-2".to_vec(), b"two".to_vec(), meta)
            .directory(b"/d".to_vec(), Metadata::new(0o755, time))
            .file(b"/d/twice-below-1".to_vec(), b"three".to_vec(), meta)
            .file(b"/d/twice-below-2".to_vec(), b"four".to_vec(), meta);
        let mut bytes = format(source, 256 << 20, FormatOptions::new([0x5a; 16], time))
            .expect("format")
            .into_bytes();
        let (checksum, node) = {
            let volume = Volume::open(Cursor::new(bytes.as_slice())).expect("opens");
            (volume.checksum_type(), volume.node_size() as usize)
        };
        // A leaf's header is 101 bytes, its item count the word at 96 and its level the byte at
        // 100; each item is a 17-byte key, then the offset of its data past the header and the
        // data's length. The copy a listing reads is an item of type 96, and its name follows
        // a 30-byte head.
        const HEADER: usize = 101;
        const DIR_INDEX: u8 = 96;
        let mut renamed = 0;
        let mut at = 0;
        while at + node <= bytes.len() {
            let block = &mut bytes[at..at + node];
            if block.iter().any(|b| *b != 0) && checksum.holds(block) && block[100] == 0 {
                let count = u32::from_le_bytes(block[96..100].try_into().expect("four bytes"));
                let mut changed = false;
                for item in 0..count as usize {
                    let head = HEADER + item * 25;
                    if block[head + 8] != DIR_INDEX {
                        continue;
                    }
                    let word = |from: usize| {
                        u32::from_le_bytes(block[from..from + 4].try_into().expect("four bytes"))
                            as usize
                    };
                    let (offset, size) = (word(head + 17), word(head + 21));
                    let data = &mut block[HEADER + offset..HEADER + offset + size];
                    for name in [&b"twice-at-root-2"[..], b"twice-below-2"] {
                        if data[30..].starts_with(name) {
                            data[30 + name.len() - 1] = b'1';
                            changed = true;
                            renamed += 1;
                        }
                    }
                }
                if changed {
                    checksum.seal(block);
                }
            }
            at += 4096;
        }
        assert!(renamed >= 2, "both entries are renamed in every copy");
        assert_eq!(super::named_read_past(&bytes), [&b"/"[..], b"/d"]);
    }
}

/// The same claims made of the APFS family, which records what btrfs does and more — a birth
/// time and the flags a Mac sets — in a container that may hold several volumes, of which a read
/// naming none reads the first.
#[cfg(feature = "apfs")]
mod apfs {
    use super::{
        Name, Shared, assert_each_bad_block_is_the_sources, assert_source_failures_held_apart,
        scan_through_a_failing_source, walk,
    };
    use ferrosys::{
        Family, FsReader, FsTree, Metadata, NodeKind, OpenOptions, ReadPolicy, Synthesis,
        Timestamp, TreeBuilder, TreeError, open, open_with,
    };
    use std::io::Cursor;

    /// The same tree the ext fixture holds, which this family can hold whole.
    fn image() -> Vec<u8> {
        use ferrosys::apfs::{FormatOptions, VolumeName, VolumeRequest, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/etc".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/etc/hostname".to_vec(),
                b"ferrosys\n".to_vec(),
                Metadata::new(0o644, time).owned_by(0, 42),
            )
            .file(
                b"/etc/issue".to_vec(),
                b"welcome\n".to_vec(),
                Metadata::new(0o600, time),
            )
            .xattr(b"user.note".to_vec(), b"hello".to_vec())
            .symlink(
                b"/etc/mtab".to_vec(),
                b"/proc/mounts".to_vec(),
                Metadata::new(0o777, time),
            )
            .file(
                b"/one".to_vec(),
                b"shared\n".to_vec(),
                Metadata::new(0o644, time),
            )
            .hardlink(
                b"/two".to_vec(),
                b"/one".to_vec(),
                Metadata::new(0o644, time),
            );
        let volume = VolumeRequest::new(VolumeName::new("seam").expect("a name"), [0x22; 16]);
        format(
            source,
            64 << 20,
            FormatOptions::new([0x11; 16], time, volume),
        )
        .expect("format")
        .into_bytes()
    }

    fn reader(bytes: &[u8]) -> ferrosys::apfs::Reader<Cursor<&[u8]>> {
        match open(Cursor::new(bytes)).expect("open") {
            FsReader::Apfs(r) => r,
            _ => panic!("the APFS family claimed the image"),
        }
    }

    #[test]
    fn a_tree_deeper_than_a_walk_builds_is_a_limit_to_the_walk_and_whole_to_the_scan() {
        use ferrosys::apfs::{FormatOptions, VolumeName, VolumeRequest, format};

        let volume = VolumeRequest::new(VolumeName::new("seam").expect("a name"), [0x22; 16]);
        let options = FormatOptions::new([0x11; 16], Timestamp::from_secs(1_700_000_000), volume);
        let bytes = format(super::deep_tree(), 64 << 20, options)
            .expect("format")
            .into_bytes();
        let mut reader = reader(&bytes);
        let scanned = reader.scan().to_report();
        super::hold_a_deep_tree_to_the_path_bound(&mut reader, &scanned);
    }

    #[test]
    fn a_lookup_a_listing_and_the_room_agree_with_the_walk() {
        let FsReader::Apfs(mut reader) = open(Cursor::new(image())).expect("opens") else {
            panic!("an APFS volume");
        };
        super::hold_lookup_and_listing_to_the_walk(&mut reader);
    }

    #[test]
    fn opening_an_image_without_naming_a_family_hands_back_the_family_that_claimed_it() {
        let bytes = image();
        let handle = open(Cursor::new(&bytes)).expect("open");
        assert_eq!(handle.family(), Family::Apfs);
        assert_eq!(
            ferrosys::detect(Cursor::new(&bytes)).expect("detect"),
            ferrosys::Filesystem::Apfs
        );
    }

    #[test]
    fn a_walk_yields_the_root_first_and_then_the_tree_in_order() {
        let bytes = image();
        let mut r = reader(&bytes);
        let (names, shared): (Vec<Name>, Vec<Shared>) = walk(&mut r);
        let paths: Vec<&str> = names.iter().map(|(p, _)| p.as_str()).collect();

        assert_eq!(paths[0], "", "the root is the walk's first entry");
        assert_eq!(names[0].1, NodeKind::Directory);
        let etc = paths.iter().position(|p| *p == "/etc").expect("/etc");
        let hostname = paths
            .iter()
            .position(|p| *p == "/etc/hostname")
            .expect("/etc/hostname");
        assert!(etc < hostname, "a parent precedes its children: {paths:?}");

        let kind = |path: &str| names.iter().find(|(p, _)| p == path).expect(path).1;
        assert_eq!(kind("/etc/hostname"), NodeKind::File { size: 9 });
        assert_eq!(kind("/etc/mtab"), NodeKind::Symlink);

        // Two names for one file share one identity, as they do on ext.
        let one = shared.iter().find(|(p, _)| p == "/one").expect("/one");
        let two = shared.iter().find(|(p, _)| p == "/two").expect("/two");
        assert_eq!(one.1, two.1);
    }

    #[test]
    fn a_stat_is_complete_and_says_nothing_was_invented() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut seen = Vec::new();
        r.walk_tree::<TreeError, _>(|tree, entry| {
            let attrs = tree.stat(&entry.node, &Synthesis::new())?;
            seen.push((String::from_utf8_lossy(&entry.path).into_owned(), attrs));
            Ok(())
        })
        .expect("the walk succeeds");
        let at = |path: &str| {
            &seen
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{path} was walked"))
                .1
        };
        let hostname = at("/etc/hostname");
        assert_eq!((hostname.meta.uid, hostname.meta.gid), (0, 42));
        assert_eq!(hostname.meta.mode & 0o7777, 0o644);
        assert!(
            seen.iter().all(|(_, a)| a.synthesized.is_empty()),
            "a family that records everything invents nothing"
        );
        assert!(
            at("/etc/issue")
                .xattrs
                .iter()
                .any(|x| x.name == b"user.note" && x.value == b"hello")
        );
    }

    #[test]
    fn a_files_bytes_stream_through_the_shared_surface() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut read: Option<Vec<u8>> = None;
        r.walk_tree::<TreeError, _>(|tree, entry| {
            if let NodeKind::File { size } = entry.kind
                && entry.path == b"/etc/hostname"
            {
                let mut out = Vec::new();
                let mut buf = [0u8; 4];
                let mut offset = 0u64;
                while offset < size {
                    let filled = tree.read_bytes(&entry.node, offset, &mut buf)?;
                    if filled == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..filled]);
                    offset += filled as u64;
                }
                read = Some(out);
            }
            Ok(())
        })
        .expect("the walk succeeds");
        assert_eq!(read.expect("/etc/hostname was read"), b"ferrosys\n");
    }

    #[test]
    fn the_wrong_operation_for_a_node_is_a_typed_error_rather_than_a_wrong_answer() {
        let bytes = image();
        let mut r = reader(&bytes);
        let mut root = None;
        r.walk_tree::<TreeError, _>(|_, entry| {
            if entry.path.is_empty() {
                root = Some(entry.node.clone());
            }
            Ok(())
        })
        .expect("the walk succeeds");
        let root = root.expect("the root was walked");
        // Through the shared surface by name: the reader has a method of its own by the same
        // name, which answers in this family's error rather than the shared one.
        let err = FsTree::link_target(&mut r, &root).expect_err("the root is not a link");
        assert!(
            matches!(
                err,
                TreeError::Malformed {
                    family: Family::Apfs,
                    ..
                }
            ),
            "expected a malformed-node error, got {err}"
        );
    }

    #[test]
    fn a_scan_projects_into_the_shared_findings_frame() {
        let bytes = image();
        let mut r = reader(&bytes);
        let report = r.scan().to_report();
        assert!(report.is_clean(), "{}", report.to_table());
        assert!(report.to_json().contains("\"source_failures\":[]"));

        // Damaged: block zero, the container superblock's first copy, no longer covered by its
        // own checksum. A lenient read opens the container through its checkpoint and says so.
        let mut damaged = bytes.clone();
        damaged[0x100] ^= 0xff;
        let FsReader::Apfs(mut r) = open_with(
            Cursor::new(&damaged),
            &OpenOptions::new().policy(ReadPolicy::Lenient),
        )
        .expect("open") else {
            panic!("the APFS family claimed the image")
        };
        let report = r.scan().to_report();
        assert!(!report.is_clean());
        let finding = &report.findings()[0];
        assert_eq!(finding.family, Family::Apfs);
        assert!(report.to_json().contains("\"family\":\"apfs\""));
    }

    #[test]
    fn a_scan_whose_source_fails_holds_the_failure_apart_from_its_findings() {
        let report = scan_through_a_failing_source(&image());
        assert_source_failures_held_apart(&report, Family::Apfs);
    }

    #[test]
    fn one_bad_block_is_a_failure_of_the_source_and_never_a_finding() {
        assert_each_bad_block_is_the_sources("the APFS image", &image());
    }

    #[cfg(feature = "tar")]
    #[test]
    fn an_entry_a_lenient_read_went_past_resolving_is_named() {
        // `/d/sub` records the root as its parent where `/d` lists it, and the node holding the
        // record is sealed again. Resolving it goes past that, and the deviation is put on it.
        use ferrosys::apfs::{FormatOptions, VolumeName, VolumeRequest, format};

        let time = Timestamp::from_secs(1_700_000_000);
        let source = TreeBuilder::new()
            .directory(b"/d".to_vec(), Metadata::new(0o755, time))
            .directory(b"/d/sub".to_vec(), Metadata::new(0o755, time))
            .file(
                b"/d/sub/f".to_vec(),
                b"one".to_vec(),
                Metadata::new(0o644, time),
            );
        let volume = VolumeRequest::new(VolumeName::new("seam").expect("a name"), [0x22; 16]);
        let mut bytes = format(
            source,
            64 << 20,
            FormatOptions::new([0x11; 16], time, volume),
        )
        .expect("format")
        .into_bytes();
        let (parent, sub) = {
            let mut reader = reader(&bytes);
            let parent = reader.lookup(b"/d").expect("/d").inode;
            let sub = reader.lookup(b"/d/sub").expect("/d/sub").inode;
            (parent, sub)
        };
        // An inode's value opens with its parent's number and then its own.
        let record = [parent.to_le_bytes(), sub.to_le_bytes()].concat();
        let at = super::only(&bytes, &record);
        bytes[at..at + 8].copy_from_slice(&2u64.to_le_bytes());
        let block = at / 4096 * 4096;
        ferrosys::apfs::ondisk::seal(&mut bytes[block..block + 4096]);
        assert_eq!(super::named_read_past(&bytes), [&b"/d/sub"[..]]);
    }
}

/// What an archive of `tree` says it holds.
#[cfg(feature = "tar")]
fn archived<T: FsTree>(tree: &mut T) -> Result<FidelityReport, ferrosys::ArchiveError> {
    ferrosys::ArchiveSink::new(std::io::sink()).write_tree(tree)
}

/// What a directory written from `tree` says it holds.
#[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
fn extracted<T: FsTree>(tree: &mut T, into: &std::path::Path) -> FidelityReport {
    ferrosys::DirectorySink::new(into)
        .expect("an empty destination")
        .skip_privileged()
        .skip_unsupported()
        .write_tree(tree)
        .expect("a lenient read of the tree")
        .fidelity
}

/// `$reader`, an [`FsReader`], as the reader of whichever family it is, bound to `$tree`.
#[cfg(feature = "tar")]
macro_rules! as_tree {
    ($reader:expr, $tree:ident => $body:expr) => {
        match $reader {
            FsReader::Ext(mut $tree) => $body,
            #[cfg(feature = "fat")]
            FsReader::Fat(mut $tree) => $body,
            #[cfg(feature = "exfat")]
            FsReader::ExFat(mut $tree) => $body,
            #[cfg(feature = "btrfs")]
            FsReader::Btrfs(mut $tree) => $body,
            #[cfg(feature = "apfs")]
            FsReader::Apfs(mut $tree) => $body,
            _ => panic!("no compiled-in family claimed the image"),
        }
    };
}

/// The entries a lenient extraction of `image` names as read past, once a strict extraction of
/// it is refused. An archive and a directory name the same entries, and each calls the tree
/// unfaithful.
#[cfg(feature = "tar")]
fn named_read_past(image: &[u8]) -> Vec<Vec<u8>> {
    let opened = |policy| {
        open_with(Cursor::new(image), &OpenOptions::new().policy(policy)).map_err(|e| e.to_string())
    };
    let strict = opened(ReadPolicy::Strict).and_then(
        |reader| as_tree!(reader, tree => archived(&mut tree).map_err(|e| e.to_string())),
    );
    assert!(strict.is_err(), "a strict read refuses the image");

    let reader = opened(ReadPolicy::Lenient).expect("a lenient open");
    let fidelity = as_tree!(reader, tree => archived(&mut tree)).expect("a lenient archive");
    assert!(!fidelity.is_faithful());
    #[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
    {
        let into = tempfile::tempdir().expect("a directory");
        let reader = opened(ReadPolicy::Lenient).expect("a lenient open");
        let written = as_tree!(reader, tree => extracted(&mut tree, into.path()));
        assert_eq!(written.read_past(), fidelity.read_past());
        assert!(!written.is_faithful());
    }
    fidelity.read_past().to_vec()
}

/// Where `needle` is in `haystack`, which holds it once.
#[cfg(feature = "tar")]
fn only(haystack: &[u8], needle: &[u8]) -> usize {
    let mut found = haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(at, _)| at);
    let at = found.next().expect("the bytes are in the image");
    assert_eq!(found.next(), None, "the bytes are in the image once");
    at
}

#[cfg(feature = "tar")]
#[test]
fn a_directory_whose_listing_a_lenient_read_went_past_is_named() {
    // The root and `/d` each list a name twice. A walk lists the root after handing it out and
    // `/d` before, and each listing's deviation is put on the directory listed.
    use ferrosys::ext::{FormatOptions, TreeBuilder, format};
    let time = Timestamp::from_secs(1_700_000_000);
    let meta = Metadata::new(0o644, time);
    let source = TreeBuilder::new()
        .file(b"/twice-at-root-1".to_vec(), b"one".to_vec(), meta)
        .file(b"/twice-at-root-2".to_vec(), b"two".to_vec(), meta)
        .directory(b"/d".to_vec(), Metadata::new(0o755, time))
        .file(b"/d/twice-below-1".to_vec(), b"three".to_vec(), meta)
        .file(b"/d/twice-below-2".to_vec(), b"four".to_vec(), meta)
        .file(b"/later".to_vec(), b"five".to_vec(), meta);
    let mut bytes = format(source, 8 << 20, FormatOptions::new([1; 16], time, [2; 16]))
        .expect("format")
        .into_bytes();
    for name in [&b"twice-at-root-2"[..], b"twice-below-2"] {
        let at = only(&bytes, name);
        bytes[at + name.len() - 1] = b'1';
    }
    assert_eq!(named_read_past(&bytes), [&b"/"[..], b"/d"]);
}

/// A FAT16 volume whose file entry records a size and no cluster: the file declares 100 bytes
/// and its storage yields none. A lenient read takes the volume as it is.
#[cfg(all(feature = "tar", feature = "fat"))]
fn short_file_volume() -> Vec<u8> {
    use ferrosys::ext::{Metadata, Timestamp, TreeBuilder};
    let time = Timestamp::from_secs(1_700_000_000);
    let source = TreeBuilder::new()
        .file(
            b"/SHORT".to_vec(),
            vec![b's'; 100],
            Metadata::new(0o644, time),
        )
        .file(
            b"/NEXT".to_vec(),
            b"next".to_vec(),
            Metadata::new(0o644, time),
        );
    let mut options = ferrosys::fat::FormatOptions::new(0x1234_5678, time);
    options.accepted_loss = ferrosys::AcceptedLoss::ALL;
    let mut bytes = ferrosys::fat::format(source, 32 << 20, options)
        .expect("FAT formats it")
        .into_bytes();
    // The short entry: an eleven-byte name, `SHORT` padded, then its attribute byte. Its first
    // cluster is the word at 26.
    let at = bytes
        .windows(11)
        .position(|w| w == b"SHORT      ")
        .expect("the entry");
    bytes[at + 26..at + 28].fill(0);
    bytes[at + 20..at + 22].fill(0);
    bytes
}

#[cfg(all(feature = "tar", feature = "fat"))]
#[test]
fn an_archive_of_a_lenient_read_holds_each_file_at_its_length() {
    // A lenient read hands back the length an entry records, with zeros for what the volume
    // does not hold, so one such file costs the archive nothing but the file: the member after
    // it is read in step, and the reader says what it went past.
    use std::io::Read as _;

    let bytes = short_file_volume();
    let mut reader = ferrosys::fat::Reader::open_with(
        Cursor::new(bytes),
        &ferrosys::fat::OpenOptions::new().policy(ferrosys::ReadPolicy::Lenient),
    )
    .expect("a lenient open");
    let mut archive = Vec::new();
    let fidelity = ferrosys::ArchiveSink::new(&mut archive)
        .write_tree(&mut reader)
        .expect("a lenient read of the tree");
    // Named by its path, which is what a caller has of it, and the file after it is not. The
    // root is named too: its listing holds the entry recording a length and no cluster.
    assert_eq!(fidelity.read_past(), [&b"/"[..], b"/SHORT"]);
    assert!(!fidelity.has_more_read_past() && !fidelity.is_faithful());
    let mut members = std::collections::BTreeMap::new();
    for member in tar::Archive::new(archive.as_slice())
        .entries()
        .expect("members")
    {
        let mut member = member.expect("a member");
        let mut body = Vec::new();
        member.read_to_end(&mut body).expect("its body");
        members.insert(member.path_bytes().into_owned(), body);
    }
    assert_eq!(members[&b"./SHORT"[..]], [0; 100]);
    assert_eq!(members[&b"./NEXT"[..]], b"next");
    assert!(!reader.passed_deviations().is_empty());
}

#[cfg(all(
    feature = "tar",
    feature = "dir",
    feature = "fat",
    any(target_os = "linux", target_os = "android")
))]
#[test]
fn a_tree_of_a_lenient_read_names_each_entry_it_went_past() {
    // As an archive does, by the same account.
    let mut reader = ferrosys::fat::Reader::open_with(
        std::io::Cursor::new(short_file_volume()),
        &ferrosys::fat::OpenOptions::new().policy(ferrosys::ReadPolicy::Lenient),
    )
    .expect("a lenient open");
    let into = tempfile::tempdir().expect("a directory");
    let report = ferrosys::DirectorySink::new(into.path())
        .expect("an empty destination")
        .skip_privileged()
        .write_tree(&mut reader)
        .expect("a lenient read of the tree");
    assert_eq!(report.fidelity.read_past(), [&b"/"[..], b"/SHORT"]);
    let read = |name| std::fs::read(into.path().join(name)).expect("written");
    assert_eq!(
        (read("SHORT"), read("NEXT")),
        (vec![0; 100], b"next".to_vec())
    );
}

/// A tree of one file that declares a hundred bytes and yields ten, as a filesystem changing
/// under the read does.
#[cfg(all(feature = "tar", feature = "fat"))]
struct Short;

#[cfg(all(feature = "tar", feature = "fat"))]
impl FsTree for Short {
    type Node = bool;

    fn family(&self) -> Family {
        Family::Fat
    }

    fn max_file_bytes(&self) -> u64 {
        u64::MAX
    }

    fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, ferrosys::TreeEntry<bool>) -> Result<(), E>,
    {
        use ferrosys::{NodeKind, TreeEntry};
        visit(self, TreeEntry::new(Vec::new(), NodeKind::Directory, false))?;
        let file = NodeKind::File { size: 100 };
        visit(self, TreeEntry::new(b"/SHORT".to_vec(), file, true))
    }

    fn stat(
        &mut self,
        _: &bool,
        _: &ferrosys::Synthesis,
    ) -> Result<ferrosys::Attributes, TreeError> {
        let time = ferrosys::Timestamp::from_secs(1_700_000_000);
        let meta = ferrosys::Metadata::new(0o644, time);
        Ok(ferrosys::Attributes::read(meta, Vec::new()))
    }

    fn read_bytes(&mut self, _: &bool, offset: u64, buf: &mut [u8]) -> Result<usize, TreeError> {
        let left = usize::try_from(10u64.saturating_sub(offset)).expect("ten at most");
        let filled = left.min(buf.len());
        buf[..filled].fill(b's');
        Ok(filled)
    }

    fn link_target(&mut self, _: &bool) -> Result<Vec<u8>, TreeError> {
        unreachable!("the tree holds no link")
    }

    fn find(&mut self, _: &[u8]) -> Result<ferrosys::Child<bool>, TreeError> {
        unreachable!("nothing looks a path up")
    }

    fn list(&mut self, _: &bool) -> Result<Vec<ferrosys::Child<bool>>, TreeError> {
        unreachable!("nothing lists a directory")
    }

    fn usage(&mut self) -> Result<ferrosys::Usage, TreeError> {
        unreachable!("nothing asks for the room")
    }
}

#[cfg(all(feature = "tar", feature = "fat"))]
#[test]
fn an_archive_refuses_a_file_whose_storage_yields_less_than_its_length() {
    // A tar member's header declares the length, and `tar` pads a body to what it copied, so
    // a short body would leave every member after it read out of step. The archive is refused
    // as an extraction to a directory refuses the same file.
    use ferrosys::{ArchiveError, ArchiveSink};

    let result = ArchiveSink::new(&mut Vec::new()).write_tree(&mut Short);
    assert!(
        matches!(
            result,
            Err(ArchiveError::ShortRead {
                size: 100,
                got: 10,
                ..
            })
        ),
        "{result:?}"
    );
}
