//! The gate for a tree this crate reads, handed back to the write side: `ImageSource` over one
//! family's reader, written by another family's writer, and what a Darwin filesystem records
//! of an entry carried where it can be held and refused where it cannot.
#![cfg(all(feature = "apfs", feature = "ext", feature = "btrfs", feature = "fat"))]

use std::collections::BTreeMap;
use std::io::Cursor;

use ferrosys::apfs::{FormatOptions, Reader, VolumeName, VolumeRequest};
use ferrosys::{
    AcceptedLoss, Bound, CompressedFile, Darwin, DigestAlgorithm, EntryKind, FidelityReport,
    FileContent, FsReader, FsTree, ImageSource, LayeredSource, Manifest, ManifestCheck,
    ManifestDifferences, Metadata, NodeKind, OpenOptions, Property, ReadPolicy, RemovalError,
    Source, SourceEntry, Synthesis, Timestamp, TreeBuilder, TreeError, Xattr, open,
};

const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);

/// `UF_HIDDEN`, which macOS sets on the system names at the top of a volume.
const HIDDEN: u32 = 0x8000;

fn apfs(source: impl Source) -> Vec<u8> {
    let options = FormatOptions::new(
        [0x11; 16],
        TIME,
        VolumeRequest::new(VolumeName::new("Source").expect("a name"), [0x22; 16]),
    );
    ferrosys::apfs::format(source, 64 << 20, options)
        .expect("the APFS writer formats it")
        .into_bytes()
}

fn ext(source: impl Source) -> Result<Vec<u8>, ferrosys::ext::FormatError> {
    let options = ferrosys::ext::FormatOptions::new([0x33; 16], TIME, [0; 16]);
    ferrosys::ext::format(source, 32 << 20, options).map(ferrosys::ext::Image::into_bytes)
}

fn btrfs(source: impl Source) -> Result<Vec<u8>, ferrosys::btrfs::FormatError> {
    let options = ferrosys::btrfs::FormatOptions::new([0x44; 16], TIME)
        .chunk_tree_uuid([0x45; 16])
        .device_uuid([0x46; 16])
        .subvolume_uuid([0x47; 16]);
    ferrosys::btrfs::format(source, 256 << 20, options).map(|image| image.into_bytes())
}

fn fat(source: impl Source, accepted: AcceptedLoss) -> Result<Vec<u8>, ferrosys::fat::FormatError> {
    let mut options = ferrosys::fat::FormatOptions::new(0x1234_5678, TIME);
    options.accepted_loss = accepted;
    ferrosys::fat::format(source, 32 << 20, options).map(ferrosys::fat::Image::into_bytes)
}

/// The image's first volume or filesystem, read as a source.
fn source_of(image: Vec<u8>) -> ImageSource {
    let reader = open(Cursor::new(image)).expect("the image opens");
    let synthesis = Synthesis::default();
    match reader {
        FsReader::Apfs(r) => ImageSource::read(r, &synthesis),
        FsReader::Ext(r) => ImageSource::read(r, &synthesis),
        FsReader::Btrfs(r) => ImageSource::read(r, &synthesis),
        FsReader::Fat(r) => ImageSource::read(r, &synthesis),
        _ => unreachable!("a family this test writes"),
    }
    .expect("the tree reads as a source")
}

/// What one entry of a tree is, as this test compares two trees.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    kind: NodeKind,
    meta: Metadata,
    xattrs: Vec<Xattr>,
    bytes: Option<Vec<u8>>,
    target: Option<Vec<u8>>,
    shared: bool,
}

/// Every entry a reader walks, by path.
fn held<T: FsTree>(tree: &mut T) -> BTreeMap<Vec<u8>, Held> {
    let mut out = BTreeMap::new();
    tree.walk_tree::<TreeError, _>(|tree, entry| {
        let attributes = tree.stat(&entry.node, &Synthesis::default())?;
        let mut xattrs = attributes.xattrs;
        xattrs.sort_by(|a, b| a.name.cmp(&b.name));
        let bytes = match entry.kind {
            NodeKind::File { size } => {
                let mut buf = vec![0u8; usize::try_from(size).expect("a small file")];
                let mut at = 0;
                while at < buf.len() {
                    at += tree.read_bytes(&entry.node, at as u64, &mut buf[at..])?;
                }
                Some(buf)
            }
            _ => None,
        };
        let target = match entry.kind {
            NodeKind::Symlink => Some(tree.link_target(&entry.node)?),
            _ => None,
        };
        out.insert(
            entry.path.clone(),
            Held {
                kind: entry.kind,
                meta: attributes.meta,
                xattrs,
                bytes,
                target,
                shared: entry.shared.is_some(),
            },
        );
        Ok(())
    })
    .expect("the tree walks");
    out
}

fn held_in(image: Vec<u8>) -> BTreeMap<Vec<u8>, Held> {
    match open(Cursor::new(image)).expect("the image opens") {
        FsReader::Apfs(mut r) => held(&mut r),
        FsReader::Ext(mut r) => held(&mut r),
        FsReader::Btrfs(mut r) => held(&mut r),
        _ => unreachable!("a family this test compares"),
    }
}

/// A tree every family here holds whole: directories, files, a symbolic link, a hard link, a
/// device node, a pipe, and an attribute in the namespace every one of them stores.
fn tree() -> TreeBuilder {
    let meta = |mode| Metadata::new(mode, TIME).owned_by(1000, 1000);
    TreeBuilder::new()
        .directory("/etc", meta(0o755))
        .file("/etc/hostname", "ferrosys\n", meta(0o644))
        .xattr("user.origin", "image")
        .file("/etc/large", vec![7u8; 300_000], meta(0o600))
        .symlink("/etc/mtab", "/proc/mounts", meta(0o777))
        .hardlink("/etc/again", "/etc/hostname", meta(0o644))
        .char_device("/null", 1, 3, meta(0o666))
        .fifo("/pipe", meta(0o644))
}

/// `got` holds every entry of `want` as `want` holds it, and nothing else but `own`: what the
/// family that wrote it makes for itself, which the source never held.
fn same(
    family: &str,
    mut got: BTreeMap<Vec<u8>, Held>,
    want: &BTreeMap<Vec<u8>, Held>,
    own: &[&[u8]],
) {
    let extra: Vec<Vec<u8>> = got
        .keys()
        .filter(|path| !want.contains_key(*path))
        .cloned()
        .collect();
    assert_eq!(extra, own, "{family}: entries the source did not hold");
    got.retain(|path, _| want.contains_key(path));
    assert_eq!(
        got.keys().collect::<Vec<_>>(),
        want.keys().collect::<Vec<_>>(),
        "{family}"
    );
    for (path, held) in want {
        let other = &got[path];
        assert_eq!(other.kind, held.kind, "{family}: {path:?}");
        assert_eq!(other.bytes, held.bytes, "{family}: {path:?}");
        assert_eq!(other.target, held.target, "{family}: {path:?}");
        assert_eq!(other.xattrs, held.xattrs, "{family}: {path:?}");
        assert_eq!(other.shared, held.shared, "{family}: {path:?}");
        assert_eq!(
            (
                other.meta.mode,
                other.meta.uid,
                other.meta.gid,
                other.meta.mtime,
                other.meta.btime
            ),
            (
                held.meta.mode,
                held.meta.uid,
                held.meta.gid,
                held.meta.mtime,
                held.meta.btime
            ),
            "{family}: {path:?}"
        );
    }
}

#[test]
fn a_tree_read_from_an_image_is_written_again_entry_for_entry_by_another_family() {
    let first = apfs(tree());
    let want = held_in(first.clone());
    assert!(want.len() > 7, "{} entries", want.len());

    // Read back and written again, by APFS and by two families that hold the same properties.
    let again = held_in(apfs(source_of(first.clone())));
    assert_eq!(again, want, "APFS again");
    let ext_image = ext(source_of(first.clone())).expect("ext formats it");
    let btrfs_image = btrfs(source_of(first)).expect("btrfs formats it");
    let lost: &[&[u8]] = &[b"/lost+found"];
    same("ext", held_in(ext_image.clone()), &want, lost);
    same("btrfs", held_in(btrfs_image.clone()), &want, &[]);

    // And each of those, read as a source in turn, writes the same tree on APFS and on its own
    // family: every reader's metadata is what a writer accepts, and what a format makes for
    // itself is not carried into the next.
    same(
        "ext to APFS",
        held_in(apfs(source_of(ext_image.clone()))),
        &want,
        &[],
    );
    let ext_again = ext(source_of(ext_image.clone())).expect("ext formats an ext tree again");
    same("ext to ext", held_in(ext_again), &want, lost);
    let btrfs_again = btrfs(source_of(ext_image)).expect("btrfs formats an ext tree");
    same("ext to btrfs", held_in(btrfs_again), &want, &[]);
    same(
        "btrfs to APFS",
        held_in(apfs(source_of(btrfs_image))),
        &want,
        &[],
    );
}

/// An ext image whose `/lost+found` holds what a repair put there, or nothing at all.
fn recovered(holding: bool) -> Vec<u8> {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut source = TreeBuilder::new()
        .file("/regular", b"kept\n".to_vec(), meta(0o644))
        .file("/zz", b"last\n".to_vec(), meta(0o644));
    if holding {
        source = source
            .directory("/lost+found", meta(0o711))
            .file("/lost+found/#17", b"recovered\n".to_vec(), meta(0o600))
            .directory("/lost+found/#18", meta(0o755))
            .symlink("/lost+found/#18/link", "../#17", meta(0o777));
    }
    ext(source).expect("ext formats it")
}

/// The paths of an image's tree under its `/lost+found`, and that directory's own.
fn lost_and_found(image: Vec<u8>) -> Vec<String> {
    let FsReader::Ext(mut reader) = open(Cursor::new(image)).expect("the image opens") else {
        panic!("an ext image");
    };
    reader
        .walk()
        .expect("the tree walks")
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path).into_owned())
        .filter(|path| path.starts_with("/lost+found"))
        .collect()
}

#[test]
fn a_lost_and_found_that_holds_something_is_in_every_tree_written_from_it() {
    // Every ext filesystem makes the directory for itself, so an empty one is left out of what
    // is written from an image. One holding anything holds files of the tree, and an archive,
    // a host tree or another image without them is a tree with files missing. Both are asked
    // of each consumer, since an empty directory alone cannot tell a filter on the directory
    // from a filter on everything under it.
    let held = [
        "/lost+found",
        "/lost+found/#17",
        "/lost+found/#18",
        "/lost+found/#18/link",
    ];
    for holding in [false, true] {
        let image = recovered(holding);
        let want: &[&str] = if holding { &held } else { &held[..1] };
        assert_eq!(lost_and_found(image.clone()), want, "the fixture");

        // Another image: of the same family, which holds the directory either way, and of one
        // that makes none.
        let again = ext(source_of(image.clone())).expect("ext formats it again");
        assert_eq!(lost_and_found(again.clone()), want, "an image of it");
        if holding {
            assert_eq!(held_in(again), held_in(image.clone()), "metadata and all");
        }
        let other = held_in(btrfs(source_of(image.clone())).expect("btrfs formats it"));
        assert!(other.contains_key(b"/zz".as_slice()));
        assert_eq!(other.contains_key(b"/lost+found".as_slice()), holding);
        assert_eq!(
            other
                .get(b"/lost+found/#17".as_slice())
                .map(|e| e.bytes.as_deref()),
            holding.then_some(Some(&b"recovered\n"[..]))
        );

        // An archive, read back as the source of another image.
        #[cfg(feature = "tar")]
        {
            let FsReader::Ext(mut reader) = open(Cursor::new(image.clone())).expect("it opens")
            else {
                panic!("an ext image");
            };
            let mut archive = Vec::new();
            let report = ferrosys::ArchiveSink::new(&mut archive)
                .write_tree(&mut reader)
                .expect("write the archive");
            assert!(report.is_faithful());
            let source = ferrosys::ArchiveSource::from_reader(&archive[..]).expect("read it");
            let entries = source.into_entries();
            let members = entries
                .iter()
                .filter(|e| String::from_utf8_lossy(&e.path).contains("lost+found"))
                .count();
            assert_eq!(members, if holding { held.len() } else { 0 });
            let again = ext(entries).expect("ext formats the archive");
            assert_eq!(lost_and_found(again), want, "the archive of it");
        }

        // And a host tree, walked as the source of another.
        #[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
        {
            let FsReader::Ext(mut reader) = open(Cursor::new(image)).expect("it opens") else {
                panic!("an ext image");
            };
            let host = tempfile::tempdir().expect("temp dir");
            ferrosys::DirectorySink::new(host.path())
                .expect("an empty destination")
                .skip_privileged()
                .write_tree(&mut reader)
                .expect("extract");
            assert_eq!(host.path().join("lost+found").exists(), holding);
            if holding {
                assert_eq!(
                    std::fs::read(host.path().join("lost+found/#17")).expect("the file"),
                    b"recovered\n"
                );
            }
            let source = ferrosys::DirectorySource::from_path(host.path()).expect("walk it");
            let again = ext(source).expect("ext formats the tree");
            assert_eq!(lost_and_found(again), want, "the tree of it");
        }
    }
}

#[test]
fn a_family_recording_less_names_what_its_source_invented() {
    let meta = Metadata::new(0o755, TIME);
    let entries = vec![
        SourceEntry::new("/docs", EntryKind::Directory, meta),
        SourceEntry::new(
            "/docs/note.txt",
            EntryKind::File(b"a note\n".to_vec().into()),
            meta,
        ),
    ];
    let image = fat(entries, AcceptedLoss::ALL).expect("FAT formats it");
    let source = source_of(image);
    // FAT records no owner, so every entry's owner is the synthesis's, and the source says so.
    assert!(!source.fidelity().is_faithful());
    let named = |path: &[u8]| {
        source
            .fidelity()
            .records()
            .iter()
            .any(|r| r.path == path && r.property == Property::Ownership)
    };
    assert!(named(b"/docs") && named(b"/docs/note.txt"));
    let written = held_in(apfs(source));
    assert_eq!(
        written[b"/docs/note.txt".as_slice()].bytes.as_deref(),
        Some(b"a note\n".as_slice())
    );
}

#[test]
fn a_file_in_an_image_is_read_when_it_is_placed_and_no_sooner() {
    let source = source_of(apfs(tree()));
    let entries = source.entries();
    let large = entries
        .iter()
        .find(|e| e.path == b"/etc/large")
        .expect("the file");
    let EntryKind::File(content) = &large.kind else {
        panic!("a file");
    };
    // The content is a handle into the image, not its bytes, and reads them on request.
    assert!(matches!(content, ferrosys::FileContent::Image(_)));
    assert_eq!(content.len(), 300_000);
    let mut window = vec![0u8; 10];
    content.read_at(299_990, &mut window).expect("reads");
    assert_eq!(window, [7u8; 10]);
    assert!(
        content.read_at(299_995, &mut window).is_err(),
        "past the end"
    );
}

/// A source that counts the bytes read of it.
struct Counted {
    inner: Cursor<Vec<u8>>,
    read: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl std::io::Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let got = self.inner.read(buf)?;
        self.read
            .fetch_add(got as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(got)
    }
}

impl std::io::Seek for Counted {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn a_compressed_file_in_an_image_is_read_when_it_is_placed_and_no_sooner() {
    // Several files stored compressed in resource forks of a size each, since what a source
    // holds of one is a question about the sum of them. Building the source reads the image's
    // records and none of the forks; placing the files reads the forks.
    const FILES: usize = 6;
    const EACH: usize = 1 << 20;
    let meta = Metadata::new(0o644, TIME);
    // A type 10 fork holds each chunk of 64 KiB as it is, behind an offset table and one byte.
    let form = |content: &[u8]| {
        let mut header = b"fpmc".to_vec();
        header.extend_from_slice(&10u32.to_le_bytes());
        header.extend_from_slice(&(content.len() as u64).to_le_bytes());
        let chunks: Vec<&[u8]> = content.chunks(1 << 16).collect();
        let mut at = 4 * (chunks.len() as u32 + 1);
        let mut fork = at.to_le_bytes().to_vec();
        for chunk in &chunks {
            at += 1 + chunk.len() as u32;
            fork.extend_from_slice(&at.to_le_bytes());
        }
        for chunk in chunks {
            fork.push(0xCC);
            fork.extend_from_slice(chunk);
        }
        CompressedFile::new(header, Some(fork.into()))
    };
    let entries: Vec<SourceEntry> = (0..FILES)
        .map(|i| {
            let content: Vec<u8> = (0..EACH)
                .map(|b| (b * 7 + i * 13 + b / 997) as u8)
                .collect();
            let form = form(&content);
            SourceEntry::new(format!("/f{i}"), EntryKind::File(content.into()), meta)
                .with_darwin(Darwin::new(0).compressed(form))
        })
        .collect();
    let image = apfs(entries.clone());

    let read = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let so_far = || read.load(std::sync::atomic::Ordering::Relaxed);
    let reader = Reader::open(Counted {
        inner: Cursor::new(image.clone()),
        read: std::sync::Arc::clone(&read),
    })
    .expect("opens");
    let source = ImageSource::read(reader, &Synthesis::default()).expect("a source");
    let built = so_far();
    assert!(
        built < EACH as u64 / 2,
        "building the source read {built} bytes of {FILES} forks of {EACH}"
    );
    let held: usize = source
        .entries()
        .iter()
        .filter_map(|e| e.darwin.as_ref()?.compressed.as_ref())
        .map(|form| match &form.fork {
            Some(FileContent::Image(file)) => {
                assert!(file.len() > EACH as u64);
                form.header.len()
            }
            other => panic!("a fork the source holds: {other:?}"),
        })
        .sum();
    assert_eq!(held, FILES * 16, "the headers, and nothing else");

    // Placed, they are the files they were: the same image again, from the forks, and each
    // file's content on a family that stores it decoded.
    let again = apfs(source);
    assert!(so_far() - built >= (FILES * EACH) as u64);
    assert_eq!(again, image, "the same image");
    let decoded = held_in(ext(source_of(image)).expect("ext formats it"));
    for entry in &entries {
        let EntryKind::File(content) = &entry.kind else {
            unreachable!()
        };
        assert_eq!(
            decoded[&entry.path].bytes.as_deref(),
            Some(content.read().expect("held").as_ref())
        );
    }
}

/// A tree whose top-level name carries `UF_HIDDEN`, as the system names of a Mac's volume do.
fn hidden() -> Vec<SourceEntry> {
    let meta = Metadata::new(0o755, TIME);
    vec![
        SourceEntry::new("/System", EntryKind::Directory, meta).with_darwin(Darwin::new(HIDDEN)),
        SourceEntry::new("/System/name", EntryKind::File(b"x".to_vec().into()), meta),
    ]
}

#[test]
fn bsd_flags_are_kept_on_apfs_and_refused_where_a_family_holds_none() {
    let image = apfs(hidden());
    let mut reader = Reader::open(Cursor::new(image.clone())).expect("opens");
    let node = reader.lookup(b"/System").expect("the directory");
    assert_eq!(
        reader.darwin(&node).expect("reads").map(|d| d.bsd_flags),
        Some(HIDDEN)
    );

    // Read back and written again, the flag survives on APFS.
    let mut again = Reader::open(Cursor::new(apfs(source_of(image.clone())))).expect("opens");
    let node = again.lookup(b"/System").expect("the directory");
    assert_eq!(
        again.darwin(&node).expect("reads").map(|d| d.bsd_flags),
        Some(HIDDEN)
    );

    // Every other family refuses it, naming the loss.
    let refused = ext(source_of(image.clone())).expect_err("ext refuses");
    assert!(refused.to_string().contains("BSD flags"), "{refused}");
    let refused = btrfs(source_of(image.clone())).expect_err("btrfs refuses");
    assert!(refused.to_string().contains("BSD flags"), "{refused}");
    let all_but = AcceptedLoss::ALL.without(Property::BsdFlags);
    let refused = fat(source_of(image.clone()), all_but).expect_err("FAT refuses");
    assert!(refused.to_string().contains("bsd flags"), "{refused}");

    // A caller accepts the loss by saying so: through the family's own acceptance, or by
    // clearing the entry's Darwin part.
    fat(source_of(image.clone()), AcceptedLoss::ALL).expect("FAT accepts it when told to");
    let mut options = ferrosys::ext::FormatOptions::new([0x5a; 16], TIME, [0x33; 16]);
    options.accepted_loss = AcceptedLoss::NONE.and(Property::BsdFlags);
    let plan = ferrosys::ext::FormatPlan::new(source_of(image.clone()), 32 << 20, options)
        .expect("ext accepts it when told to");
    let lost = plan
        .fidelity()
        .count(ferrosys::Direction::Dropped, Property::BsdFlags);
    assert!(lost > 0, "and says so");
    let cleared: Vec<SourceEntry> = source_of(image)
        .into_entries()
        .into_iter()
        .map(|mut entry| {
            entry.darwin = None;
            entry
        })
        .collect();
    ext(cleared).expect("ext formats the tree without the flag");
}

#[cfg(feature = "tar")]
#[test]
fn an_archive_of_an_image_names_the_bsd_flags_it_does_not_carry() {
    // A tar header has no field for them, so the archive is written without them and its
    // report says so, as a writer of another family refuses or records the same loss.
    let mut reader = Reader::open(Cursor::new(apfs(hidden()))).expect("opens");
    let fidelity = ferrosys::ArchiveSink::new(Vec::new())
        .write_tree(&mut reader)
        .expect("the archive is written");
    assert_eq!(
        fidelity.count(ferrosys::Direction::Dropped, Property::BsdFlags),
        1
    );
}

#[cfg(all(feature = "dir", target_os = "linux"))]
#[test]
fn a_directory_written_from_an_image_refuses_bsd_flags_unless_told_to_leave_them_out() {
    // No Linux destination holds them: a faithful extraction stops at the entry, and one that
    // writes what the destination holds leaves them out and records each entry as dropped.
    let image = apfs(hidden());
    let root = std::env::temp_dir().join(format!("ferrosys-bsd-flags-{}", std::process::id()));
    let refused = root.join("refused");
    let kept = root.join("kept");
    for dir in [&refused, &kept] {
        std::fs::create_dir_all(dir).expect("a destination");
    }
    let mut reader = Reader::open(Cursor::new(image.clone())).expect("opens");
    let err = ferrosys::DirectorySink::new(&refused)
        .expect("the sink")
        .write_tree(&mut reader)
        .expect_err("refused");
    assert!(
        matches!(&err, ferrosys::HostError::FlagsNotHeld { path, flags: HIDDEN, .. } if path == b"/System"),
        "{err}"
    );
    let mut reader = Reader::open(Cursor::new(image)).expect("opens");
    let report = ferrosys::DirectorySink::new(&kept)
        .expect("the sink")
        .skip_unsupported()
        .skip_privileged()
        .write_tree(&mut reader)
        .expect("written");
    assert!(kept.join("System").is_dir());
    assert_eq!(
        report
            .fidelity
            .count(ferrosys::Direction::Dropped, Property::BsdFlags),
        1
    );
    std::fs::remove_dir_all(&root).expect("cleaned up");
}

#[test]
fn an_image_with_paths_added_and_removed_is_written_as_composed() {
    let mut base = tree().into_entries();
    base.extend(hidden());
    let image = apfs(base);

    let overlay = TreeBuilder::new().file("/etc/motd", "hello\n", Metadata::new(0o644, TIME));
    let composed = LayeredSource::new()
        .layer(source_of(image.clone()))
        .remove("/etc/hostname")
        .expect("held")
        .remove("/pipe")
        .expect("held")
        .layer(overlay);
    assert!(
        matches!(
            LayeredSource::new().layer(source_of(image)).remove("/etc/hostnmae"),
            Err(RemovalError::NotHeld { path, .. }) if path == b"/etc/hostnmae"
        ),
        "a misspelled removal"
    );

    let written = apfs(composed);
    let got = held_in(written.clone());
    assert!(!got.contains_key(b"/etc/hostname".as_slice()));
    assert!(!got.contains_key(b"/pipe".as_slice()));
    // The file kept its other name, and that name now holds it alone.
    let again = &got[b"/etc/again".as_slice()];
    assert_eq!(again.bytes.as_deref(), Some(b"ferrosys\n".as_slice()));
    assert_eq!(again.xattrs.len(), 1);
    assert!(!again.shared, "one name left");
    assert_eq!(
        got[b"/etc/motd".as_slice()].bytes.as_deref(),
        Some(b"hello\n".as_slice())
    );
    // What the image recorded beyond the rest travels with its entry through the steps.
    let mut reader = Reader::open(Cursor::new(written)).expect("opens");
    let node = reader.lookup(b"/System").expect("the directory");
    assert_eq!(
        reader.darwin(&node).expect("reads").map(|d| d.bsd_flags),
        Some(HIDDEN)
    );
}

/// A compression header of type 9, which holds the content raw after a marker byte.
fn inline_header(content: &[u8]) -> Vec<u8> {
    let mut header = b"fpmc".to_vec();
    header.extend_from_slice(&9u32.to_le_bytes());
    header.extend_from_slice(&(content.len() as u64).to_le_bytes());
    header.push(0xCC);
    header.extend_from_slice(content);
    header
}

/// A compression header of type 10, and its resource fork: one chunk's offset and the end's,
/// then the chunk, raw after a marker byte.
fn fork_form(content: &[u8]) -> CompressedFile {
    let mut header = b"fpmc".to_vec();
    header.extend_from_slice(&10u32.to_le_bytes());
    header.extend_from_slice(&(content.len() as u64).to_le_bytes());
    let mut fork = 8u32.to_le_bytes().to_vec();
    fork.extend_from_slice(&(8 + 1 + content.len() as u32).to_le_bytes());
    fork.push(0xCC);
    fork.extend_from_slice(content);
    CompressedFile::new(header, Some(fork.into()))
}

#[test]
fn a_compressed_file_passes_through_as_stored_and_reads_as_its_content() {
    let small = b"held after the header".to_vec();
    let medium = vec![b'm'; 400];
    let forked = vec![b'f'; 5000];
    let meta = Metadata::new(0o644, TIME);
    let file = |path: &str, content: &[u8], form: CompressedFile| {
        SourceEntry::new(path, EntryKind::File(content.to_vec().into()), meta)
            .with_darwin(Darwin::new(0).compressed(form))
    };
    let entries = vec![
        file(
            "/small",
            &small,
            CompressedFile::new(inline_header(&small), None),
        ),
        file(
            "/medium",
            &medium,
            CompressedFile::new(inline_header(&medium), None),
        ),
        file("/forked", &forked, fork_form(&forked)),
    ];
    let image = apfs(entries.clone());
    let mut reader = Reader::open(Cursor::new(image.clone())).expect("opens");
    assert!(reader.scan().anomalies().is_empty());
    for entry in &entries {
        let node = reader.lookup(&entry.path).expect("the file");
        let EntryKind::File(content) = &entry.kind else {
            unreachable!()
        };
        assert_eq!(
            reader.read_data(&node).expect("reads"),
            content.read().expect("held").as_ref()
        );
        // The stored form is the one given, whole, and the file says it is compressed.
        let darwin = reader.darwin(&node).expect("reads").expect("a Darwin part");
        assert_eq!(darwin.bsd_flags, Darwin::COMPRESSED);
        assert_eq!(
            &darwin.compressed,
            &entry.darwin.as_ref().unwrap().compressed
        );
        assert_eq!(node.value.uncompressed_size, content.len());
        assert!(node.stream.is_none(), "no data stream");
    }

    // The fork read in parts is the fork, and a file without one has nothing to read.
    for entry in &entries {
        let node = reader.lookup(&entry.path).expect("the file");
        let given = entry.darwin.as_ref().unwrap().compressed.as_ref().unwrap();
        let form = reader
            .compressed_form(&node)
            .expect("reads")
            .expect("a compressed file");
        assert_eq!(form.header, given.header);
        assert_eq!(form.fork_len, given.fork.as_ref().map(|f| f.len()));
        let mut parts = Vec::new();
        let mut window = [0u8; 700];
        loop {
            let got = reader
                .read_fork(&node, parts.len() as u64, &mut window)
                .expect("a part");
            if got == 0 {
                break;
            }
            parts.extend_from_slice(&window[..got]);
        }
        let held = given.fork.as_ref().map(|f| f.read().expect("held"));
        assert_eq!(parts, held.unwrap_or_default().as_ref());
    }

    // Read back and written again it is the same; written to ext it is its content, decoded,
    // since the compressed form is how the content is stored and not a property of it.
    let again = held_in(apfs(source_of(image.clone())));
    assert_eq!(again, held_in(image.clone()));
    let decoded = held_in(ext(source_of(image)).expect("ext formats it"));
    for (path, content) in [("/small", small), ("/medium", medium), ("/forked", forked)] {
        assert_eq!(
            decoded[path.as_bytes()].bytes.as_deref(),
            Some(content.as_slice())
        );
    }
}

/// The image's first volume or filesystem, read leniently as a source.
fn lenient_source_of(image: Vec<u8>) -> ImageSource {
    let options = ferrosys::OpenOptions::new().policy(ferrosys::ReadPolicy::Lenient);
    let reader = ferrosys::open_with(Cursor::new(image), &options).expect("the image opens");
    let synthesis = Synthesis::default();
    match reader {
        FsReader::Btrfs(r) => ImageSource::read(r, &synthesis),
        FsReader::Fat(r) => ImageSource::read(r, &synthesis),
        _ => unreachable!("a family this test damages"),
    }
    .expect("the tree reads as a source")
}

#[test]
fn a_source_read_past_a_deviation_names_the_entry_and_is_not_faithful() {
    // A short name in the root carries a byte above ASCII, and the volume names no code page
    // to read it in: the walk lists the root by going on past it.
    let meta = Metadata::new(0o644, TIME);
    let entries = vec![SourceEntry::new(
        "/ROOTA.TXT",
        EntryKind::File(b"one".to_vec().into()),
        meta,
    )];
    let mut image = fat(entries, AcceptedLoss::ALL).expect("FAT formats it");
    let at = image
        .windows(11)
        .position(|w| w == b"ROOTA   TXT")
        .expect("the entry");
    image[at + 4] = 0xc9;
    let source = lenient_source_of(image);
    assert_eq!(source.fidelity().read_past(), [b"/"]);
    assert!(!source.fidelity().is_faithful());
}

#[test]
fn content_a_reader_gives_only_past_a_deviation_is_no_file_a_format_writes() {
    // A file's data fails the checksum recorded for it. A lenient btrfs reader hands the bytes
    // out as they stand, and a format placing them would write them as the file's.
    let marker = b"content a format places only whole";
    let mut content = Vec::new();
    while content.len() < 16 << 10 {
        content.extend_from_slice(marker);
    }
    let meta = Metadata::new(0o644, TIME);
    let entries = vec![SourceEntry::new(
        "/data",
        EntryKind::File(content.clone().into()),
        meta,
    )];
    let mut image = btrfs(entries).expect("btrfs formats it");
    let at = image
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("the data");
    image[at] ^= 0x20;

    let source = lenient_source_of(image);
    assert!(
        source.fidelity().is_faithful(),
        "the walk went past nothing"
    );
    let err = ext(source).expect_err("the file's content does not read whole");
    assert!(
        err.to_string()
            .contains("by going on past a deviation from the format"),
        "{err}"
    );
}

/// The text of a manifest held in memory.
fn text_of(manifest: Manifest<Vec<u8>>) -> String {
    let text = manifest.finish().expect("a vector takes every write");
    String::from_utf8(text).expect("a manifest is text")
}

/// What `text`, a manifest's, differs in from `recorded`.
fn differences(recorded: &str, text: &str) -> ManifestDifferences {
    let mut check = ManifestCheck::new(recorded.as_bytes()).expect("a manifest");
    std::io::Write::write_all(&mut check, text.as_bytes()).expect("the recorded one reads");
    check.finish().expect("the recorded one reads")
}

/// The manifest of the tree an image holds, read through `options`, and what the read did not
/// hold of it.
fn manifest_of(
    image: Vec<u8>,
    options: &OpenOptions,
) -> Result<(String, FidelityReport), TreeError> {
    let reader = ferrosys::open_with(Cursor::new(image), options).expect("the image opens");
    let synthesis = Synthesis::default();
    let mut manifest = Manifest::new(Vec::new());
    let fidelity = match reader {
        FsReader::Apfs(mut r) => manifest.tree(&mut r, &synthesis),
        FsReader::Ext(mut r) => manifest.tree(&mut r, &synthesis),
        FsReader::Btrfs(mut r) => manifest.tree(&mut r, &synthesis),
        FsReader::Fat(mut r) => manifest.tree(&mut r, &synthesis),
        _ => unreachable!("a family this test records"),
    }?;
    Ok((text_of(manifest), fidelity))
}

/// The manifest a source of the tree an image holds records, as a format from it would.
fn manifest_of_source(image: Vec<u8>) -> String {
    let mut manifest = Manifest::new(Vec::new());
    manifest
        .source(source_of(image).entries())
        .expect("every file reads");
    text_of(manifest)
}

/// The line of `text` recording the entry at `path`.
fn line_of<'a>(text: &'a str, path: &str) -> &'a str {
    let key = format!(r#"{{"entry":{{"path":"{path}","#);
    text.lines()
        .find(|line| line.starts_with(&key))
        .unwrap_or_else(|| panic!("no line for {path} in\n{text}"))
}

/// The string `key` holds in a manifest's `line`.
fn string_in<'a>(line: &'a str, key: &str) -> &'a str {
    let open = format!(r#""{key}":""#);
    let at = line
        .find(&open)
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        + open.len();
    let len = line[at..].find('"').expect("the string ends");
    &line[at..at + len]
}

#[test]
fn a_tree_an_image_holds_whole_is_recorded_as_its_source_records_it() {
    let images = [
        ("APFS", apfs(tree())),
        ("ext", ext(tree()).expect("ext formats it")),
        ("btrfs", btrfs(tree()).expect("btrfs formats it")),
    ];
    for (family, image) in images {
        let (text, fidelity) =
            manifest_of(image.clone(), &OpenOptions::new()).expect("the tree reads");
        assert!(fidelity.is_faithful(), "{family}");
        // The lines a format would record of a source read from the image, and no field more,
        // in the order the walk reaches them where a source's are in path order.
        let source = manifest_of_source(image.clone());
        assert_eq!(differences(&source, &text), Default::default(), "{family}");
        // The root, a file's content, and the second name of one.
        assert!(
            line_of(&text, "/").contains(r#""type":"directory""#),
            "{family}"
        );
        let large = line_of(&text, "/etc/large");
        assert!(large.contains(r#""size":300000"#), "{family}: {large}");
        let names = [
            line_of(&text, "/etc/again"),
            line_of(&text, "/etc/hostname"),
        ];
        assert_eq!(
            names
                .iter()
                .filter(|line| line.contains(r#""link":"#))
                .count(),
            1,
            "{family}: {names:?}"
        );
        // Read again, it holds what it held.
        let (again, _) = manifest_of(image, &OpenOptions::new()).expect("the tree reads");
        assert!(differences(&text, &again).is_empty(), "{family}");
    }
}

#[test]
fn a_manifest_is_held_to_what_it_reads_and_writes_and_says_so_before_either() {
    fn held<T: FsTree>(tree: &mut T, digests: &[DigestAlgorithm]) {
        let synthesis = Synthesis::default();
        let manifest = || Manifest::new(Vec::new()).digests(digests.iter().copied());
        let declared = manifest()
            .declared_bytes(tree, &synthesis)
            .expect("the tree reads");
        // The lines, and each length one of them records of content that was read.
        let mut whole = manifest().budget(declared);
        whole.tree(tree, &synthesis).expect("the budget holds it");
        let text = text_of(whole);
        let lines: usize = text.lines().skip(1).map(|line| line.len() + 1).sum();
        let read: u64 = [r#""size":"#, r#""fork_size":"#]
            .iter()
            .flat_map(|key| text.match_indices(key))
            .map(|(at, key)| {
                let rest = &text[at + key.len()..];
                let end = rest.find(|c: char| !c.is_ascii_digit()).expect("more");
                rest[..end].parse::<u64>().expect("a length")
            })
            .sum();
        assert_eq!(declared, lines as u64 + read, "{text}");
        // A byte less is refused at the entry that passes it, and its line is not written.
        let mut short = manifest().budget(declared - 1);
        let refused = short.tree(tree, &synthesis).expect_err("past the budget");
        assert!(
            matches!(refused, TreeError::LimitExceeded { bound, .. } if bound == Bound::TotalBytes),
            "{refused}"
        );
        let short = text_of(short);
        assert!(text.starts_with(&short), "{short}");
        assert_eq!(short.lines().count() + 1, text.lines().count());
    }
    // A file kept in a fork beside its content has both read.
    let forked = vec![b'f'; 5000];
    let form = Darwin::new(0).compressed(fork_form(&forked));
    let file = SourceEntry::new(
        "/forked",
        EntryKind::File(forked.into()),
        Metadata::new(0o644, TIME),
    );
    let mut entries = tree().into_entries();
    entries.push(file.with_darwin(form));
    for image in [ext(tree()).expect("ext formats it"), apfs(entries)] {
        for digests in [&[][..], &[DigestAlgorithm::Md5, DigestAlgorithm::Sha1]] {
            match open(Cursor::new(&image[..])).expect("the image opens") {
                FsReader::Ext(mut r) => held(&mut r, digests),
                FsReader::Apfs(mut r) => held(&mut r, digests),
                _ => unreachable!("a family this test writes"),
            }
        }
    }
}

#[test]
fn a_manifest_of_a_family_recording_less_names_what_was_synthesized() {
    let meta = Metadata::new(0o755, TIME);
    let entries = vec![
        SourceEntry::new("/docs", EntryKind::Directory, meta),
        SourceEntry::new(
            "/docs/note.txt",
            EntryKind::File(b"a note\n".to_vec().into()),
            meta,
        ),
    ];
    let image = fat(entries, AcceptedLoss::ALL).expect("FAT formats it");
    let (text, fidelity) = manifest_of(image.clone(), &OpenOptions::new()).expect("the tree reads");
    assert!(!fidelity.is_faithful());
    let note = line_of(&text, "/docs/note.txt");
    let named = |line: &str| -> Vec<String> {
        let at = line
            .find(r#""synthesized":["#)
            .expect("a synthesized field")
            + 16;
        let end = at + line[at..].find(']').expect("the list ends");
        line[at..end]
            .split(',')
            .map(|key| key.trim_matches('"').to_string())
            .collect()
    };
    // In the words a property is typed in, and the same of each entry the format records the
    // same of.
    let keys = named(note);
    assert!(
        keys.contains(&Property::Ownership.key().to_string()),
        "{note}"
    );
    assert!(
        keys.contains(&Property::ChangeTime.key().to_string()),
        "{note}"
    );
    assert_eq!(named(line_of(&text, "/docs")), keys);
    // Without that field, each line is the one its source records.
    let without: String = text
        .lines()
        .map(|line| match line.find(r#","synthesized":["#) {
            Some(at) => {
                let end = at + line[at..].find(']').expect("the list ends") + 1;
                format!("{}{}\n", &line[..at], &line[end..])
            }
            None => format!("{line}\n"),
        })
        .collect();
    assert_eq!(without, manifest_of_source(image));
}

#[test]
fn a_changed_byte_of_one_file_is_that_files_line_alone() {
    let marker = b"one byte of this file is changed";
    let meta = Metadata::new(0o644, TIME);
    let entries = vec![
        SourceEntry::new("/changed", EntryKind::File(marker.to_vec().into()), meta),
        SourceEntry::new("/kept", EntryKind::File(b"as it was".to_vec().into()), meta),
    ];
    let image = ext(entries).expect("ext formats it");
    let (before, _) = manifest_of(image.clone(), &OpenOptions::new()).expect("the tree reads");
    let mut changed = image;
    let at = changed
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("the file's data");
    changed[at] ^= 0x20;
    let (after, _) = manifest_of(changed, &OpenOptions::new()).expect("the tree reads");
    let differences = differences(&before, &after);
    assert_eq!(differences.removed.len(), 1, "{differences:?}");
    assert_eq!(differences.added.len(), 1, "{differences:?}");
    for line in differences.removed.iter().chain(&differences.added) {
        assert!(
            line.starts_with(r#"{"entry":{"path":"/changed","#),
            "{line}"
        );
    }
}

#[test]
fn a_file_read_past_a_deviation_is_recorded_as_an_extraction_writes_it() {
    // A file's data fails the checksum recorded for it. A strict read refuses it, and a lenient
    // one hands its bytes out as they stand, as an extraction writes them.
    let marker = b"content a manifest records as read";
    let mut content = Vec::new();
    while content.len() < 16 << 10 {
        content.extend_from_slice(marker);
    }
    let meta = Metadata::new(0o644, TIME);
    let entries = vec![SourceEntry::new(
        "/data",
        EntryKind::File(content.clone().into()),
        meta,
    )];
    let mut image = btrfs(entries).expect("btrfs formats it");
    let at = image
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("the data");
    image[at] ^= 0x20;
    let mut stored = content;
    stored[0] ^= 0x20;

    manifest_of(image.clone(), &OpenOptions::new()).expect_err("a strict read refuses the file");
    let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
    let (text, fidelity) = manifest_of(image, &lenient).expect("a lenient read goes on");
    assert_eq!(fidelity.read_past(), [b"/data"]);
    assert!(!fidelity.is_faithful());
    let data = line_of(&text, "/data");
    assert!(data.ends_with(r#""read_past":true}}"#), "{data}");
    // The SHA-256 of the bytes as they stand, which a manifest of those bytes records.
    let mut held = Manifest::new(Vec::new());
    held.source(&[SourceEntry::new(
        "/data",
        EntryKind::File(stored.into()),
        meta,
    )])
    .expect("held in memory");
    let want = text_of(held);
    assert_eq!(
        string_in(data, "sha256"),
        string_in(line_of(&want, "/data"), "sha256")
    );
    // Nothing else of the line says anything but what the image holds.
    assert!(!line_of(&text, "/").contains("read_past"), "{text}");
}

#[test]
fn a_manifest_of_a_compressed_file_records_the_form_it_is_stored_in() {
    let forked = vec![b'f'; 5000];
    let meta = Metadata::new(0o644, TIME);
    let entries = vec![
        SourceEntry::new("/forked", EntryKind::File(forked.clone().into()), meta)
            .with_darwin(Darwin::new(0).compressed(fork_form(&forked))),
    ];
    let image = apfs(entries);
    let (text, fidelity) = manifest_of(image.clone(), &OpenOptions::new()).expect("the tree reads");
    assert!(fidelity.is_faithful());
    let line = line_of(&text, "/forked");
    assert!(line.contains(r#""fork_size":"#), "{line}");
    assert!(line.contains(r#""fork_sha256":"#), "{line}");
    assert_eq!(text, manifest_of_source(image));
}
