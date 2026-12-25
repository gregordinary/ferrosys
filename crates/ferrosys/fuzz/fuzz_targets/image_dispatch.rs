#![no_main]

//! Drive what a caller reaches before and beside a family's own reader, over arbitrary
//! bytes: the classification that decides which family is asked, the root's open, the
//! surface every family answers through, a sink draining it, and the one verb that writes
//! into an image it was handed. Each must return an error for a malformed input and never panic.
//!
//! The parts are also held to each other. An image classified as one family is opened by
//! that family's reader, and one a family is named for is refused or opened by that family
//! and no other. A change of identity that is refused leaves every byte of the image as it
//! was, and one that is carried out leaves an image that still opens and holds what was
//! asked for. A tree recorded in a manifest comes to at least what was counted before a line of
//! it was written, and a second read is held to the first.

use std::io::Cursor;

use ferrosys::ext::{rewrite_identity_at, IdentityChange, OpenOptions as ExtOptions, Reader};
use ferrosys::{
    detect_all, detect_with, open_as, open_with, survey, ArchiveSink, DetectOptions, Family,
    FsReader, FsTree, ImageSource, Limits, Manifest, ManifestCheck, OpenOptions, ReadPolicy,
    Source, Synthesis,
};
use libfuzzer_sys::fuzz_target;

/// What one file may cost this target, for the reason the family targets set one.
const READ_CAP: u64 = 64 * 1024;

/// The most names one walk gathers. A source holds a tree whole, so its walk is bounded by
/// what the fuzzer can afford to repeat.
const WALK_CAP: usize = 4096;

/// The most file content and attribute values one archive of a tree carries.
const ARCHIVE_BUDGET: u64 = 1 << 20;

/// What the shared surface answers of one tree, whichever family it is.
fn drain<T>(mut tree: T)
where
    T: FsTree + Send + 'static,
    T::Node: Send + 'static,
{
    let synthesis = Synthesis::default();
    let _ = survey(&mut tree, &synthesis);
    let _ = tree.usage();
    if let Ok(root) = tree.find(b"/") {
        for child in tree.list(&root.node).unwrap_or_default() {
            // A name the listing hands back is one a lookup takes, whatever the bytes of it.
            let mut path = b"/".to_vec();
            path.extend_from_slice(&child.name);
            let _ = tree.find(&path);
        }
    }
    // The tree written out as an archive, every file's content read whole, which a lenient
    // reader salvages where it cannot give it. A tree read past anything is not called
    // faithful.
    if let Ok(fidelity) = ArchiveSink::new(std::io::sink())
        .budget(ARCHIVE_BUDGET)
        .write_tree(&mut tree)
    {
        assert!(
            tree.passed_deviations().is_empty() || !fidelity.is_faithful(),
            "a tree read past a deviation is called faithful"
        );
    }
    let _ = tree.passed_deviations().findings().len();
    record(&mut tree, &synthesis);
    // The tree as a source, which is the path from an image into a formatter: every entry is
    // described, and every file's bytes are read through the source's own window.
    if let Ok(source) = ImageSource::read(tree, &synthesis) {
        let mut window = [0u8; 512];
        for entry in source.into_entries() {
            if let ferrosys::EntryKind::File(content) = &entry.kind {
                let n = content.len().min(window.len() as u64) as usize;
                let _ = content.read_at(0, &mut window[..n]);
            }
        }
    }
}

/// Record `tree` in a manifest, and hold what it comes to against what it was said to.
///
/// What a tree comes to is counted before a line of it is written, so a caller's budget refuses
/// one past it with nothing written: a manifest under that budget is written, and one under a
/// byte less is not. A tree a read goes on past more of as its content is read says so in its
/// lines, so there the first count is the least it comes to.
fn record<T: FsTree>(tree: &mut T, synthesis: &Synthesis) {
    let sink = || Manifest::new(std::io::sink());
    let Ok(least) = sink().declared_bytes(tree, synthesis) else {
        return;
    };
    let mut capped = Manifest::new(Vec::new()).budget(ARCHIVE_BUDGET);
    let recorded = capped.tree(tree, synthesis);
    let text = capped.finish().expect("a manifest held in memory writes");
    assert!(
        text.len() as u64 <= ARCHIVE_BUDGET + 256,
        "a manifest is past the budget it was given"
    );
    match recorded {
        Ok(fidelity) => {
            assert!(
                least <= ARCHIVE_BUDGET,
                "{least} bytes under a budget of less"
            );
            assert!(tree.passed_deviations().is_empty() || !fidelity.is_faithful());
            assert!(
                least == 0 || sink().budget(least - 1).tree(tree, synthesis).is_err(),
                "a tree comes to less than was counted"
            );
            // Read again it is the same tree. A lenient reader has met by then all that it
            // goes on past, so the two may differ in what they say of that alone.
            let check = ManifestCheck::new(&text[..]).expect("a manifest opens as one");
            let mut again = Manifest::new(check);
            let faithful = fidelity.read_past().is_empty();
            if again.tree(tree, synthesis).is_ok() && faithful {
                let differences = again.finish().and_then(ManifestCheck::finish);
                assert!(differences.expect("a check in memory reads").is_empty());
            }
        }
        // Stopped at the budget, or by a file that does not read.
        Err(_) => {}
    }
}

fn drain_any(reader: FsReader<Cursor<Vec<u8>>>) {
    match reader {
        FsReader::Ext(r) => drain(r),
        FsReader::Fat(r) => drain(r),
        FsReader::ExFat(r) => drain(r),
        FsReader::Btrfs(r) => drain(r),
        FsReader::Apfs(r) => drain(r),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::new()
        .max_file_bytes(READ_CAP)
        .max_walk_entries(WALK_CAP);
    let detect = DetectOptions::new();
    let claims = detect_all(Cursor::new(data), &detect).unwrap_or_default();
    let one = detect_with(Cursor::new(data), &detect);
    assert_eq!(
        one.as_ref().ok().copied(),
        (claims.len() == 1).then(|| claims[0]),
        "an image is classified where exactly one family claims it"
    );

    for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
        let options = OpenOptions::new().policy(policy).limits(limits);
        if let Ok(reader) = open_with(Cursor::new(data.to_vec()), &options) {
            assert_eq!(
                Some(reader.family()),
                one.as_ref().ok().map(|found| found.family()),
                "the reader that opened is the claiming family's"
            );
            drain_any(reader);
        }
    }
    // Named outright, which is what a caller does with an image two families claim.
    let options = OpenOptions::new()
        .policy(ReadPolicy::Lenient)
        .limits(limits);
    for family in [
        Family::Ext,
        Family::Fat,
        Family::ExFat,
        Family::Btrfs,
        Family::Apfs,
    ] {
        if let Ok(reader) = open_as(family, Cursor::new(data.to_vec()), &options) {
            assert_eq!(reader.family(), family);
        }
    }

    // The identity rewrite, which reads an image as untrusted as any and then writes to it.
    for set_checksum_seed in [false, true] {
        let mut change = IdentityChange::new();
        change.uuid = Some([0x5a; 16]);
        change.volume_name = Some(*b"rewritten-label\0");
        change.set_checksum_seed = set_checksum_seed;
        let mut image = data.to_vec();
        match rewrite_identity_at(&mut Cursor::new(&mut image[..]), &change, 0, None) {
            Err(_) => assert!(image == data, "a refused change wrote to the image"),
            Ok(_) => {
                assert_eq!(
                    image.len(),
                    data.len(),
                    "a change of identity moves no byte"
                );
                let lenient = ExtOptions::new().policy(ReadPolicy::Lenient);
                let reader = Reader::open_with(Cursor::new(&image), &lenient)
                    .unwrap_or_else(|e| panic!("the rewritten image does not open: {e}"));
                assert_eq!(reader.superblock().uuid, [0x5a; 16]);
            }
        }
    }
});
