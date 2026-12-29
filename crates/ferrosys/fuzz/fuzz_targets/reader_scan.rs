#![no_main]

//! Drive the reader over arbitrary bytes. Opening a filesystem, a strict walk, a
//! lenient whole-image scan, checksum verification, and writing a filesystem's
//! contents into an archive must never panic: every malformed input is a returned
//! error, not a crash.
//!
//! Two answers are also held to each other, since a reader that gives one image two
//! answers is wrong in one of them. A file read whole and the same file streamed a
//! window at a time read the same bytes where both read. And a read refused for the
//! image's own bytes is a read of an image the scan does not call clean.

use std::io::Cursor;

use ferrosys::ext::{JournalRecovery, OpenOptions, ReadPolicy, Reader};
use ferrosys::{ArchiveSink, FsTree, Limits, TreeError};
use ferrosys_fuzz::{one_tree, seals_in_ext};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

/// What one file may cost this target.
///
/// A regular file's length is a number the image declares, and the default limits trust it
/// so that a sparse file reads as the size it says it is. A fuzzer hands that number
/// arbitrary values, so the cap is set here: without it the target spends its budget
/// allocating rather than reaching the parsers past the allocation.
const READ_CAP: u64 = 64 * 1024;

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    ferrosys_fuzz::mutate(data, size, max_size, seed, seals_in_ext)
});

fuzz_target!(|data: &[u8]| {
    // Each part's answer held to the others'.
    one_tree(
        data,
        |source, options| {
            Ok(Reader::open_with(
                source,
                &OpenOptions::new().common(options),
            )?)
        },
        |reader| reader.scan().is_clean(),
        |_| false,
    );

    let limits = Limits::new().max_file_bytes(READ_CAP);

    // At the start of the source: open, then drive every read path.
    if let Ok(mut reader) = Reader::open_with(Cursor::new(data), &OpenOptions::new().limits(limits))
    {
        let _ = reader.verify_checksums();
        let clean = reader.scan().is_clean();
        let _ = reader.journal_superblock();
        // Every inode the walk reaches feeds the data, symlink, and xattr parsers, so a
        // crafted extent tree, symlink, or attribute block is exercised, not just the
        // directory walk. The inodes are collected first to end the walk's borrow.
        if let Ok(entries) = reader.walk() {
            for e in &entries {
                match reader.read_data(&e.inode) {
                    Ok(whole) => {
                        let mut streamed = Vec::new();
                        let read = reader.read_data_to(&e.inode, &mut streamed);
                        assert!(
                            read.is_ok() && streamed == whole,
                            "a file read whole and streamed differ: {read:?}"
                        );
                    }
                    Err(refused) => {
                        let malformed = matches!(
                            TreeError::from(refused.clone()),
                            TreeError::Malformed { .. }
                        );
                        assert!(
                            !(malformed && clean),
                            "a read refused for the image's bytes on an image the scan calls \
                             clean: {refused}"
                        );
                    }
                }
                let _ = reader.read_symlink(&e.inode);
                let _ = reader.xattrs(&e.inode);
            }
            // Reading from an offset the caller chose rather than from the start, which is
            // the path a windowed reader takes: the offset decides which block the map is
            // asked for, and every one of those numbers came out of the image.
            let mut buf = [0u8; 512];
            for e in &entries {
                for at in [0u64, 1, 4095, 1 << 20, u64::MAX - 1] {
                    let _ = reader.read_into(&e.inode, at, &mut buf);
                }
            }
            // Resolve every path the walk found, which drives the symlink expansion over
            // whatever link targets the image happens to contain — a cycle, a chain, or a
            // target that is itself a path into the same crafted tree.
            for e in &entries {
                let _ = reader.lookup(&e.path);
                let _ = reader.lookup_no_follow(&e.path);
            }
        }
        // Paths the image never had, so resolution is driven past what the walk found.
        for path in [&b"/"[..], b"/../..", b"/a/b/c", b"//./"] {
            let _ = reader.lookup(path);
        }
    }

    // The whole tree through the archive sink, which is the other thing that consumes an
    // untrusted reader: it walks, reads, and turns every name, mode, time, and link target
    // the image supplied into a header. Into memory, bounded by the cap above and by the
    // sink writing only what the reader hands it.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .limits(limits),
    ) {
        let mut archive = Vec::new();
        let _ = ArchiveSink::new(&mut archive).write_tree(&mut reader);
        // And the tree of what no path reaches, which judges every slot of every inode table and
        // follows each directory no other leads to.
        let mut archive = Vec::new();
        if let Ok(mut unreached) = reader.unreached() {
            let _ = ArchiveSink::new(&mut archive).write_tree(&mut unreached);
            for path in [&b"/"[..], b"/#12", b"/#12/..", b"/#12/a"] {
                let _ = unreached.find(path);
            }
        }
        // And the names in the blocks no inode leads to, which each inode's map is followed for.
        if let Ok(mut lost) = reader.lost_names() {
            for block in lost.search().unwrap_or_default() {
                lost.names(&block).expect("a block a search found gives its names");
            }
        }
    }

    // The blocks as the image holds them, with a journal that needs recovery left unreplayed.
    // The scan plans the replay it does not apply, and each inode is asked whether it is in use
    // before its record is read, as a read of an inode by its number does.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .recovery(JournalRecovery::AsOnDisk)
            .limits(limits),
    ) {
        let _ = reader.scan();
        let _ = reader.walk();
        for number in 0..64 {
            let _ = reader.inode_allocation(number);
            if let Ok(inode) = reader.inode(number) {
                let _ = reader.read_data(&inode);
                let _ = reader.xattrs(&inode);
            }
        }
    }

    // By the superblock copy in block group 1, whose place the first superblock's own fields
    // give, so an input that keeps the two in step reaches the choice between the first
    // descriptor table and the copy's, and the reads that follow a copy's descriptor.
    let field = |at: usize| {
        let bytes = data.get(1024 + at..1024 + at + 4)?;
        Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)))
    };
    if let (Some(first), Some(log @ 0..=6), Some(per_group)) = (field(20), field(24), field(32)) {
        let copy = (first + per_group) * (1024 << log);
        for policy in [ReadPolicy::Lenient, ReadPolicy::Strict] {
            let options = OpenOptions::new()
                .policy(policy)
                .limits(limits)
                .superblock(copy);
            let Ok(mut reader) = Reader::open_with(Cursor::new(data), &options) else {
                continue;
            };
            let _ = reader.scan();
            let _ = reader.verify_checksums();
            let _ = reader.walk();
            let _ = reader.unreached().map(|tree| tree.tops().len());
            let _ = reader.lost_names().map(|mut lost| lost.search());
            for number in 0..64 {
                let _ = reader.inode_allocation(number);
            }
        }
    }

    // At a nonzero base offset, exercising the base-relative accessors that read a
    // filesystem embedded inside a larger image.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new()
            .base(512)
            .policy(ReadPolicy::Lenient)
            .limits(limits),
    ) {
        let _ = reader.scan();
    }
});
