#![no_main]

//! Drive the APFS reader over arbitrary bytes. Opening a container, reading every volume it
//! lists, walking one, resolving a path, reading a file, listing and opening its snapshots, and
//! a whole-volume scan must never panic: every malformed input is a returned error, not a
//! crash.
//!
//! Both layers are driven. `Container` is the checkpoint, the object map and the volumes it
//! lists; `Reader` is one volume read as files through its own object map and tree, and an
//! input that gets past the first does not necessarily get past the second.
//!
//! Every volume is read under both policies at the start of the input. A lenient read is the
//! one the command line falls back to, and the only one that reaches a container whose block
//! zero is damaged or whose newer checkpoints were passed over; a strict one reaches the
//! refusals each rule makes. Each snapshot is opened through its own volume's reader. A file's
//! content is read under a cap, and everything a read bounds without one — attribute values,
//! link targets, the scan — is read again with none.

use std::io::Cursor;

use ferrosys::apfs::{CheckpointChoice, Container, OpenOptions, Reader, VolumeEntry};
use ferrosys::ReadPolicy;
use ferrosys_fuzz::{drive_unreached, one_tree, seals_in_apfs};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

/// How many bytes of one file the target reads before moving on. A file's declared length is a
/// number the image supplied and a hole reads back as zeros, so an inode claiming a terabyte
/// costs a terabyte of them — which is a bound the caller sets rather than a bug.
const READ_CAP: u64 = 1 << 16;

/// Whether `refused` is of a compressed file's chunk that does not decode to its share, and not
/// of the table that finds the chunk.
fn undecodable(refused: &str) -> bool {
    refused
        .split_once("compressed data: chunk ")
        .map(|(_, rest)| rest.trim_start_matches(|c: char| c.is_ascii_digit()))
        .is_some_and(|rest| rest.starts_with(": ") || rest.starts_with(" decodes to "))
}

/// Open `volume` of the container at the start of `data` under `common`.
fn reader_of<'d>(
    data: &'d [u8],
    common: &ferrosys::OpenOptions,
    volume: &VolumeEntry,
) -> Option<Reader<Cursor<&'d [u8]>>> {
    let container = Container::open_with(Cursor::new(data), common).ok()?;
    Reader::over(container, volume.clone()).ok()
}

/// Read everything a caller can ask of one volume, its file content under the cap `common`
/// carries.
fn drive(reader: &mut Reader<Cursor<&[u8]>>) {
    if let Ok(entries) = reader.walk() {
        let mut buf = [0u8; 512];
        for e in &entries {
            let _ = reader.read_data(&e.node);
            let _ = reader.xattrs(&e.node);
            let _ = reader.link_target(&e.node);
            for at in [0u64, 1, 4095, 65_535, 1 << 20, u64::MAX - 1] {
                let _ = reader.read_into(&e.node, at, &mut buf);
            }
        }
        for e in &entries {
            let _ = reader.lookup(&e.path);
        }
    }
    for path in [&b"/"[..], b"/../..", b"/a/b/c", b"//./", b"/\xff\xfe"] {
        let _ = reader.lookup(path);
    }
    let report = reader.scan();
    let _ = report.to_report().to_json();
    let _ = report.to_report().to_sarif(Some("fuzz.img"));
    let _ = report.to_report().to_table();
    if let Ok(mut unreached) = reader.unreached() {
        drive_unreached(&mut unreached);
    }
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    ferrosys_fuzz::mutate(data, size, max_size, seed, seals_in_apfs)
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
        // A scan reads a compressed file's chunk table and stops short of its content, which no
        // checksum covers: a chunk that does not decode is a read's to find.
        |refused| undecodable(&refused.to_string()),
    );

    let capped = ferrosys::Limits::new().max_file_bytes(READ_CAP);
    let lenient = ferrosys::OpenOptions::new()
        .limits(capped)
        .policy(ReadPolicy::Lenient);

    let Ok(container) = Container::open_with(Cursor::new(data), &lenient) else {
        return;
    };
    let _ = container.unreadable_volumes();
    let volumes = container.volumes().to_vec();
    for volume in &volumes {
        let _ = volume.refusal();
        for policy in [ReadPolicy::Lenient, ReadPolicy::Strict] {
            let common = lenient.clone().policy(policy);
            let Some(mut reader) = reader_of(data, &common, volume) else {
                continue;
            };
            drive(&mut reader);
            // Every snapshot the volume lists, read as a view through this volume's reader.
            if let Ok(snapshots) = reader.snapshots() {
                for snapshot in snapshots.iter().take(4) {
                    let Some(reader) = reader_of(data, &common, volume) else {
                        break;
                    };
                    if let Ok(mut past) = reader.at_snapshot(&snapshot.name) {
                        drive(&mut past);
                    }
                }
            }
        }
        // With no cap: what a read bounds by the image rather than by the caller.
        let uncapped = lenient.clone().limits(ferrosys::Limits::new());
        if let Some(mut reader) = reader_of(data, &uncapped, volume) {
            if let Ok(entries) = reader.walk() {
                for e in &entries {
                    let _ = reader.xattrs(&e.node);
                    let _ = reader.link_target(&e.node);
                }
            }
            let _ = reader.scan();
        }
    }

    // At the newest whole checkpoint, where the reads above were of an older one: the one read
    // through objects that do not verify.
    let newest = || Container::open_at(Cursor::new(data), &lenient, CheckpointChoice::Newest);
    if let Ok(container) = newest() {
        if container.not_loaded().is_some() {
            for volume in container.volumes().to_vec() {
                if let Ok(mut reader) = newest().and_then(|again| Reader::over(again, volume)) {
                    drive(&mut reader);
                }
            }
        }
    }

    // At each of the first few checkpoints the container keeps, by its transaction: a state
    // whose objects may be ones a later transaction wrote.
    if let Ok(container) = Container::open_with(Cursor::new(data), &lenient) {
        let kept = container.checkpoints().to_vec();
        for checkpoint in kept.iter().filter(|kept| !kept.mounted).take(4) {
            let chosen = CheckpointChoice::Transaction(checkpoint.xid);
            let at = || Container::open_at(Cursor::new(data), &lenient, chosen);
            let Ok(container) = at() else {
                continue;
            };
            for volume in container.volumes().to_vec() {
                if let Ok(mut reader) = at().and_then(|again| Reader::over(again, volume)) {
                    drive(&mut reader);
                }
            }
        }
    }

    // At a nonzero base, which every block address is read relative to.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new().common(lenient.base(512)),
    ) {
        let _ = reader.scan();
        let _ = reader.walk();
    }
});
