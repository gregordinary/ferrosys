#![no_main]

//! Drive the FAT reader over arbitrary bytes. Opening a volume, a strict walk, a lenient
//! whole-volume scan, a walk of what was deleted, and the table mirror check must never panic:
//! every malformed input is a returned error, not a crash.

use std::io::{Cursor, Read, Seek};

use ferrosys::fat::{OpenOptions, Reader, ShortNameCharset, Storage};
use ferrosys::ReadPolicy;
use ferrosys_fuzz::one_tree;
use libfuzzer_sys::fuzz_target;

/// Everything a walk of the deleted entries hands out: each path it joins, and a window at
/// each end of what each entry's run gives.
fn deleted<R: Read + Seek>(reader: &mut Reader<R>) {
    let Ok(found) = reader.walk_deleted() else {
        return;
    };
    for at in 0..found.directories().len() {
        let _ = found.directory_path(at);
    }
    let mut window = [0u8; 512];
    for (at, walked) in found.entries().iter().enumerate() {
        let _ = found.path(at);
        if let Some(live) = walked.live {
            let _ = found.live_path(live);
        }
        let len = reader.deleted_length(&walked.entry);
        for from in [0, len.saturating_sub(1), len, u64::MAX - 1] {
            let _ = reader.read_deleted_into(&walked.entry, from, &mut window);
        }
    }
}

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

    // Strict, at the start of the source: the path a caller takes by default, where a
    // deviation stops the read rather than being collected.
    if let Ok(mut reader) = Reader::open(Cursor::new(data)) {
        let _ = reader.verify_tables();
        let _ = reader.info_sector();
        let _ = reader.volume_label();
        if let Ok(entries) = reader.walk() {
            let mut window = [0u8; 512];
            for e in &entries {
                let _ = reader.read_data(&e.node);
                // A window at an offset, which is how a sink streams a file: the read that
                // skips to the cluster holding the offset and resumes where the last one
                // stopped.
                for at in [0u64, 1, 511, 4096, 1 << 20, u64::MAX - 1] {
                    let _ = reader.read_into(&e.node, at, &mut window);
                }
                // The chain walker directly, so a crafted table is followed by the code that
                // bounds it rather than only by the code that reads through it.
                if let Storage::Chain(start) = e.node.storage {
                    let _ = reader.chain(start);
                }
            }
            for e in &entries {
                let _ = reader.lookup(&e.path);
            }
        }
        // Paths the volume never had, so resolution is driven past what the walk found.
        for path in [&b"/"[..], b"/../..", b"/a/b/c", b"//./", b"/\xff\xfe"] {
            let _ = reader.lookup(path);
        }
        deleted(&mut reader);
    }

    // Lenient: the scan, which follows every chain and every directory entry and collects
    // rather than stopping — so it reaches structures a strict read refuses before touching.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    ) {
        let report = reader.scan();
        // The projections too: a finding's coordinates and byte offset are arithmetic over
        // numbers the image supplied.
        let _ = report.to_report().to_json();
        let _ = report.to_report().to_sarif(Some("fuzz.img"));
        let _ = report.to_report().to_table();
        deleted(&mut reader);
    }

    // With a code page named, which is the branch that turns a short name's bytes into
    // characters, and at a nonzero base offset, which exercises the base-relative accessors
    // that read a volume embedded inside a larger image.
    if let Ok(mut reader) = Reader::open_with(
        Cursor::new(data),
        &OpenOptions::new()
            .base(512)
            .policy(ReadPolicy::Lenient)
            .charset(ShortNameCharset::Cp437),
    ) {
        let _ = reader.scan();
        let _ = reader.walk();
        deleted(&mut reader);
    }
});
