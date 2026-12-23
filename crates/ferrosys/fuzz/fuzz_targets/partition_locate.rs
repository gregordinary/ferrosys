#![no_main]

//! Drive the partition locator over arbitrary bytes. Every malformed input is a returned error,
//! never a panic, and every table it answers with is held to what the module documents of one:
//!
//! - every partition's region ends inside the region read, a clipped one included, or is empty;
//! - no two partitions of a table share a number, and [`Table::partition`] finds each by it;
//! - an anomaly's severity is its kind's, and each region it lists is inside the 64-bit range;
//! - a block named is the one a GPT or an MBR is read in, and every table read so keeps the rules
//!   above;
//! - bytes past the region named are never read, so naming the input's own length as the region
//!   in a longer source gives the same answer;
//! - the same bytes read as a region inside a larger source give the same table, every offset
//!   moved by where the region begins;
//! - detection answers with the same tables: [`DetectError::Partitioned`] where no family claims
//!   the region, and [`DetectError::Ambiguous`] carrying them where one does, less any GPT read
//!   with no MBR in sector 0, which gives way to a family.

use std::io::Cursor;

use ferrosys::partition::{self, AnomalyKind, LocateError, LogicalBlock, Scheme, Table};
use ferrosys::{DetectError, DetectOptions};
use libfuzzer_sys::fuzz_target;

/// Where the region begins in the second reading: past a 512-byte block and short of a 2048-byte
/// one, so no larger block divides it.
const SHIFT: u64 = 1536;

/// Hold one table to the rules every table keeps, in a region ending at `end`.
fn hold(table: &Table, end: u64) {
    let mut numbers: Vec<u32> = table.partitions.iter().map(|p| p.number).collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(
        numbers.len(),
        table.partitions.len(),
        "two partitions share a number"
    );
    for p in &table.partitions {
        assert!(
            p.len == 0 || p.offset.checked_add(p.len).is_some_and(|e| e <= end),
            "partition {} at {} for {} runs past the region's end at {end}",
            p.number,
            p.offset,
            p.len
        );
        assert_eq!(table.partition(p.number), Some(p));
    }
    for a in &table.anomalies {
        assert_eq!(a.severity, a.kind.severity());
        for p in &a.partitions {
            assert!(
                p.len == 0 || p.offset.checked_add(p.len).is_some(),
                "an anomaly's partition {} at {} for {} leaves the 64-bit range",
                p.number,
                p.offset,
                p.len
            );
        }
    }
}

/// The tables an answer holds.
fn tables(answer: &Result<Table, LocateError>) -> Vec<&Table> {
    match answer {
        Ok(table) => vec![table],
        Err(LocateError::Ambiguous { tables, .. }) => tables.iter().collect(),
        Err(_) => Vec::new(),
    }
}

/// `table` as read from a region at `base`, counted from the region's start: each offset less
/// `base`, and each anomaly's description left out, since it names bytes of the source.
fn relative(table: &Table, base: u64) -> Table {
    let mut table = table.clone();
    for p in &mut table.partitions {
        p.offset -= base;
    }
    for a in &mut table.anomalies {
        a.offset -= base;
        a.detail.clear();
        for p in &mut a.partitions {
            p.offset -= base;
        }
    }
    table
}

/// Whether `table` is a GPT read with no MBR in sector 0, which gives way to a family that claims
/// the region.
fn gives_way(table: &Table) -> bool {
    table
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SectorZero)
}

/// Whether every region of `answer` is counted without reaching the 64-bit range's end, which
/// a region moved further along could pass: a partition the table lists in full, inside the
/// region, and none the table leaves out for its range. A partition an anomaly lists is clipped
/// at `len` with no word of it, so one that ends there is counted out too.
fn inside(answer: &Result<Table, LocateError>, len: u64) -> bool {
    tables(answer).iter().all(|t| {
        t.anomalies.iter().all(|a| {
            !matches!(a.kind, AnomalyKind::PastEnd | AnomalyKind::OutOfRange)
                && a.partitions.iter().all(|p| p.offset + p.len < len)
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let len = data.len() as u64;
    let answer = partition::locate(Cursor::new(data));
    for table in tables(&answer) {
        hold(table, len);
    }
    if let Err(e) = &answer {
        let _ = e.to_string();
    }

    // A block named reads a GPT or an MBR in it alone; an Apple map keeps the block it records.
    for block in LogicalBlock::ALL {
        let options = DetectOptions::new().block_size(block);
        let named = partition::locate_with(Cursor::new(data), &options);
        for table in tables(&named) {
            hold(table, len);
            if table.scheme != Scheme::Apm {
                assert_eq!(
                    table.block_size,
                    block.bytes(),
                    "{} read in a block other than the one named",
                    table.scheme.as_str()
                );
            }
        }
    }

    // The region ends where it is named to, whatever follows it in the source.
    let mut longer = data.to_vec();
    longer.extend_from_slice(&[0x5A; 4096]);
    let options = DetectOptions::new().len(len);
    assert_eq!(
        partition::locate_with(Cursor::new(&longer), &options),
        answer,
        "the bytes past the region changed the answer"
    );

    // The same region further into a source is the same table.
    let mut placed = vec![0xA5; SHIFT as usize];
    placed.extend_from_slice(data);
    placed.extend_from_slice(&[0x5A; 4096]);
    let options = DetectOptions::new().base(SHIFT).len(len);
    let moved = partition::locate_with(Cursor::new(&placed), &options);
    for table in tables(&moved) {
        hold(table, SHIFT + len);
    }
    if inside(&answer, len) {
        match (&answer, &moved) {
            (Ok(here), Ok(there)) => assert_eq!(relative(there, SHIFT), relative(here, 0)),
            (
                Err(LocateError::Ambiguous { tables: here, .. }),
                Err(LocateError::Ambiguous { tables: there, .. }),
            ) => {
                let here: Vec<Table> = here.iter().map(|t| relative(t, 0)).collect();
                let there: Vec<Table> = there.iter().map(|t| relative(t, SHIFT)).collect();
                assert_eq!(there, here);
            }
            (Err(here), Err(there)) => assert_eq!(
                std::mem::discriminant(here),
                std::mem::discriminant(there),
                "{here} and, further along, {there}"
            ),
            (here, there) => panic!("{here:?} and, further along, {there:?}"),
        }
    }

    // Detection asks the same locator over the same region, after every family.
    let located = tables(&answer);
    let standing: Vec<&Table> = located.iter().copied().filter(|t| !gives_way(t)).collect();
    match ferrosys::detect_with(Cursor::new(data), &DetectOptions::new()) {
        Err(DetectError::Partitioned { table, .. }) => {
            assert_eq!(
                answer.as_ref(),
                Ok(&table),
                "detection's table is not locate's"
            );
        }
        Err(DetectError::Ambiguous {
            families, tables, ..
        }) => {
            let want: Vec<&Table> = if families.is_empty() {
                located
            } else {
                standing
            };
            assert_eq!(
                tables.iter().collect::<Vec<_>>(),
                want,
                "detection's tables"
            );
        }
        // A family claims the region alone: every table there gives way to it.
        Ok(_) => assert!(standing.is_empty(), "a family answered beside {answer:?}"),
        // Nothing claims the region, so no table reads in it.
        Err(DetectError::Unrecognized) => {
            assert!(
                located.is_empty(),
                "nothing claims a region {answer:?} holds"
            );
        }
        Err(_) => {}
    }
});
