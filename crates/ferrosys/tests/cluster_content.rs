//! What a read of a file asks of the disk in the two families that keep files in clusters: which
//! sectors, how many reads, and what one bad sector costs.
#![cfg(all(feature = "fat", feature = "exfat"))]

use std::cell::RefCell;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::Range;
use std::rc::Rc;

use ferrosys::{Family, FsTree, Metadata, Timestamp, TreeBuilder};

const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);
const SECTOR: u64 = 512;
/// The cluster every volume here has.
const CLUSTER: u64 = 32 << 10;

/// What a [`Disk`] was asked for, and which of its bytes do not read.
#[derive(Default)]
struct Asked {
    /// Each read, as where it began and how long it was.
    reads: Vec<(u64, usize)>,
    /// The bytes of the bad sectors.
    bad: Range<u64>,
}

/// An image that records each read, and fails one that asks for any of its bad sectors.
struct Disk {
    image: Cursor<Vec<u8>>,
    asked: Rc<RefCell<Asked>>,
}

impl Read for Disk {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.image.position();
        let mut asked = self.asked.borrow_mut();
        asked.reads.push((at, buf.len()));
        if at < asked.bad.end && at + buf.len() as u64 > asked.bad.start {
            return Err(std::io::Error::other("the medium failed"));
        }
        self.image.read(buf)
    }
}

impl Seek for Disk {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.image.seek(to)
    }
}

/// `len` bytes, each sector of which differs from the others.
fn content(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u64 / SECTOR).wrapping_mul(31) as u8 ^ (i % 251) as u8)
        .collect()
}

/// A volume of each family with `/file` holding `content` in clusters of [`CLUSTER`] bytes.
fn volumes(content: &[u8]) -> [(Family, Vec<u8>); 2] {
    let source = || TreeBuilder::new().file("/file", content.to_vec(), Metadata::new(0o644, TIME));
    let fat = {
        use ferrosys::fat::{ClusterSize, FormatOptions, PlanRequest, format};
        let plan = PlanRequest::new(0).cluster_size(ClusterSize::Sectors(64));
        let options = FormatOptions::new(0x1234_5678, TIME).plan(plan);
        format(
            source(),
            160 << 20,
            options.accepted_loss(ferrosys::AcceptedLoss::ALL),
        )
        .expect("a FAT volume")
    };
    let exfat = {
        use ferrosys::exfat::{ClusterSize, FormatOptions, PlanRequest, format};
        let plan = PlanRequest::new(0).cluster_size(ClusterSize::Bytes(CLUSTER as u32));
        let options = FormatOptions::new(0x1234_5678).plan(plan);
        let options = options.accepted_loss(ferrosys::AcceptedLoss::ALL);
        format(source(), 160 << 20, options).expect("an exFAT volume")
    };
    [
        (Family::Fat, fat.into_bytes()),
        (Family::ExFat, exfat.into_bytes()),
    ]
}

/// A strict reader of `$image` for each family, bound to `$reader`, and what it asks of the image
/// bound to `$asked`, with `$body` run over the two.
macro_rules! with_reader {
    ($family:expr, $image:expr, |$reader:ident, $asked:ident| $body:block) => {{
        let $asked = Rc::new(RefCell::new(Asked::default()));
        let disk = Disk {
            image: Cursor::new($image),
            asked: Rc::clone(&$asked),
        };
        match $family {
            Family::Fat => {
                let mut $reader = ferrosys::fat::Reader::open(disk).expect("a FAT volume");
                $body
            }
            _ => {
                let mut $reader = ferrosys::exfat::Reader::open(disk).expect("an exFAT volume");
                $body
            }
        }
    }};
}

/// Where in `image` the bytes of `/file` begin, which are laid end to end.
fn place(image: &[u8], content: &[u8]) -> u64 {
    let first = &content[..SECTOR as usize];
    let at = image
        .chunks(SECTOR as usize)
        .position(|sector| sector == first);
    at.expect("the content is in the image") as u64 * SECTOR
}

#[test]
fn a_bad_sector_fails_the_unit_it_is_in_and_no_other() {
    let held = content(1 << 20);
    for (family, image) in volumes(&held) {
        let bad = place(&image, &held) + 100 * SECTOR;
        with_reader!(family, image, |reader, asked| {
            let node = reader.find(b"/file").expect("found").node;
            asked.borrow_mut().bad = bad..bad + SECTOR;
            assert_eq!(reader.content_unit(), SECTOR);
            let mut buf = [0u8; SECTOR as usize];
            for at in (0..held.len() as u64).step_by(buf.len()) {
                let read = reader.read_bytes(&node, at, &mut buf);
                assert_eq!(read.is_err(), at == 100 * SECTOR, "{family:?} at {at}");
                if read.is_ok() {
                    assert_eq!(buf, held[at as usize..][..buf.len()], "{family:?} at {at}");
                }
            }
        });
    }
}

#[test]
fn a_file_read_a_sector_at_a_time_is_read_once() {
    let held = content(1 << 20);
    for (family, image) in volumes(&held) {
        with_reader!(family, image, |reader, asked| {
            let node = reader.find(b"/file").expect("found").node;
            asked.borrow_mut().reads.clear();
            let mut buf = [0u8; SECTOR as usize];
            for at in (0..held.len() as u64).step_by(buf.len()) {
                assert_eq!(reader.read_bytes(&node, at, &mut buf).expect("reads"), 512);
            }
            let bytes: usize = asked.borrow().reads.iter().map(|&(_, len)| len).sum();
            // The file, and the sectors of the table its chain is in.
            assert!(bytes <= held.len() + (64 << 10), "{family:?} read {bytes}");
        });
    }
}

#[test]
fn clusters_that_lie_together_are_read_together() {
    let held = content(3 << 20);
    for (family, image) in volumes(&held) {
        let start = place(&image, &held);
        with_reader!(family, image, |reader, asked| {
            let node = reader.find(b"/file").expect("found").node;
            asked.borrow_mut().reads.clear();
            let mut out = Vec::new();
            reader.read_data_to(&node, &mut out).expect("reads");
            assert!(out == held, "{family:?}");
            let asked = asked.borrow();
            let of_the_file = asked.reads.iter().filter(|&&(at, _)| at >= start);
            assert_eq!(of_the_file.count(), 3, "{family:?}: one a mebibyte");
        });
    }
}

#[test]
fn a_bad_sector_among_clusters_read_together_fails_its_own_cluster() {
    let held = content(3 << 20);
    // In the second of the mebibytes a stream reads at once, some way into it.
    let bad_at = (1 << 20) + 5 * CLUSTER + 3 * SECTOR;
    for (family, image) in volumes(&held) {
        let bad = place(&image, &held) + bad_at;
        with_reader!(family, image, |reader, asked| {
            let node = reader.find(b"/file").expect("found").node;
            asked.borrow_mut().bad = bad..bad + SECTOR;
            // What lies in front of the cluster is written before the failure is returned.
            let mut out = Vec::new();
            let refused = reader.read_data_to(&node, &mut out);
            assert!(refused.is_err(), "{family:?}");
            let front = (bad_at - 3 * SECTOR) as usize;
            assert!(out == held[..front], "{family:?}: {} bytes", out.len());
            // A read of the clusters on either side of the sector takes no notice of it.
            let mut buf = vec![0u8; held.len() - front - CLUSTER as usize];
            let read = reader.read_into(&node, (front as u64) + CLUSTER, &mut buf);
            assert_eq!(read.expect("reads"), buf.len(), "{family:?}");
            assert!(buf == held[held.len() - buf.len()..], "{family:?}");
        });
    }
}

#[test]
fn a_file_read_from_its_end_follows_its_chain_once() {
    let held = content(32 << 20);
    for (family, image) in volumes(&held) {
        let start = place(&image, &held);
        with_reader!(family, image, |reader, asked| {
            let node = reader.find(b"/file").expect("found").node;
            asked.borrow_mut().reads.clear();
            let mut buf = vec![0u8; CLUSTER as usize];
            for at in (0..held.len()).step_by(buf.len()).rev() {
                let read = reader.read_bytes(&node, at as u64, &mut buf);
                assert_eq!(read.expect("reads"), buf.len());
                assert!(buf == held[at..][..buf.len()], "{family:?} at {at}");
            }
            let asked = asked.borrow();
            let of_the_table = asked.reads.iter().filter(|&&(at, _)| at < start);
            // The chain of 1,024 clusters is in five sectors of the FAT table, or eight.
            assert!(of_the_table.count() <= 9, "{family:?}");
        });
    }
}

#[test]
fn counting_the_free_clusters_takes_a_few_long_reads_and_fails_where_one_sector_does() {
    for (family, image) in volumes(&content(9_000)) {
        // The last sector of the table a FAT counts, and of the bitmap an exFAT does, is found by
        // the reads themselves.
        let last;
        with_reader!(family, image.clone(), |reader, asked| {
            asked.borrow_mut().reads.clear();
            let usage = reader.usage().expect("counted");
            assert!(usage.free > 0 && usage.free < usage.total, "{family:?}");
            let reads = &asked.borrow().reads;
            assert!(reads.len() <= 4, "{family:?}: {} reads", reads.len());
            let end = reads.iter().map(|&(at, len)| at + len as u64).max();
            last = end.expect("a read") - 1;
        });
        with_reader!(family, image, |reader, asked| {
            asked.borrow_mut().bad = last..last + 1;
            let refused = reader.usage().expect_err("a sector of it does not read");
            assert!(
                refused.to_string().contains("the medium failed"),
                "{refused}"
            );
        });
    }
}

/// `image` with the entry of `/file` marked deleted, and nothing else changed.
fn with_file_deleted(family: Family, mut image: Vec<u8>) -> Vec<u8> {
    let mut slots = image.as_chunks_mut::<32>().0.iter_mut();
    match family {
        // The short entry, and any long-name slot before it is left without one.
        Family::Fat => {
            let entry = slots.find(|slot| slot.starts_with(b"FILE       "));
            entry.expect("the entry is in the image")[0] = 0xe5;
        }
        // The file, its stream, and its name: the in-use bit of each.
        _ => {
            let name = b"\xc1\x00f\x00i\x00l\x00e\x00";
            let at = slots.position(|slot| slot.starts_with(name));
            let at = at.expect("the entry is in the image") * 32;
            for slot in [at - 64, at - 32, at] {
                image[slot] &= 0x7f;
            }
        }
    }
    image
}

#[test]
fn a_bad_sector_fails_one_sector_of_a_deleted_file() {
    let held = content(256 << 10);
    for (family, image) in volumes(&held) {
        let bad = place(&image, &held) + 200 * SECTOR;
        with_reader!(family, with_file_deleted(family, image), |reader, asked| {
            let entries = reader.deleted(&reader.root()).expect("listed");
            assert_eq!(entries.len(), 1, "{family:?}");
            asked.borrow_mut().bad = bad..bad + SECTOR;
            let mut buf = [0u8; SECTOR as usize];
            for at in (0..held.len() as u64).step_by(buf.len()) {
                let read = reader.read_deleted_into(&entries[0], at, &mut buf);
                assert_eq!(read.is_err(), at == 200 * SECTOR, "{family:?} at {at}");
                if read.is_ok() {
                    assert_eq!(buf, held[at as usize..][..buf.len()], "{family:?} at {at}");
                }
            }
        });
    }
}
