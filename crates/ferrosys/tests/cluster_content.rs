//! What a read asks of the disk in the two families that keep files in clusters and directories in
//! no order: which sectors, how many reads, and what one bad sector or one bad entry costs.
#![cfg(all(feature = "fat", feature = "exfat"))]

use std::cell::RefCell;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::Range;
use std::rc::Rc;

use ferrosys::{Family, FsTree, Metadata, ReadPolicy, Timestamp, TreeBuilder};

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
    let meta = Metadata::new(0o644, TIME);
    volumes_of(|| TreeBuilder::new().file("/file", content.to_vec(), meta))
}

/// A volume of each family holding what `source` gives, in clusters of [`CLUSTER`] bytes.
fn volumes_of(source: impl Fn() -> TreeBuilder) -> [(Family, Vec<u8>); 2] {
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

/// A reader of `$image` for each family, strict or under `$policy`, bound to `$reader`, and what
/// it asks of the image bound to `$asked`, with `$body` run over the two.
macro_rules! with_reader {
    ($family:expr, $image:expr, |$reader:ident, $asked:ident| $body:block) => {
        with_reader!($family, $image, ReadPolicy::Strict, |$reader, $asked| $body)
    };
    ($family:expr, $image:expr, $policy:expr, |$reader:ident, $asked:ident| $body:block) => {{
        let $asked = Rc::new(RefCell::new(Asked::default()));
        let disk = Disk {
            image: Cursor::new($image),
            asked: Rc::clone(&$asked),
        };
        match $family {
            Family::Fat => {
                let options = ferrosys::fat::OpenOptions::new().policy($policy);
                let opened = ferrosys::fat::Reader::open_with(disk, &options);
                let mut $reader = opened.expect("a FAT volume");
                $body
            }
            _ => {
                let options = ferrosys::exfat::OpenOptions::new().policy($policy);
                let opened = ferrosys::exfat::Reader::open_with(disk, &options);
                let mut $reader = opened.expect("an exFAT volume");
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

/// How many files [`crowded`] puts in its directory, which take more than one cluster of it in
/// either family.
const CROWD: usize = 1200;

/// A volume of each family with `/D` holding [`CROWD`] files, named in the order they are held.
fn crowded() -> [(Family, Vec<u8>); 2] {
    volumes_of(|| {
        let dir = TreeBuilder::new().directory("/D", Metadata::new(0o755, TIME));
        (0..CROWD).fold(dir, |tree, i| {
            tree.file(named(i), Vec::new(), Metadata::new(0o644, TIME))
        })
    })
}

/// The path of the file at `i` in [`crowded`]'s directory.
fn named(i: usize) -> String {
    format!("/D/F{i:04}.DAT")
}

/// `image` with the name of the last file of [`crowded`]'s directory made one no file may have.
fn with_the_last_name_bad(family: Family, mut image: Vec<u8>) -> Vec<u8> {
    let name = format!("F{:04}", CROWD - 1);
    let held: Vec<u8> = match family {
        Family::Fat => name.into_bytes(),
        _ => name.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    };
    let found = image.windows(held.len()).position(|bytes| bytes == held);
    image[found.expect("the name is in the image")] = b'/';
    image
}

#[test]
fn looking_up_every_file_of_a_directory_reads_it_a_few_times() {
    for (family, image) in crowded() {
        with_reader!(family, image, |reader, asked| {
            asked.borrow_mut().reads.clear();
            for i in 0..CROWD {
                reader.lookup(named(i).as_bytes()).expect("found");
                // By the case the volume folds, which only the end of the directory settles.
                let folded = named(i).to_lowercase();
                reader.lookup(folded.as_bytes()).expect("found");
            }
            assert!(reader.lookup(b"/D/absent").is_err());
            let bytes: usize = asked.borrow().reads.iter().map(|&(_, len)| len).sum();
            // The root directory and /D, each read as far as a name and then whole.
            assert!(bytes <= 8 * 2 * CLUSTER as usize, "{family:?} read {bytes}");
        });
    }
}

#[test]
fn a_bad_entry_fails_the_lookups_that_read_as_far_as_it_and_no_other() {
    for (family, image) in crowded() {
        let image = with_the_last_name_bad(family, image);
        with_reader!(family, image.clone(), |reader, asked| {
            let _ = asked;
            for i in (0..CROWD - 1).step_by(9).chain((0..CROWD - 1).step_by(7)) {
                let found = reader.lookup(named(i).as_bytes());
                assert!(found.is_ok(), "{family:?}, {i}: {found:?}");
            }
            for _ in 0..3 {
                let refused = reader.lookup(b"/D/absent").expect_err("the entry is read");
                let detail = refused.to_string();
                assert!(!detail.contains("absent"), "{family:?}: {detail}");
            }
        });
        with_reader!(family, image, ReadPolicy::Lenient, |reader, asked| {
            let _ = asked;
            for i in (0..CROWD - 1).step_by(9).chain((0..CROWD - 1).step_by(7)) {
                assert!(
                    reader.lookup(named(i).as_bytes()).is_ok(),
                    "{family:?}, {i}"
                );
            }
            // Nothing those lookups rest on is at fault, so nothing is said of the entry.
            assert!(reader.passed_deviations().is_empty(), "{family:?}");
            assert!(reader.lookup(b"/D/absent").is_err());
            assert!(!reader.passed_deviations().is_empty(), "{family:?}");
        });
    }
}

#[test]
fn a_sector_of_a_directory_that_does_not_read_fails_the_lookups_that_come_to_it() {
    for (family, image) in crowded() {
        // The names begin a cluster of their own, and there are a few more than one holds.
        let at = |i: usize| match family {
            Family::Fat => 32 * i as u64,
            _ => 96 * i as u64,
        };
        let first = match family {
            Family::Fat => b"F0000   DAT".to_vec(),
            _ => "F0000.DAT"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        };
        let found = image.windows(first.len()).position(|bytes| bytes == first);
        let cluster = found.expect("the first name is in the image") as u64 / SECTOR * SECTOR;
        let holds = (0..CROWD).take_while(|&i| at(i) + 96 < CLUSTER).count() - 1;
        with_reader!(family, image, |reader, asked| {
            asked.borrow_mut().bad = cluster + CLUSTER..cluster + 2 * CLUSTER;
            for i in (0..holds).step_by(9).chain((0..holds).step_by(7)) {
                assert!(
                    reader.lookup(named(i).as_bytes()).is_ok(),
                    "{family:?}, {i}"
                );
            }
            for _ in 0..3 {
                let refused = reader.lookup(named(CROWD - 1).as_bytes());
                let refused = refused.expect_err("its cluster does not read");
                assert!(refused.to_string().contains("the medium failed"));
            }
        });
    }
}
