//! A filesystem a driver had mounted and did not put down, in every family that records one.
//!
//! Each format keeps the record somewhere of its own — a FAT volume in its boot sector or its
//! table, an exFAT volume in its flags, an ext filesystem in its superblock's state or its
//! journal's recovery flag — and every family says the same thing about it: one finding, at
//! the cosmetic severity, in the same words. The record is the format working rather than
//! failing, so a strict open goes ahead and a verdict drawn at the conformance line passes. An
//! ext filesystem read with its journal left as it is reports the same words at the
//! conformance line, since that read hands back less than a mount would, and so does a btrfs
//! holding a log tree.
//!
//! The fixtures are images a Linux kernel left behind rather than images with a bit set by
//! hand, because what a kernel actually records is the thing being tested. Each was formatted
//! by the pinned tool for its family, attached to a Linux 7.1 guest, mounted read-write and
//! written to, and the guest was then stopped without unmounting it. Stored without their zero
//! blocks, as [`util::unsparse`] reads them.
#![cfg(all(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]

mod util;

use std::io::Cursor;

use ferrosys::ext::ondisk::{STATE_CLEAN, STATE_ERRORS};
use ferrosys::fat::ondisk::VOLUME_DIRTY;
use ferrosys::{FindingReport, FsReader, FsTree, ReadPolicy, Severity, TreeError, open};

/// A 4 MiB ext4 at 1 KiB blocks with a journal. The driver wrote six files and a directory,
/// synchronized, then removed one file and wrote another, and the guest stopped.
const EXT4_JOURNAL: &[u8] = include_bytes!("fixtures/ext4-kernel-unclean-journal.sparse");

/// The same filesystem without a journal, written and synchronized, and the guest stopped.
const EXT4: &[u8] = include_bytes!("fixtures/ext4-kernel-unclean.sparse");

/// A 4 MiB ext4 at 1 KiB blocks without a journal, whose file `/seed` had the extent header
/// in its inode zeroed before the guest started. The driver mounted it, met the broken header
/// reading the file, recorded the error, and unmounted the filesystem cleanly.
const EXT4_ERRORS: &[u8] = include_bytes!("fixtures/ext4-kernel-errors.sparse");

/// A 2 MiB FAT12 volume, written and synchronized, and the guest stopped.
const FAT12: &[u8] = include_bytes!("fixtures/fat12-kernel-unclean.sparse");

/// A 16 MiB FAT16 volume, written and synchronized, and the guest stopped.
const FAT16: &[u8] = include_bytes!("fixtures/fat16-kernel-unclean.sparse");

/// A 40 MiB FAT32 volume at one sector a cluster, written and synchronized, and the guest
/// stopped.
const FAT32: &[u8] = include_bytes!("fixtures/fat32-kernel-unclean.sparse");

/// The same FAT32 volume's twin, written and then unmounted cleanly: the control.
const FAT32_UNMOUNTED: &[u8] = include_bytes!("fixtures/fat32-kernel-unmounted.sparse");

/// An 8 MiB exFAT volume, written and synchronized, and the guest stopped.
const EXFAT: &[u8] = include_bytes!("fixtures/exfat-kernel-unclean.sparse");

/// A 128 MiB btrfs at 4 KiB nodes with nine subvolumes. The driver wrote a file at the top and
/// synchronized the filesystem, then wrote a file in each subvolume and synchronized each alone,
/// which puts it in a log tree, and the guest stopped. Nine subvolumes with a log apiece make the
/// tree of logs two levels high.
const BTRFS: &[u8] = include_bytes!("fixtures/btrfs-kernel-unclean.sparse");

/// Open `image` strictly, walk its tree, and scan it, in the vocabulary every family shares.
///
/// The open is the default one, so a record of an unclean shutdown that a strict read refused
/// would fail here before anything is asserted.
fn strict_scan(image: &[u8]) -> FindingReport {
    fn walked<T: FsTree>(tree: &mut T) {
        tree.walk_tree::<TreeError, _>(|_, _| Ok(()))
            .expect("the tree walks under the strict policy");
    }
    match open(Cursor::new(image)).expect("a strict open") {
        FsReader::Ext(mut r) => {
            walked(&mut r);
            r.scan().to_report()
        }
        FsReader::Fat(mut r) => {
            walked(&mut r);
            r.scan().to_report()
        }
        FsReader::ExFat(mut r) => {
            walked(&mut r);
            r.scan().to_report()
        }
        other => panic!("{:?} claimed a fixture", other.family()),
    }
}

#[test]
fn every_family_says_a_filesystem_left_mounted_in_the_same_words() {
    let mut said: Vec<(&str, String)> = Vec::new();
    for (label, sparse) in [
        ("ext4 with a journal", EXT4_JOURNAL),
        ("ext4", EXT4),
        ("FAT12", FAT12),
        ("FAT16", FAT16),
        ("FAT32", FAT32),
        ("exFAT", EXFAT),
    ] {
        let report = strict_scan(&util::unsparse(sparse));
        let findings = report.findings();
        assert_eq!(findings.len(), 1, "{label}: {}", report.to_table());
        assert_eq!(findings[0].severity, Severity::Cosmetic, "{label}");
        assert!(
            !report.has_fatal(ReadPolicy::Strict),
            "{label}: a verdict at the conformance line fails it"
        );
        said.push((label, findings[0].detail.clone()));
    }
    let (first, words) = &said[0];
    for (label, detail) in &said {
        assert_eq!(detail, words, "{label} and {first} say it differently");
    }
    // What the record means, not which field held it.
    for field in ["state", "needs_recovery", "VolumeFlags", "entry", "0x"] {
        assert!(!words.contains(field), "the message names {field}: {words}");
    }
}

#[test]
fn a_journal_left_needing_recovery_is_one_unclean_shutdown_and_not_two() {
    // A kernel keeps a journaled filesystem's clean bit set while it is mounted, and records
    // the unclean shutdown as the journal's recovery flag instead. The reader replays the
    // journal, and the scan names the shutdown once.
    let image = util::unsparse(EXT4_JOURNAL);
    let FsReader::Ext(mut reader) = open(Cursor::new(&image)).expect("a strict open") else {
        panic!("the ext family claimed the image")
    };
    assert_eq!(reader.state_on_disk() & STATE_CLEAN, STATE_CLEAN);
    assert!(reader.needs_recovery());
    assert!(
        reader.journal_replay().is_some(),
        "the journal was replayed"
    );
    let report = reader.scan();
    assert_eq!(
        report.anomalies(),
        [ferrosys::ext::ReadError::NotCleanlyUnmounted.anomaly()]
    );

    // Without a journal there is nothing to replay, and the clean bit is what the kernel
    // clears.
    let image = util::unsparse(EXT4);
    let FsReader::Ext(reader) = open(Cursor::new(&image)).expect("a strict open") else {
        panic!("the ext family claimed the image")
    };
    assert_eq!(reader.state_on_disk() & STATE_CLEAN, 0);
    assert!(!reader.needs_recovery());
}

#[test]
fn a_journal_left_as_it_is_is_the_one_shutdown_and_at_the_conformance_line() {
    // Read with its journal unreplayed, the filesystem may be short of the writes its journal
    // holds. A strict open refuses it; a lenient one reports the one unclean shutdown in the
    // words every family uses for one, above cosmetic, as btrfs does for a log tree.
    use ferrosys::ext::{JournalRecovery, OpenOptions, ReadError, Reader};
    let image = util::unsparse(EXT4_JOURNAL);
    let as_on_disk = OpenOptions::new().recovery(JournalRecovery::AsOnDisk);
    let refused = Reader::open_with(Cursor::new(&image), &as_on_disk);
    assert!(
        matches!(refused, Err(ReadError::NeedsRecovery)),
        "{:?}",
        refused.err()
    );

    let mut reader =
        Reader::open_with(Cursor::new(&image), &as_on_disk.policy(ReadPolicy::Lenient))
            .expect("a lenient open");
    assert!(reader.needs_recovery());
    assert!(reader.journal_replay().is_none());
    // The homes this kernel left agree with one another, so the record of the shutdown is
    // all a scan finds.
    let report = reader.scan().to_report();
    let findings = report.findings();
    assert_eq!(findings.len(), 1, "{}", report.to_table());
    assert_eq!(findings[0].severity, Severity::Conformance);
    assert!(
        findings[0]
            .detail
            .starts_with(&ReadError::NotCleanlyUnmounted.to_string()),
        "{}",
        findings[0].detail
    );
    assert!(report.has_fatal(ReadPolicy::Strict));

    // The journal this kernel left rewrites blocks whose homes already hold the same bytes
    // (observed): it had written every copy home before the guest stopped, and recorded the
    // transactions as needing recovery all the same. So the two reads agree block for block
    // here, and the scan finds nothing more.
    let mut replayed = Reader::open(Cursor::new(&image)).expect("a strict open");
    assert!(replayed.journal_replay().expect("replayed").blocks > 0);
    let blocks = replayed.superblock().blocks_count;
    for b in 0..blocks {
        assert_eq!(
            replayed.read_block(b).unwrap(),
            reader.read_block(b).unwrap(),
            "block {b}"
        );
    }
}

/// A source that keeps the ranges read of it.
struct Watched<'a> {
    inner: Cursor<&'a [u8]>,
    ranges: &'a std::cell::RefCell<Vec<std::ops::Range<u64>>>,
}

impl std::io::Read for Watched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let from = self.inner.position();
        let got = self.inner.read(buf)?;
        self.ranges.borrow_mut().push(from..self.inner.position());
        Ok(got)
    }
}

impl std::io::Seek for Watched<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn an_ext_filesystem_is_detected_without_its_log_being_read() {
    // A log is as long as whoever formatted the filesystem made it, and what the image is does
    // not rest on it. An open that applies the log reads it, and detection reads none of it.
    use ferrosys::ext::{Profile, Reader};
    use ferrosys::{Filesystem, detect};
    const BLOCK: usize = 1024;
    let image = util::unsparse(EXT4_JOURNAL);
    let ranges = std::cell::RefCell::new(Vec::new());
    let over = || {
        ranges.borrow_mut().clear();
        Watched {
            inner: Cursor::new(&image[..]),
            ranges: &ranges,
        }
    };
    // The blocks of the log that open a transaction: the journal's magic, and a descriptor
    // block's type.
    let descriptors: Vec<u64> = (0..)
        .step_by(BLOCK)
        .zip(image.chunks(BLOCK))
        .filter(|(_, block)| block.starts_with(&[0xc0, 0x3b, 0x39, 0x98, 0, 0, 0, 1]))
        .map(|(at, _)| at)
        .collect();
    let reads_log = |ranges: &[std::ops::Range<u64>]| {
        ranges.iter().any(|r| {
            descriptors
                .iter()
                .any(|&at| r.start < at + BLOCK as u64 && at < r.end)
        })
    };

    let reader = Reader::open(over()).expect("a strict open");
    assert!(reader.journal_replay().expect("replayed").blocks > 0);
    assert!(
        reads_log(&ranges.borrow()),
        "an open that applies the log reads it"
    );

    let what = detect(over()).expect("an ext4");
    assert_eq!(what, Filesystem::Ext(Profile::Ext4));
    assert!(!reads_log(&ranges.borrow()), "{:?}", ranges.borrow());
}

#[test]
fn a_driver_that_found_errors_says_so_beside_the_fault_it_found() {
    let image = util::unsparse(EXT4_ERRORS);
    let FsReader::Ext(mut reader) = open(Cursor::new(&image)).expect("a strict open") else {
        panic!("the ext family claimed the image")
    };
    // Unmounted cleanly, with the error recorded.
    assert_eq!(reader.state_on_disk(), STATE_CLEAN | STATE_ERRORS);
    let report = reader.scan();
    let cosmetic: Vec<_> = report
        .anomalies()
        .iter()
        .filter(|a| a.severity == Severity::Cosmetic)
        .collect();
    assert_eq!(
        cosmetic,
        [&ferrosys::ext::ReadError::ErrorsDetected.anomaly()],
        "the record, and nothing about an unclean shutdown"
    );
    // The fault itself is still there, and reported at its own severity: the record says a
    // driver met one, and the rest of the scan says where.
    assert!(
        report
            .anomalies()
            .iter()
            .any(|a| a.severity == Severity::Structural && a.location.inode == Some(12)),
        "{:?}",
        report.anomalies()
    );
}

#[test]
fn a_fat_volume_left_mounted_by_linux_is_marked_in_its_boot_sector_and_not_its_table() {
    // The specification's record is the clean-shutdown bit of table entry 1. A Linux driver
    // leaves the table alone and sets the boot sector's reserved byte instead, so a reader
    // that looked only at the table would call these volumes clean.
    for (label, sparse) in [("FAT12", FAT12), ("FAT16", FAT16), ("FAT32", FAT32)] {
        let image = util::unsparse(sparse);
        let FsReader::Fat(reader) = open(Cursor::new(&image)).expect("a strict open") else {
            panic!("{label}: the FAT family claimed the image")
        };
        let volume = reader.boot_sector().tail.volume();
        assert_eq!(volume.reserved & VOLUME_DIRTY, VOLUME_DIRTY, "{label}");
        assert!(reader.volume_dirty(), "{label}");
        assert!(!reader.media_failure(), "{label}");
    }

    // The driver marks the primary boot sector and not its backup, so on FAT32 the two copies
    // differ in that bit and nothing else. The bit is a state, reported once above, rather than
    // a backup gone stale.
    let image = util::unsparse(FAT32);
    let backup = 6 * 512;
    let differ: Vec<usize> = (0..512)
        .filter(|&i| image[i] != image[backup + i])
        .collect();
    assert_eq!(
        differ,
        [64 + 1],
        "the copies differ only in the reserved byte"
    );
}

#[test]
fn a_volume_a_linux_driver_unmounted_cleanly_carries_no_record() {
    let image = util::unsparse(FAT32_UNMOUNTED);
    let report = strict_scan(&image);
    assert!(report.is_clean(), "{}", report.to_table());
    let FsReader::Fat(reader) = open(Cursor::new(&image)).expect("a strict open") else {
        panic!("the FAT family claimed the image")
    };
    assert_eq!(reader.boot_sector().tail.volume().reserved, 0);
    assert!(!reader.volume_dirty());
}

#[test]
fn a_btrfs_log_a_kernel_left_is_the_one_finding_and_its_superblock_copies_agree() {
    // The driver records a log in the first copy of the superblock and leaves the second as the
    // last transaction wrote it, so the two differ in the log's address and height, and the
    // pinned checker passes the image.
    use ferrosys::btrfs::{Mirror, OpenOptions, ReadError, Reader, ondisk::SuperBlock};
    let image = util::unsparse(BTRFS);
    let copy = |at: usize| SuperBlock::read_from(&image[at..at + 4096]).expect("a superblock");
    let (first, second) = (copy(64 << 10), copy(64 << 20));
    assert_eq!(first.generation, second.generation);
    assert_ne!(first.log_root, 0, "the first copy names the log");
    assert_eq!(first.log_root_level, 1);
    assert_eq!((second.log_root, second.log_root_level), (0, 0));

    // A strict read is refused for the log, which holds writes this reader does not hand back.
    let refused = Reader::open(Cursor::new(&image)).err();
    assert!(
        matches!(refused, Some(ReadError::LiveLogTree { log_root, .. }) if log_root == first.log_root),
        "{refused:?}"
    );

    let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
    let mut reader = Reader::open_with(Cursor::new(&image), &lenient).expect("a lenient open");
    let present = Mirror::Present {
        generation: first.generation,
    };
    assert_eq!(
        reader.volume().mirrors(),
        &[present, present, Mirror::OutsideDevice]
    );
    let report = reader.scan().to_report();
    let findings = report.findings();
    assert_eq!(findings.len(), 1, "{}", report.to_table());
    assert_eq!(findings[0].severity, Severity::Conformance);
    let words = ferrosys::ext::ReadError::NotCleanlyUnmounted.to_string();
    assert!(
        findings[0].detail.starts_with(&words),
        "{}",
        findings[0].detail
    );

    // What is read is the last transaction: the file it holds, and none the log does.
    let mut names = Vec::new();
    reader
        .walk_tree::<TreeError, _>(|_, entry| {
            names.push(String::from_utf8_lossy(&entry.path).into_owned());
            Ok(())
        })
        .expect("the tree walks");
    assert!(names.iter().any(|n| n.ends_with("committed")), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with("logged")), "{names:?}");
}
