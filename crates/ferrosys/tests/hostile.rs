//! The btrfs and APFS readers over damaged images, on every run of the suite.
//!
//! The contract is the one every reader here makes: opening an image and every read through
//! it answer with a value or an error, and a malformed byte is never a panic, a hang, or an
//! allocation the image alone decided the size of. A fuzzer holds that contract against
//! arbitrary inputs for as long as it is run. This holds it against a fixed set of inputs on
//! every commit, which is the part a gate can promise.
//!
//! Both formats checksum their metadata, so a byte changed in place is refused at the
//! checksum and reaches nothing behind it. Each sweep therefore damages a block two ways. One
//! leaves the checksum stale, which drives the refusal and the read through a second copy
//! where the format keeps one. The other seals the block again after the change, which is
//! the damage a reader has to parse: a count, an offset, a length or a type that its
//! checksum vouches for and its structure does not.
//!
//! The images are the fuzz corpus's seeds, so what the fuzzer starts from is what this
//! damages. Every case is deterministic, and nothing is drawn from a clock or a generator.
//! The positions are a fixed stride through the bytes of each sealed block that hold a
//! field, and every byte of the fields a block opens with, once for each kind of block: a
//! stride alone lands on a given header field of a given kind of block only by luck.
//!
//! Each case is bounded. A read hands out at most [`READ_CAP`] bytes of a file and a walk at
//! most [`WALK_CAP`] names, a case that runs past [`CASE_SECONDS`] stops the run and names
//! itself, and the sweep fails where the process's peak resident memory passes
//! [`PEAK_MEMORY`].
#![cfg(any(feature = "btrfs", feature = "apfs"))]

mod util;

use std::collections::HashSet;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrosys::{FsTree, Limits, ReadPolicy, Synthesis, TreeError};

/// The most bytes of one file a case reads. A file's declared length is a number the image
/// supplied and a hole reads back as zeros, so the bound on it is the caller's to set.
const READ_CAP: u64 = 1 << 16;

/// The most names one walk gathers.
const WALK_CAP: usize = 1 << 14;

/// How long one case may run before the sweep stops and names it. A case on these images
/// takes milliseconds; one that takes this long is a loop the image steered.
const CASE_SECONDS: u64 = 120;

/// Read the tree of what no path reaches, `tree`, as a caller can: every name of it, what is
/// there, and a few paths it may or may not hold.
fn drive_unreached<T: FsTree>(tree: &mut T) {
    let _ = tree.walk_tree::<TreeError, _>(|tree, entry| {
        let _ = tree.stat(&entry.node, &Synthesis::new());
        let _ = tree.read_bytes(&entry.node, 0, &mut [0u8; 512]);
        let _ = tree.link_target(&entry.node);
        Ok(())
    });
    for path in [&b"/"[..], b"/#2", b"/#256/..", b"/#256/a/b", b"/#257:256"] {
        let _ = tree.find(path);
    }
}

/// The most resident memory the process may have held at its peak by the end of a sweep.
/// The largest image here is 67 MiB and is held twice, so this is several times what a
/// sweep needs and far under what an allocation sized by an image's own field reaches.
const PEAK_MEMORY: u64 = 1 << 30;

/// About how many positions of one btrfs image are damaged each way. The stride through
/// an image's candidate positions is chosen to land on this many or a little over.
#[cfg(feature = "btrfs")]
const BTRFS_POSITIONS: usize = 400;

/// The same for one APFS image. Fewer, because a case here reads every volume under both
/// policies and each one's snapshots, and costs several times what a btrfs case does.
#[cfg(feature = "apfs")]
const APFS_POSITIONS: usize = 100;

/// The two ways a byte of a block's opening fields is changed: the high bit, which makes a
/// count or an offset enormous, and the low one, which moves it by one.
const HEAD_WAYS: [u8; 2] = [0x80, 0x01];

/// The three ways one byte is changed: every bit, the low one, and the high one. A length
/// field's high bit makes it enormous and its low bit moves it by one, which are different
/// faults to a parser.
const WAYS: [u8; 3] = [0xff, 0x01, 0x80];

/// The limits every case reads under.
fn limits() -> Limits {
    Limits::new()
        .max_file_bytes(READ_CAP)
        .max_walk_entries(WALK_CAP)
}

/// What both sweeps read, in the words a run from the published package is told it lacks.
const CORPUS: &str = "the fuzz corpus";

/// One seed of the fuzz corpus, by its path under `fuzz/seeds`.
fn seed(path: &str) -> Vec<u8> {
    let at = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds")
        .join(path);
    std::fs::read(&at).unwrap_or_else(|e| panic!("read the seed {}: {e}", at.display()))
}

/// Stops the run when one case outlasts [`CASE_SECONDS`], saying which.
///
/// A test that hangs fails nothing: the suite waits, and the run that was meant to report
/// the fault is the run that never ends. So each case announces itself here before it
/// starts, and a thread beside the sweep ends the process where the case in progress has not
/// changed for the whole allowance.
struct Watch {
    cases: Arc<AtomicU64>,
    current: Arc<Mutex<String>>,
    slowest: Duration,
}

impl Watch {
    fn start() -> Self {
        let cases = Arc::new(AtomicU64::new(0));
        let current = Arc::new(Mutex::new(String::new()));
        let (seen, named) = (Arc::clone(&cases), Arc::clone(&current));
        std::thread::spawn(move || {
            let mut last = (seen.load(Ordering::Relaxed), Instant::now());
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let now = seen.load(Ordering::Relaxed);
                if now != last.0 {
                    last = (now, Instant::now());
                } else if last.1.elapsed() > Duration::from_secs(CASE_SECONDS) {
                    let case = named.lock().map(|c| c.clone()).unwrap_or_default();
                    eprintln!("a case ran past {CASE_SECONDS} seconds: {case}");
                    std::process::abort();
                }
            }
        });
        Self {
            cases,
            current,
            slowest: Duration::ZERO,
        }
    }

    /// Run one case under the watch. `what` is only built where a case is being named, so
    /// describing a case costs nothing on the path every case takes.
    fn case(&mut self, what: impl FnOnce() -> String, run: impl FnOnce()) {
        if let Ok(mut current) = self.current.lock() {
            *current = what();
        }
        self.cases.fetch_add(1, Ordering::Relaxed);
        let began = Instant::now();
        run();
        self.slowest = self.slowest.max(began.elapsed());
    }

    fn count(&self) -> u64 {
        self.cases.load(Ordering::Relaxed)
    }
}

/// The most resident memory this process has held, in bytes, where the host says.
fn peak_memory() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// Hold the sweep to its memory bound, and to having run at all.
fn conclude(family: &str, watch: &Watch, least: u64) {
    assert!(
        watch.count() >= least,
        "the {family} sweep ran {} cases where at least {least} were laid out, so the seeds \
         do not hold the blocks it damages",
        watch.count()
    );
    if let Some(peak) = peak_memory() {
        assert!(
            peak <= PEAK_MEMORY,
            "the {family} sweep left the process having held {peak} bytes, over the \
             {PEAK_MEMORY} a sweep of these images is allowed"
        );
    }
    eprintln!(
        "{family}: {} cases, the slowest {:?}",
        watch.count(),
        watch.slowest
    );
}

/// The offsets within `block` worth changing: each byte that is set, and the three after
/// it. Both formats are little-endian, so the zero bytes just above a set one are the high
/// half of a small count, offset or length, and changing one of those is what makes the
/// number enormous. A zero byte farther from anything set is padding more often than a
/// field, and a sweep that spent its cases there would spend them on nothing.
fn field_bytes(block: &[u8]) -> impl Iterator<Item = usize> + '_ {
    (0..block.len()).filter(|&at| {
        block[at.saturating_sub(3)..=at]
            .iter()
            .any(|byte| *byte != 0)
    })
}

/// Every `step`th of `positions`, where `step` lands the selection on about `target` and is
/// odd, so it shares no factor with a structure's power-of-two layout and the selection
/// reaches every field offset.
fn stride<T: Copy>(positions: &[T], target: usize) -> Vec<T> {
    let step = (positions.len() / target).max(1) | 1;
    positions.iter().copied().step_by(step).collect()
}

#[cfg(feature = "btrfs")]
mod btrfs {
    use super::*;
    use ferrosys::OpenOptions;
    use ferrosys::btrfs::ondisk::{ChecksumType, MIRRORS, SUPER_INFO_SIZE};
    use ferrosys::btrfs::{Reader, Volume};

    /// Read everything a caller can ask of the filesystem at the start of `bytes`.
    fn drive(bytes: &[u8]) {
        // The lower layer alone, leniently: opening reads every superblock copy, the
        // bootstrap array and the chunk tree, and every tree is then walked block by block.
        if let Ok(mut volume) = Volume::open_with(
            Cursor::new(bytes),
            &OpenOptions::new()
                .policy(ReadPolicy::Lenient)
                .limits(limits()),
        ) {
            let _ = volume.mirrors();
            let _ = volume.chunk_map().len();
            if let Ok(roots) = volume.tree_roots() {
                for root in roots {
                    let _ = volume.tree(root).for_each_block(|_| true);
                    let _ = volume.tree(root).count_items();
                }
            }
        }

        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let options = OpenOptions::new().policy(policy).limits(limits());
            let Ok(mut reader) = Reader::open_with(Cursor::new(bytes), &options) else {
                continue;
            };
            let _ = reader.subvolumes().len();
            let _ = reader.default_subvolume();
            if let Ok(entries) = reader.walk() {
                let mut buf = [0u8; 512];
                for e in &entries {
                    let _ = reader.read_data(&e.node);
                    let _ = reader.xattrs(&e.node);
                    let _ = reader.verify_data(&e.node);
                    let _ = reader.link_target(&e.node);
                    for at in [0u64, 1, 4095, 1 << 20, u64::MAX - 1] {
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
            let _ = report.to_report().to_table();
            if let Ok(mut unreached) = reader.unreached() {
                drive_unreached(&mut unreached);
            }
        }

        // At a nonzero base, where every location the format defines is shifted.
        let shifted = OpenOptions::new()
            .base(512)
            .policy(ReadPolicy::Lenient)
            .limits(limits());
        if let Ok(mut reader) = Reader::open_with(Cursor::new(bytes), &shifted) {
            let _ = reader.scan();
            let _ = reader.walk();
        }
    }

    /// Every sealed object in `image`, as `(offset, length)`: the superblock copies the
    /// image is long enough to hold, and every block of a node's size whose checksum field
    /// is the one its bytes produce.
    fn sealed(image: &[u8], checksum: ChecksumType, node: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for mirror in MIRRORS {
            let Ok(at) = usize::try_from(mirror) else {
                continue;
            };
            if let Some(copy) = image.get(at..at + SUPER_INFO_SIZE)
                && checksum.holds(copy)
            {
                out.push((at, SUPER_INFO_SIZE));
            }
        }
        // A tree block sits at a multiple of the sector size, which is no larger than a
        // node's. Stepping by the smallest sector the format allows meets every one.
        let mut at = 0;
        while at + node <= image.len() {
            let block = &image[at..at + node];
            let a_copy = out
                .iter()
                .any(|&(copy, len)| at < copy + len && copy < at + node);
            if !a_copy && block.iter().any(|b| *b != 0) && checksum.holds(block) {
                out.push((at, node));
            }
            at += 4096;
        }
        out
    }

    /// How many bytes a tree block opens with that every byte of is damaged: the block's
    /// header, and the first entry after it.
    const HEAD: usize = 136;

    fn sweep(name: &str, watch: &mut Watch, kinds: &mut HashSet<Vec<u8>>) -> u64 {
        let pristine = seed(name);
        let (checksum, node) = {
            let volume = Volume::open(Cursor::new(pristine.as_slice()))
                .unwrap_or_else(|e| panic!("{name} does not open: {e}"));
            (volume.checksum_type(), volume.node_size() as usize)
        };
        let blocks = sealed(&pristine, checksum, node);
        assert!(
            blocks.len() >= 4,
            "{name} holds {} sealed blocks, so there is nothing here to damage",
            blocks.len()
        );
        watch.case(|| format!("{name}, as it is"), || drive(&pristine));

        // Every set byte of every sealed block, as (block, offset within it).
        let candidates: Vec<(usize, usize)> = blocks
            .iter()
            .enumerate()
            .flat_map(|(index, &(at, len))| {
                field_bytes(&pristine[at..at + len])
                    .map(move |offset| (index, offset))
                    .collect::<Vec<_>>()
            })
            .collect();
        let chosen = stride(&candidates, BTRFS_POSITIONS);

        let mut image = pristine.clone();
        for &(index, offset) in &chosen {
            let (at, len) = blocks[index];
            for way in WAYS {
                // Sealed again, so the change is one the checksum vouches for. A change
                // inside the checksum field itself is undone by the sealing, and the case
                // is then the image as it is, which costs a case and proves nothing false.
                image[at + offset] ^= way;
                checksum.seal(&mut image[at..at + len]);
                watch.case(
                    || format!("{name}: byte {offset} of the block at {at} ^ {way:#04x}, sealed"),
                    || drive(&image),
                );
                image[at..at + len].copy_from_slice(&pristine[at..at + len]);
            }
            // And once with the checksum left stale, which is the refusal and the read
            // through the block's other copy.
            image[at + offset] ^= 0xff;
            watch.case(
                || format!("{name}: byte {offset} of the block at {at} ^ 0xff, stale"),
                || drive(&image),
            );
            image[at + offset] = pristine[at + offset];
        }

        // The fields a block opens with, every byte, for the first block of each kind met
        // across the seeds. A kind is the tree a block belongs to and its level in it,
        // which the header holds at offsets 88 and 100: a leaf and an internal node of one
        // tree hold different entries, and a block of another tree holds other items.
        let mut heads = 0;
        for &(at, len) in &blocks {
            let block = &pristine[at..at + len];
            let kind = [&block[88..96], &block[100..101]].concat();
            if len == SUPER_INFO_SIZE || !kinds.insert(kind) {
                continue;
            }
            for offset in 0..HEAD {
                for way in HEAD_WAYS {
                    image[at + offset] ^= way;
                    checksum.seal(&mut image[at..at + len]);
                    watch.case(
                        || format!("{name}: head byte {offset} of the block at {at} ^ {way:#04x}"),
                        || drive(&image),
                    );
                    image[at..at + len].copy_from_slice(&pristine[at..at + len]);
                    heads += 1;
                }
            }
        }

        // Cut short: inside the first superblock, just past it, and inside and just past
        // each of the first sealed blocks.
        let mut cuts = vec![
            0,
            1,
            65_535,
            65_536,
            65_537,
            65_536 + SUPER_INFO_SIZE,
            1 << 20,
        ];
        for &(at, len) in blocks.iter().take(8) {
            cuts.extend([at, at + 7, at + len - 1, at + len]);
        }
        for cut in cuts {
            let cut = cut.min(pristine.len());
            watch.case(
                || format!("{name}, cut to {cut} bytes"),
                || drive(&pristine[..cut]),
            );
        }
        chosen.len() as u64 * 4 + heads
    }

    #[test]
    fn the_btrfs_reader_answers_every_damaged_image_with_a_value_or_an_error() {
        if !util::in_repository(CORPUS) {
            return;
        }
        let mut watch = Watch::start();
        let mut kinds = HashSet::new();
        let mut laid_out = 0;
        // The smallest filesystem, one with a tree of files, and one at the smallest node
        // size, where a block holds the fewest items and a tree has the most levels.
        for name in [
            "btrfs_reader/btrfs-min.img",
            "btrfs_reader/btrfs-populated.img",
            "btrfs_reader/btrfs-4k-node.img",
        ] {
            laid_out += sweep(name, &mut watch, &mut kinds);
        }
        assert!(
            kinds.len() >= 4,
            "the seeds hold {} kinds of tree block, so the header sweep reached little",
            kinds.len()
        );

        // Bytes that are no filesystem at all.
        for (what, bytes) in [
            ("zeros", vec![0x00u8; 1 << 17]),
            ("ones", vec![0xffu8; 1 << 17]),
            ("a ramp", (0..1u32 << 17).map(|k| (k % 251) as u8).collect()),
        ] {
            watch.case(|| what.to_string(), || drive(&bytes));
        }
        conclude("btrfs", &watch, laid_out);
    }
}

#[cfg(feature = "apfs")]
mod apfs {
    use super::*;
    use ferrosys::apfs::ondisk::{checksum, seal};
    use ferrosys::apfs::{Container, OpenOptions, Reader, VolumeEntry};

    /// Open `volume` of the container at the start of `bytes` under `common`.
    fn reader_of<'d>(
        bytes: &'d [u8],
        common: &ferrosys::OpenOptions,
        volume: &VolumeEntry,
    ) -> Option<Reader<Cursor<&'d [u8]>>> {
        let container = Container::open_with(Cursor::new(bytes), common).ok()?;
        Reader::over(container, volume.clone()).ok()
    }

    /// Read everything a caller can ask of one volume.
    fn drive_volume(reader: &mut Reader<Cursor<&[u8]>>) {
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
        let _ = report.to_report().to_table();
        if let Ok(mut unreached) = reader.unreached() {
            drive_unreached(&mut unreached);
        }
    }

    /// Read everything a caller can ask of the container at the start of `bytes`: every
    /// volume it lists under both policies, and each one's snapshots.
    fn drive(bytes: &[u8]) {
        let lenient = ferrosys::OpenOptions::new()
            .limits(limits())
            .policy(ReadPolicy::Lenient);
        if let Ok(container) = Container::open_with(Cursor::new(bytes), &lenient) {
            let _ = container.unreadable_volumes();
            let volumes = container.volumes().to_vec();
            for volume in &volumes {
                let _ = volume.refusal();
                for policy in [ReadPolicy::Lenient, ReadPolicy::Strict] {
                    let common = lenient.clone().policy(policy);
                    let Some(mut reader) = reader_of(bytes, &common, volume) else {
                        continue;
                    };
                    drive_volume(&mut reader);
                    if let Ok(snapshots) = reader.snapshots() {
                        for snapshot in snapshots.iter().take(4) {
                            let Some(reader) = reader_of(bytes, &common, volume) else {
                                break;
                            };
                            if let Ok(mut past) = reader.at_snapshot(&snapshot.name) {
                                drive_volume(&mut past);
                            }
                        }
                    }
                }
            }
        }
        // At a nonzero base, which every block address is read relative to.
        if let Ok(mut reader) = Reader::open_with(
            Cursor::new(bytes),
            &OpenOptions::new().common(lenient.base(512)),
        ) {
            let _ = reader.scan();
            let _ = reader.walk();
        }
    }

    /// Every sealed object in `image`, as its offset: each block that is not all zeros and
    /// whose first eight bytes are the checksum of the rest.
    fn sealed(image: &[u8], block: usize) -> Vec<usize> {
        (0..image.len() / block)
            .map(|index| index * block)
            .filter(|&at| {
                let object = &image[at..at + block];
                let stored = object
                    .first_chunk::<8>()
                    .map(|field| u64::from_le_bytes(*field));
                object.iter().any(|b| *b != 0) && stored == Some(checksum(object))
            })
            .collect()
    }

    /// How many bytes an object opens with that every byte of is damaged: the object
    /// header, and the fixed fields a tree node or a superblock follows it with.
    const HEAD: usize = 64;

    fn sweep(name: &str, watch: &mut Watch, kinds: &mut HashSet<Vec<u8>>) -> u64 {
        let pristine = seed(name);
        let block = Container::open(Cursor::new(pristine.as_slice()))
            .unwrap_or_else(|e| panic!("{name} does not open: {e}"))
            .block_size() as usize;
        let blocks = sealed(&pristine, block);
        assert!(
            blocks.len() >= 8,
            "{name} holds {} sealed objects, so there is nothing here to damage",
            blocks.len()
        );
        watch.case(|| format!("{name}, as it is"), || drive(&pristine));

        let candidates: Vec<(usize, usize)> = blocks
            .iter()
            .flat_map(|&at| {
                field_bytes(&pristine[at..at + block])
                    .map(move |offset| (at, offset))
                    .collect::<Vec<_>>()
            })
            .collect();
        let chosen = stride(&candidates, APFS_POSITIONS);

        let mut image = pristine.clone();
        for &(at, offset) in &chosen {
            for way in WAYS {
                image[at + offset] ^= way;
                seal(&mut image[at..at + block]);
                watch.case(
                    || format!("{name}: byte {offset} of the object at {at} ^ {way:#04x}, sealed"),
                    || drive(&image),
                );
                image[at..at + block].copy_from_slice(&pristine[at..at + block]);
            }
            image[at + offset] ^= 0xff;
            watch.case(
                || format!("{name}: byte {offset} of the object at {at} ^ 0xff, stale"),
                || drive(&image),
            );
            image[at + offset] = pristine[at + offset];
        }

        // The fields an object opens with, every byte, for the first object of each kind
        // met across the seeds. A kind is the type and subtype the object header holds at
        // offset 24, with a tree node's flags and level after them at offset 32: a
        // superblock, an object map, and a root, a leaf and an internal node of each tree
        // are different structures behind one header.
        let mut heads = 0;
        for &at in &blocks {
            if !kinds.insert(pristine[at + 24..at + 36].to_vec()) {
                continue;
            }
            for offset in 0..HEAD {
                for way in HEAD_WAYS {
                    image[at + offset] ^= way;
                    seal(&mut image[at..at + block]);
                    watch.case(
                        || format!("{name}: head byte {offset} of the object at {at} ^ {way:#04x}"),
                        || drive(&image),
                    );
                    image[at..at + block].copy_from_slice(&pristine[at..at + block]);
                    heads += 1;
                }
            }
        }

        // Cut short: inside block zero, at its end, and inside and at the end of each of
        // the first sealed objects.
        let mut cuts = vec![0, 1, 31, 32, 36, block - 1, block, block + 1];
        for &at in blocks.iter().take(12) {
            cuts.extend([at + 7, at + block - 1, at + block]);
        }
        for cut in cuts {
            let cut = cut.min(pristine.len());
            watch.case(
                || format!("{name}, cut to {cut} bytes"),
                || drive(&pristine[..cut]),
            );
        }
        chosen.len() as u64 * 4 + heads
    }

    #[test]
    fn the_apfs_reader_answers_every_damaged_image_with_a_value_or_an_error() {
        if !util::in_repository(CORPUS) {
            return;
        }
        let mut watch = Watch::start();
        let mut kinds = HashSet::new();
        let mut laid_out = 0;
        // A populated volume, one whose files are compressed, and a container whose tree
        // has split into more than one node.
        for name in [
            "apfs_reader/apfs-populated.img",
            "apfs_reader/apfs-compressed.img",
            "apfs_reader/apfs-split.img",
        ] {
            laid_out += sweep(name, &mut watch, &mut kinds);
        }
        assert!(
            kinds.len() >= 6,
            "the seeds hold {} kinds of object, so the header sweep reached little",
            kinds.len()
        );

        for (what, bytes) in [
            ("zeros", vec![0x00u8; 1 << 16]),
            ("ones", vec![0xffu8; 1 << 16]),
            ("a ramp", (0..1u32 << 16).map(|k| (k % 251) as u8).collect()),
        ] {
            watch.case(|| what.to_string(), || drive(&bytes));
        }
        conclude("APFS", &watch, laid_out);
    }
}
