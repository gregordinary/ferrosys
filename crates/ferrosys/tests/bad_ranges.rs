//! What a reader says of the bytes it was told are not the medium's own, held to where the
//! image holds each byte of each file.
//!
//! The filesystems written here hold files whose every sixteen bytes say which file they are of
//! and where in it, so the image itself is the account the reader's is compared with. Those a
//! kernel wrote are asked by damage instead: the bytes a reader calls bad for a listed sector
//! are the bytes of each file that change when the sector does.
#![cfg(all(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]

mod util;

use std::collections::BTreeMap;
use std::io::Cursor;
use std::ops::Range;

use ferrosys::{
    BadRanges, ContentRead, FsReader, FsTree, Metadata, NodeKind, OpenOptions, RangesMet,
    ReadPolicy, Timestamp, TreeBuilder, TreeError, open_with, write_content,
};

const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);

/// What every sixteen bytes of a file begin with.
const MARK: &[u8; 4] = b"\xb7\xadR\xe5";
const CELL: usize = 16;

/// The parts of files, by path: each a first byte and a length, in order, no two touching.
type Parts = BTreeMap<String, Vec<(u64, u64)>>;

/// The content of file `number`, `len` bytes long. A cell is the mark, the file and the place,
/// the last two counted from one and ending in their low byte, which is then never zero: a cell
/// cut short and followed by zeros is no cell.
fn marked(number: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + CELL);
    while out.len() < len {
        let at = out.len() as u64;
        out.extend_from_slice(MARK);
        out.extend_from_slice(&(number + 1).to_be_bytes());
        out.extend_from_slice(&(at + 1).to_be_bytes());
    }
    out.truncate(len);
    out
}

/// The files of a tree, by path.
#[derive(Default)]
struct Files(Vec<(String, Vec<u8>)>);

impl Files {
    /// Files of `sizes`, some of them in a directory.
    fn of(sizes: &[usize]) -> Self {
        Self(
            sizes
                .iter()
                .enumerate()
                .map(|(n, &len)| {
                    let dir = if n % 2 == 0 { "" } else { "/DIR" };
                    (format!("{dir}/FILE{n}.BIN"), marked(n as u32, len))
                })
                .collect(),
        )
    }

    fn tree(&self) -> TreeBuilder {
        let mut tree = TreeBuilder::new().directory("/DIR", Metadata::new(0o755, TIME));
        for (path, bytes) in &self.0 {
            tree = tree.file(path.as_str(), bytes.clone(), Metadata::new(0o644, TIME));
        }
        tree
    }

    /// Where `image` holds each sixteen bytes of these files: the byte of the image, the file,
    /// the byte of the file, and how many of them are the file's.
    fn cells(&self, image: &[u8]) -> Vec<(u64, usize, u64, u64)> {
        let mut out = Vec::new();
        for (n, block) in image.chunks(512).enumerate() {
            if block == &[0; 512][..block.len()] {
                continue;
            }
            for (c, cell) in block.as_chunks::<CELL>().0.iter().enumerate() {
                let file = u32::from_be_bytes(cell[4..8].try_into().expect("four"));
                let place = u64::from_be_bytes(cell[8..].try_into().expect("eight"));
                if &cell[..4] != MARK || file == 0 || place == 0 {
                    continue;
                }
                let (file, place) = (file as usize - 1, place - 1);
                let len = self.0[file].1.len() as u64;
                let at = (n * 512 + c * CELL) as u64;
                out.push((at, file, place, CELL as u64));
                // What a file ends with short of a cell follows its last whole one, in the
                // same sector.
                let rest = len - (place + CELL as u64);
                if (1..CELL as u64).contains(&rest) {
                    assert_ne!((at + CELL as u64) % 512, 0, "a file's end begins no sector");
                    out.push((at + CELL as u64, file, place + CELL as u64, rest));
                }
            }
        }
        out
    }
}

/// `ranges` of the image, as a list under one word.
fn listed(ranges: &[(u64, u64)]) -> BadRanges {
    let list: String = ranges
        .iter()
        .map(|(at, len)| format!("{at} {len} failed\n"))
        .collect();
    BadRanges::parse(list.as_bytes()).expect("a list")
}

/// The ranges `met` holds, as plain values, each of them given under the one word.
fn plain(met: &RangesMet) -> Vec<(u64, u64)> {
    assert!(!met.has_more());
    met.iter()
        .map(|range| {
            assert_eq!(&*range.why, "failed");
            (range.offset, range.length)
        })
        .collect()
}

macro_rules! as_tree {
    ($reader:expr, $tree:ident => $body:expr) => {
        match $reader {
            FsReader::Ext(mut $tree) => $body,
            FsReader::Fat(mut $tree) => $body,
            FsReader::ExFat(mut $tree) => $body,
            FsReader::Btrfs(mut $tree) => $body,
            FsReader::Apfs(mut $tree) => $body,
            _ => panic!("no compiled-in family claimed the image"),
        }
    };
}

/// Each file of a tree, in its path's order, with what reading it gave.
type Read = Vec<(String, Result<(Vec<u8>, ContentRead), TreeError>)>;

/// Read every file of `tree`, and say which listed bytes of the image the reads took.
fn every_file<T: FsTree>(tree: &mut T) -> (Read, Vec<(u64, u64)>) {
    let mut out = Read::new();
    tree.walk_tree::<TreeError, _>(|tree, entry| {
        if let NodeKind::File { size } = entry.kind {
            let mut bytes = Vec::new();
            let read = write_content(tree, &entry.node, size, &mut bytes);
            let path = String::from_utf8_lossy(&entry.path).into_owned();
            out.push((path, read.map(|read| (bytes, read))));
        }
        Ok(())
    })
    .expect("the tree walks");
    out.sort_by(|a, b| a.0.cmp(&b.0));
    (out, plain(tree.passed_deviations().bad_bytes()))
}

fn read(image: &[u8], options: &OpenOptions) -> (Read, Vec<(u64, u64)>) {
    let reader = open_with(Cursor::new(image), options).expect("the image opens");
    as_tree!(reader, tree => every_file(&mut tree))
}

fn lenient(bad: BadRanges) -> OpenOptions {
    OpenOptions::new()
        .policy(ReadPolicy::Lenient)
        .bad_ranges(bad)
}

/// The parts of each file a lenient read of `image` over `ranges` says are bad.
fn said(image: &[u8], ranges: &[(u64, u64)]) -> Parts {
    parts(read(image, &lenient(listed(ranges))).0)
}

fn parts(read: Read) -> Parts {
    read.into_iter()
        .filter_map(|(path, read)| {
            let met = plain(&read.expect("a lenient read").1.bad_ranges);
            (!met.is_empty()).then_some((path, met))
        })
        .collect()
}

/// `parts`, each a first byte and a length, joined where they touch or overlap.
fn joined(mut parts: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    parts.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (at, len) in parts {
        match out.last_mut() {
            Some(last) if at <= last.0 + last.1 => last.1 = last.1.max(at + len - last.0),
            _ => out.push((at, len)),
        }
    }
    out
}

/// Hold what a reader says of `image` to where it holds `files`, for sectors listed one at a
/// time, for ranges that begin and end anywhere, for every byte of content and for every other.
///
/// A reader asks the list of what it finds a file by as well, so a list that takes in more than
/// content puts more in doubt, which `bad_records.rs` holds to what
/// rests on each record, and here it is asked to say no less.
fn hold(what: &str, files: &Files, image: &[u8]) {
    let cells = files.cells(image);
    let held: u64 = cells.iter().map(|&(_, _, _, len)| len).sum();
    let given: u64 = files.0.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    assert_eq!(held, given, "{what}: the image holds each byte once");

    // The parts of the files within a range, and the bytes of the image that are.
    let truth = |ranges: &[(u64, u64)]| {
        let (mut parts, mut bytes) = (BTreeMap::<String, Vec<_>>::new(), Vec::new());
        for &(start, length) in ranges {
            for &(at, file, place, len) in &cells {
                let (lo, hi) = (start.max(at), (start + length).min(at + len));
                if lo < hi {
                    let part = (place + (lo - at), hi - lo);
                    parts.entry(files.0[file].0.clone()).or_default().push(part);
                    bytes.push((lo, hi - lo));
                }
            }
        }
        let parts: Parts = parts.into_iter().map(|(p, v)| (p, joined(v))).collect();
        (parts, joined(bytes))
    };

    let mut sectors: Vec<u64> = cells.iter().map(|&(at, ..)| at / 512 * 512).collect();
    sectors.dedup();
    let mut lists: Vec<Vec<(u64, u64)>> = sectors
        .iter()
        .step_by(sectors.len().div_ceil(24))
        .map(|&at| vec![(at, 512)])
        .collect();
    // The last bytes of each file, and what is stored after them.
    for (n, (_, bytes)) in files.0.iter().enumerate() {
        let last = cells
            .iter()
            .find(|&&(_, file, at, len)| file == n && at + len == bytes.len() as u64);
        let &(at, _, _, len) = last.expect("a file's end");
        lists.push(vec![(at + len - 1, 1)]);
        lists.push(vec![(at + len, 512 - (at + len) % 512)]);
        lists.push(vec![(at.saturating_sub(700), 1401)]);
    }
    let content = joined(cells.iter().map(|&(at, _, _, len)| (at, len)).collect());
    let mut others = Vec::new();
    let mut from = 0;
    for &(at, len) in &content {
        others.push((from, at - from));
        from = at + len;
    }
    others.push((from, image.len() as u64 - from));
    lists.push(vec![(0, u64::MAX)]);
    lists.push(content.clone());
    let before = lists.len();
    // Every range at once, which is as many places as one list has here.
    lists.push(lists[..before - 2].concat());

    for list in &lists {
        let (want, bytes) = truth(list);
        // Whether the list is of content alone.
        let content_alone = bytes == joined(list.clone());
        let more = !content_alone;
        let (got, met) = read(image, &lenient(listed(list)));
        assert_eq!(got.len(), files.0.len(), "{what}");
        for ((path, got), (wanted, held)) in got.iter().zip(by_path(files)) {
            assert_eq!(path, wanted, "{what}");
            let (got, read) = got.as_ref().expect("a lenient read");
            assert!(got == held, "{what}: {path}: the image's own bytes");
            if !more {
                assert_eq!(read.read_past, want.contains_key(path), "{what}: {path}");
            }
        }
        if more {
            let got = parts(got);
            for (path, want) in &want {
                let got = got.get(path).cloned().unwrap_or_default();
                let both = joined([got.clone(), want.clone()].concat());
                assert_eq!(
                    both,
                    got,
                    "{what}: {path}: {:?}",
                    &list[..list.len().min(4)]
                );
            }
            assert_eq!(joined([met.clone(), bytes].concat()), met, "{what}");
            continue;
        }
        assert_eq!(parts(got), want, "{what}: {:?}", &list[..list.len().min(4)]);
        assert_eq!(met, bytes, "{what}: the image's bytes");

        // A strict read refuses each file with a part in the list, and gives every other.
        let strict = OpenOptions::new().bad_ranges(listed(list));
        for (path, got) in read(image, &strict).0 {
            match got {
                Ok((_, read)) => {
                    assert!(!want.contains_key(&path), "{what}: {path} read strictly");
                    assert_eq!(read, ContentRead::default());
                }
                Err(TreeError::BadRange { detail, .. }) => {
                    assert!(want.contains_key(&path), "{what}: {path}: {detail}");
                    assert!(detail.contains("failed"), "{detail}");
                }
                Err(e) => panic!("{what}: {path}: {e}"),
            }
        }
    }

    // The same of the filesystem inside a larger image, whose list counts from the image's
    // start.
    let base = 1 << 20;
    let mut disk = vec![0u8; base as usize];
    disk.extend_from_slice(image);
    for list in lists.iter().step_by(5) {
        let moved: Vec<(u64, u64)> = list
            .iter()
            .filter(|(_, len)| *len != u64::MAX)
            .map(|&(at, len)| (at + base, len))
            .collect();
        let options = lenient(listed(&moved)).base(base);
        let got = parts(read(&disk, &options).0);
        let list: Vec<_> = moved.iter().map(|&(at, len)| (at - base, len)).collect();
        assert_eq!(got, said(image, &list), "{what}: at an offset");
    }
}

/// The files in their paths' order.
fn by_path(files: &Files) -> BTreeMap<&str, &[u8]> {
    files
        .0
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect()
}

const SIZES: &[usize] = &[1040, 5000, 16, 70_001, 4096, 300_007, 65_536];

#[test]
fn an_ext4_files_listed_bytes_are_the_ones_named() {
    use ferrosys::ext::{FormatOptions, Profile, format};
    let files = Files::of(SIZES);
    for (profile, block) in [
        (Profile::Ext4, 4096),
        // A block map, whose indirect blocks lie among the content.
        (Profile::Ext2, 1024),
        (Profile::Ext3, 4096),
    ] {
        let mut options = FormatOptions::new([0x11; 16], TIME, [0; 16]).profile(profile);
        options.feature = options.feature.with_block_size(block);
        let image = format(files.tree(), 32 << 20, options).expect("format");
        hold(
            &format!("{profile:?} at {block}"),
            &files,
            &image.into_bytes(),
        );
    }
}

#[test]
fn a_fat_files_listed_bytes_are_the_ones_named() {
    use ferrosys::fat::{FormatOptions, format};
    let files = Files::of(SIZES);
    for size in [4 << 20, 64 << 20] {
        let options = FormatOptions::new(0x1234_abcd, TIME);
        let image = format(files.tree(), size, options).expect("format");
        hold(&format!("FAT of {size}"), &files, &image.into_bytes());
    }
}

#[test]
fn an_exfat_files_listed_bytes_are_the_ones_named() {
    use ferrosys::exfat::{FormatOptions, format};
    let files = Files::of(SIZES);
    let image = format(files.tree(), 32 << 20, FormatOptions::new(0x1234_abcd)).expect("format");
    hold("exFAT", &files, &image.into_bytes());
}

#[test]
fn a_btrfs_files_listed_bytes_are_the_ones_named() {
    use ferrosys::btrfs::{FormatOptions, format};
    // Each too long for the tree, which holds a short file's bytes itself.
    let files = Files::of(&[5000, 70_001, 4096, 300_007, 65_536]);
    let options = FormatOptions::new([0x22; 16], TIME);
    let image = format(files.tree(), 128 << 20, options).expect("format");
    hold("btrfs", &files, &image.into_bytes());
}

#[test]
fn an_apfs_files_listed_bytes_are_the_ones_named() {
    use ferrosys::apfs::{FormatOptions, VolumeName, VolumeRequest, format};
    let files = Files::of(SIZES);
    let volume = VolumeRequest::new(VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = FormatOptions::new([0x11; 16], TIME, volume);
    let image = format(files.tree(), 32 << 20, options).expect("format");
    hold("APFS", &files, &image.into_bytes());
}

/// Whether the sector at `at` holds what a read finds a file by, which the read then says of it, or
/// takes from another copy.
fn is_a_records(image: &[u8], at: u64) -> bool {
    let options = lenient(listed(&[(at, 512)]));
    let reader = open_with(Cursor::new(image), &options).expect("the image opens");
    as_tree!(reader, tree => {
        every_file(&mut tree);
        let passed = tree.passed_deviations();
        !passed.findings().is_empty() || !passed.spared_bytes().is_empty()
    })
}

/// The listed bytes a listing of `image` takes with every byte of it in the list, no file read.
fn listing_takes(image: &[u8]) -> Vec<(u64, u64)> {
    let options = lenient(listed(&[(0, u64::MAX)]));
    let reader = open_with(Cursor::new(image), &options).expect("the image opens");
    as_tree!(reader, tree => {
        tree.walk_tree::<TreeError, _>(|_, _| Ok(())).expect("the tree walks");
        plain(tree.passed_deviations().bad_bytes())
    })
}

/// The image a fixture is, read leniently with every byte of it listed, and then with sectors
/// listed one at a time. What a reader calls bad for a sector is what of each file changes when
/// every bit of the sector does. A file stored compressed is in doubt further than that, and
/// `whole` names those. Damage to a tree block of a btrfs, which holds a short file's bytes itself,
/// leaves no read of it, and its bytes are held in `bad_records.rs`.
fn hold_to_damage(what: &str, sparse: &[u8], sample: usize, whole: impl Fn(&str) -> bool) {
    let mut image = util::unsparse(sparse);
    let blocks = if what.starts_with("btrfs") {
        util::btrfs_blocks(&image)
    } else {
        Vec::new()
    };
    let in_a_block = |at: usize| blocks.iter().any(|block| block.contains(&at));
    let (sound, _) = read(&image, &lenient(BadRanges::new()));
    let content = |read: &Read| -> Vec<(String, Vec<u8>)> {
        read.iter()
            .map(|(path, read)| (path.clone(), read.as_ref().expect("reads").0.clone()))
            .collect()
    };
    let sound = content(&sound);
    let (_, taken) = read(&image, &lenient(listed(&[(0, u64::MAX)])));
    let sectors: Vec<u64> = taken
        .iter()
        .flat_map(|&(at, len)| (at / 512..(at + len).div_ceil(512)).map(|n| n * 512))
        .filter(|&at| !is_a_records(&image, at) && !in_a_block(at as usize))
        .collect();
    // With every byte listed no end mark ends a FAT or an exFAT directory, so its storage past the
    // mark was read as well. Such a sector listed alone names no file, and damage changes none.
    let of_a_listing = listing_takes(&image);
    let (unused, sectors): (Vec<u64>, Vec<u64>) = sectors.into_iter().partition(|&at| {
        let mut taken = of_a_listing.iter();
        taken.any(|&(from, len)| from < at + 512 && at < from + len)
            && said(&image, &[(at, 512)]).is_empty()
    });
    let past_a_mark = what.starts_with("FAT") || what == "exFAT";
    assert!(unused.is_empty() || past_a_mark, "{what}: {unused:?}");
    assert!(sectors.len() > 4, "{what}: content to list");
    let spread = |sectors: &[u64]| -> Vec<u64> {
        let step = sectors.len().div_ceil(sample).max(1);
        sectors.iter().copied().step_by(step).collect()
    };
    let held = spread(&sectors);
    for &sector in held.iter().chain(&spread(&unused)) {
        let bad = said(&image, &[(sector, 512)]);
        assert_eq!(
            held.contains(&sector),
            !bad.is_empty(),
            "{what}: {sector} holds content"
        );
        let flip = |image: &mut [u8]| {
            image[sector as usize..][..512]
                .iter_mut()
                .for_each(|b| *b = !*b);
        };
        flip(&mut image);
        let (damaged, _) = read(&image, &lenient(BadRanges::new()));
        flip(&mut image);
        for ((path, was), (_, is)) in sound.iter().zip(content(&damaged)) {
            assert_eq!(was.len(), is.len(), "{what}: {path}");
            let changed = joined(
                (0..was.len())
                    .filter(|&at| was[at] != is[at])
                    .map(|at| (at as u64, 1))
                    .collect(),
            );
            let bad = bad.get(path).cloned().unwrap_or_default();
            if whole(path) {
                let all = joined([bad.clone(), changed].concat());
                assert_eq!(all, bad, "{what}: {path}: {sector} covers what changed");
            } else {
                assert_eq!(changed, bad, "{what}: {path}: {sector}");
            }
        }
    }
    assert!(held.len() > 4, "{what}: {held:?}");
}

#[test]
fn what_is_named_in_a_kernels_filesystem_is_what_the_sector_holds() {
    let fixtures: [(&str, &[u8]); 7] = [
        (
            "ext4",
            include_bytes!("fixtures/ext4-kernel-used-groups.sparse"),
        ),
        (
            "ext4 with a journal to replay",
            include_bytes!("fixtures/ext4-kernel-unclean-journal.sparse"),
        ),
        (
            "ext4 left in use",
            include_bytes!("fixtures/ext4-kernel-unclean.sparse"),
        ),
        (
            "FAT12",
            include_bytes!("fixtures/fat12-kernel-unclean.sparse"),
        ),
        (
            "FAT32",
            include_bytes!("fixtures/fat32-kernel-unclean.sparse"),
        ),
        (
            "exFAT",
            include_bytes!("fixtures/exfat-kernel-unclean.sparse"),
        ),
        (
            "btrfs compressed",
            include_bytes!("fixtures/btrfs-kernel-inline.sparse"),
        ),
    ];
    std::thread::scope(|s| {
        for (what, sparse) in fixtures {
            s.spawn(move || hold_to_damage(what, sparse, 12, |_| what == "btrfs compressed"));
        }
    });
}

/// Where `image` holds `bytes`, each place in order.
fn places(image: &[u8], bytes: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = image[from..].windows(bytes.len()).position(|w| w == bytes) {
        out.push((from + at) as u64);
        from += at + 1;
    }
    out
}

/// Where `image` holds the part `part` of `content`, which it does once.
fn place(image: &[u8], content: &[u8], part: Range<usize>) -> u64 {
    match places(image, &content[part])[..] {
        [at] => at,
        ref other => panic!("the image holds the part at {other:?}"),
    }
}

#[test]
fn a_hole_is_read_from_no_listed_byte() {
    use ferrosys::ext::{FormatOptions, Profile, format};
    let content = marked(0, 3 * 4096);
    let tree = TreeBuilder::new().file("/f", content.clone(), Metadata::new(0o644, TIME));
    let mut options = FormatOptions::new([0x11; 16], TIME, [0; 16]).profile(Profile::Ext2);
    options.feature = options.feature.with_block_size(4096);
    let mut image = format(tree, 8 << 20, options).expect("format").into_bytes();
    // The inode names the file's three blocks, and the second is taken out of it.
    let first = (place(&image, &content, 0..512) / 4096) as u32;
    let map: Vec<u8> = (first..first + 3).flat_map(u32::to_le_bytes).collect();
    let [at] = places(&image, &map)[..] else {
        panic!("one inode names the blocks")
    };
    image[at as usize + 4..at as usize + 8].fill(0);
    // Every block from the file's first on, which leaves out the inode.
    assert_eq!(
        said(&image, &[(u64::from(first) * 4096, 1 << 40)]),
        Parts::from([("/f".to_string(), vec![(0, 4096), (8192, 4096)])])
    );
}

#[test]
fn a_listed_byte_of_a_compressed_chunk_puts_all_the_chunk_expands_to_in_doubt() {
    use ferrosys::apfs::{FormatOptions, VolumeName, VolumeRequest, format};
    use ferrosys::{CompressedFile, Darwin, EntryKind, SourceEntry};
    const CHUNK: usize = 1 << 16;
    let content = marked(0, 3 * CHUNK + 1000);
    // A type 10 fork: where each chunk of 64 KiB begins and the last ends, then each chunk as it
    // is behind one byte.
    let mut header = b"fpmc".to_vec();
    header.extend_from_slice(&10u32.to_le_bytes());
    header.extend_from_slice(&(content.len() as u64).to_le_bytes());
    let mut at = 4 * 5u32;
    let mut fork = at.to_le_bytes().to_vec();
    for chunk in content.chunks(CHUNK) {
        at += 1 + chunk.len() as u32;
        fork.extend_from_slice(&at.to_le_bytes());
    }
    for chunk in content.chunks(CHUNK) {
        fork.push(0xCC);
        fork.extend_from_slice(chunk);
    }
    let form = CompressedFile::new(header, Some(fork.into()));
    let kind = EntryKind::File(content.clone().into());
    let entry = SourceEntry::new("/f", kind, Metadata::new(0o644, TIME))
        .with_darwin(Darwin::new(0).compressed(form));
    let volume = VolumeRequest::new(VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = FormatOptions::new([0x11; 16], TIME, volume);
    let image = format(vec![entry], 32 << 20, options)
        .expect("format")
        .into_bytes();
    let chunk = |n: usize| {
        let len = content.len().min((n + 1) * CHUNK) - n * CHUNK;
        ((n * CHUNK) as u64, len as u64)
    };
    let named = |parts: Vec<(u64, u64)>| Parts::from([("/f".to_string(), parts)]);
    for n in 0..4 {
        let inside = place(&image, &content, n * CHUNK + 320..n * CHUNK + 400);
        assert_eq!(said(&image, &[(inside, 1)]), named(vec![chunk(n)]));
    }
    // One byte of the last chunk's end and one of the chunk before are both chunks, and not the
    // two they lie between.
    let ends = [
        (place(&image, &content, 16..96), 4),
        (
            place(&image, &content, content.len() - 80..content.len()),
            80,
        ),
    ];
    assert_eq!(said(&image, &ends), named(vec![chunk(0), chunk(3)]));
    // What says where the second and the third begin puts what is found by it in doubt: the
    // first ends and the second begins by one entry, and the next is between the other two.
    let table = place(&image, &content, 0..64) - 1 - 20;
    let two = (0, 2 * CHUNK as u64);
    assert_eq!(said(&image, &[(table + 5, 1)]), named(vec![two]));

    // A manifest holds the file by its content and by the fork it is stored in, each with its
    // own account: the chunk whole, and the one byte of the fork.
    let inside = place(&image, &content, CHUNK + 320..CHUNK + 400);
    let options = lenient(listed(&[(inside, 1)]));
    let reader = open_with(Cursor::new(&image), &options).expect("the image opens");
    let mut manifest = ferrosys::Manifest::new(Vec::new());
    as_tree!(reader, tree => manifest.tree(&mut tree, &ferrosys::Synthesis::default()))
        .expect("a manifest");
    let text = manifest.finish().expect("a manifest in memory");
    let text = String::from_utf8(text).expect("text");
    let line = text
        .lines()
        .find(|line| line.contains("\"/f\""))
        .expect("the file's line");
    let of_the_fork = 4 * 5 + (1 + CHUNK) + 1 + 320;
    for held in [
        "\"bad_ranges\":[{\"offset\":65536,\"length\":65536,\"why\":\"failed\"}]".to_string(),
        format!(
            "\"fork_bad_ranges\":[{{\"offset\":{of_the_fork},\"length\":1,\"why\":\"failed\"}}]"
        ),
    ] {
        assert!(line.contains(&held), "{held}\nin {line}");
    }
}

#[cfg(feature = "serde")]
#[test]
fn ranges_met_serialize_as_the_ranges_and_whether_there_were_more() {
    let content = marked(0, 4096);
    let tree = TreeBuilder::new().file("/f", content.clone(), Metadata::new(0o644, TIME));
    let options = ferrosys::exfat::FormatOptions::new(0x1234_abcd);
    let image = ferrosys::exfat::format(tree, 4 << 20, options)
        .expect("format")
        .into_bytes();
    let at = place(&image, &content, 0..512);
    let read = read(&image, &lenient(listed(&[(at + 7, 9)]))).0;
    let met = &read[0].1.as_ref().expect("a lenient read").1.bad_ranges;
    assert_eq!(
        serde_json::to_value(met).expect("serialize"),
        serde_json::json!({
            "ranges": [{ "offset": 7, "length": 9, "why": "failed" }],
            "more": false,
        })
    );
}

#[test]
fn a_part_two_files_share_is_named_in_both() {
    use ferrosys::fat::{FormatOptions, format};
    let files = Files::of(&[4096, 4096, 4096]);
    let options = FormatOptions::new(0x1234_abcd, TIME);
    let mut image = format(files.tree(), 4 << 20, options)
        .expect("format")
        .into_bytes();
    // The third file's entry is given the first cluster of the first's.
    let entry = |name: &[u8]| {
        let found = (0..image.len()).step_by(32);
        found.into_iter().find(|&at| image[at..].starts_with(name))
    };
    let first = entry(b"FILE0   BIN").expect("the first's entry");
    let third = entry(b"FILE2   BIN").expect("the third's entry");
    image.copy_within(first + 26..first + 28, third + 26);
    let at = place(&image, &files.0[0].1, 0..512);
    assert_eq!(
        said(&image, &[(at + 512, 100)]),
        Parts::from([
            ("/FILE0.BIN".to_string(), vec![(512, 100)]),
            ("/FILE2.BIN".to_string(), vec![(512, 100)]),
        ])
    );
}

#[test]
fn a_mirrored_part_is_read_from_the_copy_the_list_leaves() {
    use ferrosys::btrfs::{FormatOptions, Profile, format};
    let content = marked(0, 3 * 4096);
    let tree = TreeBuilder::new().file("/f", content.clone(), Metadata::new(0o644, TIME));
    let mut options = FormatOptions::new([0x22; 16], TIME);
    options.plan.data_profile = Profile::Dup;
    let image = format(tree, 256 << 20, options)
        .expect("format")
        .into_bytes();
    let copies = places_of_sector(&image, &content[4096..8192]);
    assert_eq!(copies.len(), 2, "the data is mirrored");
    for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
        for listed_copy in 0..2 {
            let bad = listed(&[(copies[listed_copy] + 1000, 24)]);
            let options = OpenOptions::new().policy(policy).bad_ranges(bad);
            let FsReader::Btrfs(mut tree) =
                open_with(Cursor::new(&image), &options).expect("the image opens")
            else {
                panic!("a btrfs filesystem")
            };
            let (read, taken) = every_file(&mut tree);
            let (bytes, how) = read[0].1.as_ref().expect("read from the other copy");
            assert!(bytes == &content);
            assert_eq!(how, &ContentRead::default());
            assert!(taken.is_empty());
            let passed = tree.passed_deviations();
            assert!(passed.is_empty(), "nothing was gone past");
            // The first copy is the one read, and the second only where the first is listed.
            let spared = plain(passed.spared_bytes());
            let want = [(copies[0] + 1000, 24)];
            assert_eq!(spared, &want[..usize::from(listed_copy == 0)]);
        }
    }
    // Listed in both, the part is bad whichever copy it is read from.
    let both = [(copies[0] + 1000, 24), (copies[1] + 1010, 24)];
    assert_eq!(
        said(&image, &both),
        Parts::from([("/f".to_string(), vec![(4096 + 1000, 24)])])
    );
    let strict = OpenOptions::new().bad_ranges(listed(&both));
    let (refused, _) = read(&image, &strict);
    assert!(matches!(refused[0].1, Err(TreeError::BadRange { .. })));
}

/// Each sector of `image` that is `bytes`.
fn places_of_sector(image: &[u8], bytes: &[u8]) -> Vec<u64> {
    (0..image.len())
        .step_by(bytes.len())
        .filter(|&at| &image[at..at + bytes.len()] == bytes)
        .map(|at| at as u64)
        .collect()
}
