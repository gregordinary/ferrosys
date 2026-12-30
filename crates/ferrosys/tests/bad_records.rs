//! What a reader says where a record it rests on lies in the bytes it was told are not the
//! medium's own: an inode, a directory's storage, a block of a file's map, a table's entry, and
//! the rest.
//!
//! Each filesystem is read whole, then a sector at a time is listed and damaged. Whatever a
//! read of the damaged image gives that the sound one does not is something the reader has to
//! have said, and it has to have said it from the list alone: the same sector listed and left
//! sound is reported the same, since nothing in the image says which it is.
#![cfg(all(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]

mod util;

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};
use std::ops::Range;

use ferrosys::ext::{
    FormatOptions, OpenOptions, Profile, ReadError, ReadPolicy, Reader, Timestamp, TreeBuilder,
    format,
};
use ferrosys::{
    BadRanges, FsTree, Metadata, NodeKind, PassedDeviations, Source, Synthesis, TreeError, apfs,
    btrfs, exfat, fat, write_content,
};

const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);
const SECTOR: usize = 512;

type Image<'a> = Reader<Cursor<&'a [u8]>>;

/// What a read gives at a path: what it is, what is said of it, and its content.
type Entry = (String, Vec<u8>);

/// What a read of a whole image gave.
struct Whole {
    entries: BTreeMap<String, Entry>,
    /// The parts of each file said to be from listed bytes.
    bad: BTreeMap<String, Vec<(u64, u64)>>,
    /// What the read went on past, as text.
    said: Vec<String>,
    /// The listed bytes it took.
    taken: Vec<(u64, u64)>,
    /// Every byte its reader read of the image, in order.
    read: Vec<(u64, u64)>,
}

/// How an image is read: under a policy, with ranges listed, to all that it gave or what stopped
/// it.
type Reading = fn(&[u8], ReadPolicy, &[(u64, u64)]) -> Result<Whole, String>;

fn listed(ranges: &[(u64, u64)]) -> BadRanges {
    let list: String = ranges
        .iter()
        .map(|(at, len)| format!("{at} {len} failed\n"))
        .collect();
    BadRanges::parse(list.as_bytes()).expect("a list")
}

fn open<'a>(
    image: &'a [u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<Image<'a>, ReadError> {
    open_from(Cursor::new(image), policy, bad)
}

fn open_from<S: Read + Seek>(
    source: S,
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<Reader<S>, ReadError> {
    let options = OpenOptions::new().policy(policy).bad_ranges(listed(bad));
    Reader::open_with(source, &options)
}

/// The most read of any one file. A damaged record whose checksum was mended can give a file of any
/// length, holes for the most part, and what is read here is held in memory.
const MOST: u64 = 16 << 20;

/// Everything `tree` holds, by path, each file as far as [`MOST`].
fn entries<T: FsTree>(
    tree: &mut T,
    bad: &mut BTreeMap<String, Vec<(u64, u64)>>,
) -> Result<BTreeMap<String, Entry>, TreeError> {
    let mut out = BTreeMap::new();
    tree.walk_tree::<TreeError, _>(|tree, entry| {
        let path = String::from_utf8_lossy(&entry.path).into_owned();
        let attributes = tree.stat(&entry.node, &Synthesis::new())?;
        let mut data = Vec::new();
        match entry.kind {
            NodeKind::File { size } => {
                let read = write_content(tree, &entry.node, size.min(MOST), &mut data)?;
                let parts = read.bad_ranges.iter();
                let parts: Vec<_> = parts.map(|part| (part.offset, part.length)).collect();
                if !parts.is_empty() {
                    bad.insert(path.clone(), parts);
                }
            }
            NodeKind::Symlink => match tree.link_target(&entry.node) {
                Ok(target) => data = target,
                // What an encrypted link leads to is not read from any image.
                Err(TreeError::Unsupported { .. }) => {}
                Err(e) => return Err(e),
            },
            _ => {}
        }
        out.insert(path, (format!("{:?} {attributes:?}", entry.kind), data));
        Ok(())
    })?;
    Ok(out)
}

/// What a reader whose account is `passed` gave, once it gave `entries`, `bad` parts of them.
fn gave(
    entries: BTreeMap<String, Entry>,
    bad: BTreeMap<String, Vec<(u64, u64)>>,
    passed: &PassedDeviations,
    read: &util::RangesRead,
) -> Whole {
    let findings = passed.findings().iter();
    Whole {
        entries,
        bad,
        said: findings.map(|finding| finding.detail.to_string()).collect(),
        taken: passed
            .bad_bytes()
            .iter()
            .map(|range| (range.offset, range.length))
            .collect(),
        read: joined(read.borrow().iter().cloned()),
    }
}

/// `ranges` in order, as an offset and a length each, those that overlap or touch made one.
fn joined(ranges: impl Iterator<Item = Range<u64>>) -> Vec<(u64, u64)> {
    let mut ranges: Vec<_> = ranges.filter(|range| !range.is_empty()).collect();
    ranges.sort_unstable_by_key(|range| range.start);
    let mut out: Vec<(u64, u64)> = Vec::new();
    for Range { start, end } in ranges {
        match out.last_mut() {
            Some((at, len)) if start <= *at + *len => *len = (*len).max(end - *at),
            _ => out.push((start, end - start)),
        }
    }
    out
}

/// The parts of `ranges` that lie in none of `others`, each of which is in order.
fn outside(ranges: &[(u64, u64)], others: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &(at, len) in ranges {
        let (mut from, end) = (at, at + len);
        let first = others.partition_point(|&(at, len)| at.saturating_add(len) <= from);
        for &(at, len) in &others[first..] {
            if at >= end {
                break;
            }
            out.push((from, at.saturating_sub(from)));
            from = at.saturating_add(len);
        }
        out.push((from, end.saturating_sub(from)));
    }
    out.retain(|&(_, len)| len > 0);
    out
}

/// An ext filesystem's own tree.
fn ext(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// The tree of an ext filesystem's files that no path reaches.
fn unreached(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = {
        let mut tree = reader.unreached().map_err(|e| e.to_string())?;
        entries(&mut tree, &mut parts).map_err(|e| e.to_string())?
    };
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

type Volume<'a> = fat::Reader<Cursor<&'a [u8]>>;

fn open_fat<'a>(
    image: &'a [u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<Volume<'a>, fat::ReadError> {
    open_fat_from(Cursor::new(image), policy, bad)
}

fn open_fat_from<S: Read + Seek>(
    source: S,
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<fat::Reader<S>, fat::ReadError> {
    let options = fat::OpenOptions::new()
        .policy(policy)
        .bad_ranges(listed(bad));
    fat::Reader::open_with(source, &options)
}

/// A FAT volume's own tree.
fn fat(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_fat_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// The deleted files of a FAT volume.
fn fat_deleted(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_fat_from(source, policy, bad).map_err(|e| e.to_string())?;
    let walk = reader.walk_deleted().map_err(|e| e.to_string())?;
    let (mut entries, mut parts) = (BTreeMap::new(), BTreeMap::new());
    for (at, walked) in walk.entries().iter().enumerate() {
        // Two entries of one directory may have had one name.
        let path = format!("{}#{at}", String::from_utf8_lossy(&walk.path(at)));
        let mut data = Vec::new();
        reader
            .read_deleted_to(&walked.entry, &mut data)
            .map_err(|e| e.to_string())?;
        let met = reader.passed_deviations().bad_content().iter();
        let met: Vec<_> = met.map(|part| (part.offset, part.length)).collect();
        if !met.is_empty() && !data.is_empty() {
            parts.insert(path.clone(), met);
        }
        let node = &walked.entry.node;
        let about = (node.size, node.times, walked.entry.run, walked.unread);
        entries.insert(path, (format!("{about:?}"), data));
    }
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

type ExVolume<'a> = exfat::Reader<Cursor<&'a [u8]>>;

fn open_exfat<'a>(
    image: &'a [u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<ExVolume<'a>, exfat::ReadError> {
    open_exfat_from(Cursor::new(image), policy, bad)
}

fn open_exfat_from<S: Read + Seek>(
    source: S,
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<exfat::Reader<S>, exfat::ReadError> {
    let options = exfat::OpenOptions::new()
        .policy(policy)
        .bad_ranges(listed(bad));
    exfat::Reader::open_with(source, &options)
}

/// An exFAT volume's own tree.
fn exfat(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_exfat_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// The deleted files of an exFAT volume.
fn exfat_deleted(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_exfat_from(source, policy, bad).map_err(|e| e.to_string())?;
    let walk = reader.walk_deleted().map_err(|e| e.to_string())?;
    let (mut entries, mut parts) = (BTreeMap::new(), BTreeMap::new());
    for (at, walked) in walk.entries().iter().enumerate() {
        let path = format!("{}#{at}", String::from_utf8_lossy(&walk.path(at)));
        let entry = &walked.entry;
        let mut data = Vec::new();
        let read = reader.read_deleted_to(entry, &mut data);
        read.map_err(|e| e.to_string())?;
        let met = reader.passed_deviations().bad_content().iter();
        let met: Vec<_> = met.map(|part| (part.offset, part.length)).collect();
        if !met.is_empty() && !data.is_empty() {
            parts.insert(path.clone(), met);
        }
        let node = &entry.node;
        let about = (node.data_length, node.times, entry.run, walked.unread);
        entries.insert(path, (format!("{about:?}"), data));
    }
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// About `most` of `sectors`, spread over them.
fn spread(sectors: &[u64], most: usize) -> impl Iterator<Item = u64> + '_ {
    let step = sectors.len().div_ceil(most).max(1);
    sectors.iter().copied().step_by(step)
}

/// Hold what a reader says of `image` to what damage to a listed sector does to a read of it.
fn hold(what: &str, image: Vec<u8>, read: Reading, sample: usize) {
    let unsealed = Sealed {
        blocks: &[],
        seal: |_| {},
        copied: false,
    };
    hold_mended(what, image, read, sample, &unsealed);
}

/// The blocks of an image that begin with a checksum of what follows it.
struct Sealed<'a> {
    blocks: &'a [Range<usize>],
    /// Gives a block the checksum of what it holds.
    seal: fn(&mut [u8]),
    /// Whether two that hold the same are copies of one, either of which a read may take.
    copied: bool,
}

/// [`hold`], for a format that keeps a checksum of its records. Damage to a sector of one of the
/// `sealed` blocks is mended there, so that nothing but the list says that the block is not what
/// was written. Where a block has other copies, the sector is listed and damaged in each.
fn hold_mended(what: &str, mut image: Vec<u8>, read: Reading, sample: usize, sealed: &Sealed<'_>) {
    let whole = |image: &[u8], bad: &[(u64, u64)]| read(image, ReadPolicy::Lenient, bad);
    let reads_strictly =
        |image: &[u8], bad: &[(u64, u64)]| read(image, ReadPolicy::Strict, bad).is_ok();
    let sound = whole(&image, &[]).expect("the image reads");
    assert!(sound.entries.len() > 1, "{what}: files to read");
    let whole_files = sound
        .entries
        .values()
        .all(|(_, data)| (data.len() as u64) < MOST);
    assert!(whole_files, "{what}: each file is read to its end");
    let strictly = reads_strictly(&image, &[]);
    let everything = whole(&image, &[(0, u64::MAX)]).expect("the image reads");
    assert_eq!(everything.entries, sound.entries, "{what}: the image's own");
    let sector_of = |at: u64| at / SECTOR as u64 * SECTOR as u64;
    let mut taken: Vec<u64> = everything
        .taken
        .iter()
        .flat_map(|&(at, len)| (sector_of(at)..at + len).step_by(SECTOR))
        .collect();
    taken.dedup();
    let filled: Vec<u64> = image
        .chunks(SECTOR)
        .zip((0..).step_by(SECTOR))
        .filter(|(sector, _)| **sector != [0; SECTOR][..sector.len()])
        .map(|(_, at)| at)
        .collect();

    hold_to_its_reads(
        what,
        &mut image,
        &everything,
        read,
        &[(0, u64::MAX)],
        sealed,
    );

    let mut changed = 0;
    for at in spread(&taken, sample).chain(spread(&filled, sample)) {
        let sector = |at: usize| at..(at + SECTOR).min(image.len());
        let mut blocks = sealed.blocks.iter();
        let own = blocks.find(|block| block.contains(&(at as usize)));
        // Each place to damage, and what of the image to put back after it.
        let places: Vec<(Range<usize>, Range<usize>)> = match own {
            None => vec![(sector(at as usize), sector(at as usize))],
            Some(own) => sealed
                .blocks
                .iter()
                .filter(|other| {
                    *other == own || sealed.copied && image[(*other).clone()] == image[own.clone()]
                })
                .map(|other| (sector(other.start + at as usize - own.start), other.clone()))
                .collect(),
        };
        let bad: Vec<(u64, u64)> = places
            .iter()
            .map(|(place, _)| (place.start as u64, SECTOR as u64))
            .collect();
        let given = whole(&image, &bad).expect("a sound image reads");
        assert_eq!(given.entries, sound.entries, "{what}: {at}");
        let asked = !given.taken.is_empty();
        assert!(asked || given.said == sound.said, "{what}: {at}");
        if strictly {
            assert_eq!(reads_strictly(&image, &bad), !asked, "{what}: {at}");
        }
        // One not asked of at all is held below, damaged whole.
        if asked {
            let mut bad = bad.clone();
            bad.sort_unstable();
            hold_to_its_reads(what, &mut image, &given, read, &bad, sealed);
        }

        let kept = image[places[0].1.clone()].to_vec();
        for damage in [|_: u8| 0u8, |byte: u8| !byte] {
            for (place, around) in &places {
                image[place.clone()]
                    .iter_mut()
                    .for_each(|b| *b = damage(*b));
                if own.is_some() {
                    (sealed.seal)(&mut image[around.clone()]);
                }
            }
            let damaged = whole(&image, &bad);
            for (_, around) in &places {
                image[around.clone()].copy_from_slice(&kept);
            }
            // One that does not read at all is as loud as it can be.
            let Ok(damaged) = damaged else { continue };
            if damaged.entries == sound.entries {
                continue;
            }
            changed += 1;
            // What is wrong with the image before it is damaged is no account of the damage.
            let said = &damaged.said;
            let says = *said != sound.said;
            assert!(says || !damaged.taken.is_empty(), "{what}: {at} is silent");
            assert!(asked || says, "{what}: {at} was not asked of");
            // Each file still there under its own name: what changed of its content is in a part
            // said to be bad.
            for (path, (_, was)) in &sound.entries {
                let Some((_, is)) = damaged.entries.get(path) else {
                    assert!(says, "{what}: {at}: {path} went unsaid");
                    continue;
                };
                let parts = damaged.bad.get(path).map_or(&[][..], Vec::as_slice);
                let covered = |n: usize| {
                    let n = n as u64;
                    parts.iter().any(|&(at, len)| (at..at + len).contains(&n))
                };
                // A file may be longer or shorter where the record that says how long it is was
                // named, and what a longer one gives is in doubt whole.
                let named = |said: &String| {
                    ["the inode", "the compression header"]
                        .iter()
                        .any(|what| said.starts_with(&format!("{path}: {what} is read")))
                };
                let shorter = is.len() < was.len();
                let same = (0..is.len()).all(|n| was.get(n) == is.get(n) || covered(n))
                    && (!shorter || said.iter().any(named));
                // A link's target is no file's content, and a copy in the log whose own checksum
                // does not hold is left there, so that the block it replaces is read.
                // One block of a tree, of a btrfs or of an APFS volume, holds the records of many
                // files, and a listed key of it is said once, of the tree.
                let accounted = ["link's target", "journal's copy", "a block of the tree"]
                    .iter()
                    .any(|what| said.iter().any(|said| said.contains(what)));
                assert!(
                    same || accounted,
                    "{what}: {at}: {path}: {parts:?} {said:?}"
                );
            }
        }
    }
    assert!(changed > 1, "{what}: {changed} sectors changed a read");
}

/// Hold what a read of `image` `given`, with the ranges `bad` listed, to every byte its reader took
/// from the image.
///
/// Each listed byte the reader says it took is one it read. Each it read and says nothing of is one
/// that nothing rests on, as [`hold_unsaid`] holds them.
fn hold_to_its_reads(
    what: &str,
    image: &mut [u8],
    given: &Whole,
    read: Reading,
    bad: &[(u64, u64)],
    sealed: &Sealed<'_>,
) {
    let unread = outside(&given.taken, &given.read);
    assert_eq!(unread, [], "{what}: named, and not read");
    let unlisted = outside(&given.read, bad);
    let unsaid = outside(&outside(&given.read, &unlisted), &given.taken);
    hold_unsaid(
        what,
        image,
        given,
        &unsaid,
        &|image| read(image, ReadPolicy::Lenient, bad),
        sealed,
    );
}

/// Hold that nothing `given` by a read of `image` rests on the bytes `unsaid`: with all of them
/// damaged at once, and each block of `sealed` mended, `read` gives the same.
///
/// Where it does not, the half that makes the difference is found, down to one range. A read that
/// found the damage to that by itself was not silent.
fn hold_unsaid(
    what: &str,
    image: &mut [u8],
    given: &Whole,
    unsaid: &[(u64, u64)],
    read: &dyn Fn(&[u8]) -> Result<Whole, String>,
    sealed: &Sealed<'_>,
) {
    if unsaid.is_empty() {
        return;
    }
    let place = |&(at, len): &(u64, u64)| at as usize..(at + len) as usize;
    let in_it = |block: &Range<usize>| {
        let next = unsaid.partition_point(|&(at, len)| at + len <= block.start as u64);
        let mut after = unsaid[next..].iter();
        after.next().is_some_and(|&(at, _)| at < block.end as u64)
    };
    let around = || sealed.blocks.iter().filter(|block| in_it(block)).cloned();
    let kept: Vec<_> = unsaid
        .iter()
        .map(place)
        .chain(around())
        .map(|range| (image[range.clone()].to_vec(), range))
        .collect();
    for damage in [|_: u8| 0u8, |byte: u8| !byte] {
        for range in unsaid {
            let bytes = image[place(range)].iter_mut();
            bytes.for_each(|byte| *byte = damage(*byte));
        }
        for block in around() {
            (sealed.seal)(&mut image[block]);
        }
        let damaged = read(image);
        for (bytes, range) in &kept {
            image[range.clone()].copy_from_slice(bytes);
        }
        if damaged
            .as_ref()
            .is_ok_and(|damaged| damaged.entries == given.entries)
        {
            continue;
        }
        if let (first, second @ [_, ..]) = unsaid.split_at(unsaid.len().div_ceil(2)) {
            hold_unsaid(what, image, given, first, read, sealed);
            hold_unsaid(what, image, given, second, read, sealed);
            return;
        }
        let found = match &damaged {
            Ok(damaged) => damaged.said.iter().any(|said| !given.said.contains(said)),
            Err(_) => true,
        };
        assert!(found, "{what}: {unsaid:?} is silent");
    }
}

/// A tree with one of everything an ext filesystem keeps in a record of its own.
fn tree() -> TreeBuilder {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = TreeBuilder::new().directory("/many", meta(0o755));
    // Names enough for an index over several blocks.
    for n in 0..300 {
        let name = format!("/many/a name long enough to fill a block sooner {n:04}");
        tree = tree.file(name, Vec::new(), meta(0o644));
    }
    // A file past every direct block of its map.
    let long: Vec<u8> = (0..400_000u32).map(|n| (n % 251 + 1) as u8).collect();
    tree.file("/long", long, meta(0o644))
        .file("/short", b"a few bytes".to_vec(), meta(0o600))
        .xattr("user.note", vec![b'v'; 700])
        .symlink("/quick", "short", meta(0o777))
        .symlink("/slow", format!("/many/{}", "x/".repeat(60)), meta(0o777))
        .directory("/inner", meta(0o700))
        .directory("/inner/most", meta(0o700))
        .file("/inner/most/one", vec![b'1'; 3000], meta(0o644))
}

fn written(profile: Profile, block: u32) -> Vec<u8> {
    let mut options = FormatOptions::new([0x11; 16], TIME, [0x22; 16]).profile(profile);
    options.feature = options.feature.with_block_size(block);
    let image = format(tree(), 16 << 20, options).expect("format");
    image.into_bytes()
}

#[test]
fn nothing_an_ext2_read_rests_on_is_silent() {
    hold("ext2", written(Profile::Ext2, 1024), ext, 60);
}

#[test]
fn nothing_an_ext3_read_rests_on_is_silent() {
    hold("ext3", written(Profile::Ext3, 1024), ext, 60);
}

#[test]
fn nothing_an_ext4_read_rests_on_is_silent() {
    hold("ext4", written(Profile::Ext4, 4096), ext, 60);
}

/// Where the block at the root's own listing begins, the first of its directory.
fn root_block(image: &[u8]) -> std::ops::Range<usize> {
    let mut reader = open(image, ReadPolicy::Strict, &[]).expect("open");
    let block = 1024usize << reader.superblock().log_block_size;
    let root = reader.inode(2).expect("the root");
    let held = reader.read_data(&root).expect("its blocks");
    let at = (0..image.len())
        .step_by(block)
        .find(|&at| image[at..at + block] == held[..block])
        .expect("the block is in the image");
    at..at + block
}

/// `image`, with the first block of its root lost, so that no path reaches what it named.
fn rootless(mut image: Vec<u8>) -> Vec<u8> {
    let lost = root_block(&image);
    image[lost].fill(0xee);
    image
}

#[test]
fn nothing_a_tree_of_what_no_path_reaches_rests_on_is_silent() {
    let kernel = util::unsparse(include_bytes!("fixtures/ext4-kernel-used-groups.sparse"));
    let images = [
        ("ext2 unreached", written(Profile::Ext2, 1024)),
        ("ext4 unreached", written(Profile::Ext4, 4096)),
        ("a kernel's unreached", kernel),
    ];
    std::thread::scope(|s| {
        for (what, image) in images {
            s.spawn(move || hold(what, rootless(image), unreached, 40));
        }
    });
}

/// What a lenient read of `image` says with `bad` listed: each finding's category and text.
fn said(image: &[u8], bad: &[(u64, u64)]) -> Vec<(String, String)> {
    let mut reader = open(image, ReadPolicy::Lenient, bad).expect("open");
    entries(&mut reader, &mut BTreeMap::new()).expect("the tree reads");
    let findings = reader.passed_deviations().findings().iter();
    findings
        .map(|finding| (finding.category.to_string(), finding.detail.to_string()))
        .collect()
}

/// Where `image` holds `bytes`, which it does once.
fn place(image: &[u8], bytes: &[u8]) -> u64 {
    let mut found = image
        .windows(bytes.len())
        .enumerate()
        .filter(|(_, window)| *window == bytes);
    let (at, _) = found.next().expect("the image holds the bytes");
    assert!(found.next().is_none(), "the image holds them once");
    at as u64
}

/// Each record is called what it is, and a directory's says what may be missing and from where.
#[test]
fn a_finding_says_which_record_lies_in_the_list() {
    let image = written(Profile::Ext4, 4096);
    let (inner, block) = {
        let mut reader = open(&image, ReadPolicy::Strict, &[]).expect("open");
        let inner = reader.lookup(b"/inner").expect("a directory").1;
        let held = reader.read_data(&inner).expect("its block");
        (inner.number().expect("a number"), held)
    };
    let table = {
        let mut reader = open(&image, ReadPolicy::Strict, &[]).expect("open");
        reader.group_descriptor(0).expect("a group").inode_table * 4096
    };
    let inode = table + u64::from(inner - 1) * 256;
    let block = place(&image, &block);
    let slow = place(&image, "/many/x/x/".as_bytes());
    let value = place(&image, &[b'v'; 700]) / 4096 * 4096;
    let from = |what: &str, at: u64| {
        format!(
            "{what} is read from the 1 bytes at {at} of the image, which are listed as bad: failed"
        )
    };
    let missing = ", so files may be missing from this directory";
    for (at, category, detail) in [
        (1024 + 5, "superblock", from("the superblock", 1029)),
        (
            4096 + 5,
            "group descriptor",
            from("the group's descriptor", 4101),
        ),
        (
            inode + 9,
            "inode",
            format!("/inner: {}{missing}", from("the inode", inode + 9)),
        ),
        (
            block + 3,
            "directory",
            format!(
                "/inner: {}{missing}",
                from("the directory's block", block + 3)
            ),
        ),
        (slow + 2, "data", from("the link's target", slow + 2)),
        (value + 40, "xattr", from("the attribute block", value + 40)),
    ] {
        assert_eq!(said(&image, &[(at, 1)]), [(category.to_string(), detail)]);
    }
    // What lies between a record's name and the next record says nothing, so a list of it is
    // met by no read, and neither is one of what is after the target of a link.
    let last = {
        let block = &image[block as usize..][..4096];
        let mut names = block.windows(4).enumerate().filter(|(_, w)| *w == b"most");
        names.next().expect("the one name").0 as u64
    };
    for (at, len) in [(block + last + 4, 4000 - last), (slow + 200, 3000)] {
        assert_eq!(said(&image, &[(at, len)]), []);
        assert!(ext(&image, ReadPolicy::Strict, &[(at, len)]).is_ok());
    }
    // A scan is of the image as it stands, and says that it asked nothing of the list.
    let mut reader = open(&image, ReadPolicy::Lenient, &[(inode, 1)]).expect("open");
    let report = reader.scan();
    assert!(report.is_clean() && report.bad_ranges_unasked());
    reader.verify_checksums().expect("the checksums hold");
    assert!(reader.passed_deviations().is_empty());
    // The same inode reached by its number is named by it.
    reader.inode(inner).expect("a lenient read");
    let detail = &reader.passed_deviations().findings()[0].detail;
    assert_eq!(*detail, format!("{}{missing}", from("the inode", inode)));
}

/// The records of a log that is replayed, and an attribute's value kept in an inode of its own.
#[test]
fn a_logs_records_and_an_attributes_value_are_named() {
    let journal = include_bytes!("fixtures/ext4-kernel-unclean-journal.sparse");
    let values = include_bytes!("fixtures/ext4-kernel-ea-inode.sparse");
    for (sparse, category, what) in [
        (&journal[..], "journal", "the journal's log is read from"),
        (&values[..], "xattr", "an attribute's value is read from"),
    ] {
        let said = said(&util::unsparse(sparse), &[(0, u64::MAX)]);
        let named = |(of, detail): &(String, String)| of == category && detail.starts_with(what);
        assert!(said.iter().any(named), "{what}: {said:?}");
    }
}

/// A block of a file's map leaves in doubt what it maps, and what a pointer holding zero there
/// would have mapped as well.
#[test]
fn a_listed_block_of_a_files_map_leaves_what_it_maps_in_doubt() {
    let image = written(Profile::Ext2, 1024);
    // The first of the file's blocks that its one indirect block names, and the pointers in it.
    let (first, size) = {
        let mut reader = open(&image, ReadPolicy::Strict, &[]).expect("open");
        let long = reader.lookup(b"/long").expect("a file").1;
        let mut block = vec![0u8; 1024];
        reader
            .read_into(&long, 12 * 1024, &mut block)
            .expect("a block");
        let found = image.chunks(1024).position(|held| held == block);
        (found.expect("the block is in the image") as u32, long.size)
    };
    let pointers: Vec<u8> = (first..first + 8).flat_map(u32::to_le_bytes).collect();
    let map = place(&image, &pointers);
    let parts = |bad: &[(u64, u64)]| {
        let read = ext(&image, ReadPolicy::Lenient, bad).expect("a lenient read");
        read.bad.get("/long").cloned().unwrap_or_default()
    };
    // A byte of the third pointer, and the whole of the block.
    assert_eq!(parts(&[(map + 9, 1)]), [(14 * 1024, 1024)]);
    assert_eq!(parts(&[(map, 1024)]), [(12 * 1024, 256 * 1024)]);
    // The block that names the indirect blocks past it, each of which maps 256.
    let past = (12 + 256) * 1024;
    assert!(
        size > past,
        "the file goes on past the first indirect block"
    );
    let next = {
        let block = image[map as usize..][..1024]
            .last_chunk::<4>()
            .expect("a pointer");
        // The writer lays a file out in order: the last block the first map names, then the map
        // of maps.
        u64::from(u32::from_le_bytes(*block)) + 1
    };
    assert_eq!(parts(&[(next * 1024, 4)]), [(past, size - past)]);
    assert_eq!(parts(&[(next * 1024 + 40, 4)]), [], "past the file's end");
}

/// Opened by a copy of the superblock, a reader takes a group's descriptor from a table the list
/// leaves, where one of them is.
#[test]
fn a_descriptor_is_read_from_the_copy_the_list_leaves() {
    let image = util::unsparse(include_bytes!("fixtures/ext4-kernel-used-groups.sparse"));
    let (block, per_group) = {
        let reader = open(&image, ReadPolicy::Strict, &[]).expect("open");
        let sb = reader.superblock();
        (1024u64 << sb.log_block_size, u64::from(sb.blocks_per_group))
    };
    let first_block = u64::from(block == 1024);
    let copy = (first_block + per_group) * block;
    let table = |group: u64| (first_block + group * per_group + 1) * block;
    let read = |bad: &[(u64, u64)]| {
        let options = OpenOptions::new()
            .policy(ReadPolicy::Lenient)
            .superblock(copy)
            .bad_ranges(listed(bad));
        let read = |scans: bool| {
            let mut reader = Reader::open_with(Cursor::new(&image[..]), &options).expect("open");
            if scans {
                let _ = reader.scan();
            }
            entries(&mut reader, &mut BTreeMap::new()).expect("the tree reads");
            let passed = reader.passed_deviations();
            (passed.spared_bytes().bytes(), passed.bad_bytes().bytes())
        };
        // A scan reads the image as it stands, and leaves the reads after it to the list.
        let is = read(false);
        assert_eq!(read(true), is, "after a scan");
        is
    };
    assert_eq!(read(&[]), (0, 0));
    // The first group's descriptor, in the first table, and then in every table there is.
    let (spared, taken) = read(&[(table(0), 32)]);
    assert_eq!((spared, taken), (32, 0));
    let (spared, taken) = read(&[(table(0), 32), (table(1), 32), (table(3), 32)]);
    assert_eq!((spared, taken), (0, 32));
}

macro_rules! kernel {
    ($($name:ident: $fixture:literal),* $(,)?) => {$(
        #[test]
        fn $name() {
            let sparse = include_bytes!(concat!("fixtures/ext4-kernel-", $fixture, ".sparse"));
            hold($fixture, util::unsparse(sparse), ext, 40);
        }
    )*};
}

kernel! {
    nothing_read_of_a_kernels_groups_is_silent: "used-groups",
    nothing_read_of_a_kernels_index_is_silent: "htree",
    nothing_read_of_a_kernels_inline_files_is_silent: "inline",
    nothing_read_of_a_kernels_value_inodes_is_silent: "ea-inode",
    nothing_read_of_a_kernels_meta_groups_is_silent: "meta-bg",
    nothing_read_of_a_kernels_journal_is_silent: "unclean-journal",
    nothing_read_of_a_kernels_unclean_filesystem_is_silent: "unclean",
}

/// A tree with directories over several clusters and files long enough to have a chain.
fn plain_tree() -> TreeBuilder {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = TreeBuilder::new().directory("/many", meta(0o755));
    for n in 0..120 {
        let name = format!("/many/a name long enough to take three slots {n:03}");
        let short = if n % 9 == 0 {
            vec![b'a'; 700]
        } else {
            Vec::new()
        };
        tree = tree.file(name, short, meta(0o644));
    }
    let long: Vec<u8> = (0..150_000u32).map(|n| (n % 251 + 1) as u8).collect();
    tree.file("/long", long, meta(0o644))
        .file("/short", b"a few bytes".to_vec(), meta(0o644))
        .directory("/inner", meta(0o755))
        .directory("/inner/most", meta(0o755))
        .file("/inner/most/one", vec![b'1'; 9000], meta(0o644))
}

/// A FAT volume of `size` bytes and of type `request`, one sector to a cluster.
fn volume(request: fat::FatTypeRequest, size: u64) -> Vec<u8> {
    let plan = fat::PlanRequest::new(size)
        .fat_type(request)
        .cluster_size(fat::ClusterSize::Sectors(1));
    let options = fat::FormatOptions::new(0x1234_abcd, TIME).plan(plan);
    let image = fat::format(plain_tree(), size, options).expect("format");
    image.into_bytes()
}

fn fat16() -> Vec<u8> {
    volume(fat::FatTypeRequest::Exactly(fat::FatType::Fat16), 5 << 20)
}

/// Where each copy of the allocation table of the FAT volume `image` is, the live one first.
fn tables(image: &[u8]) -> Vec<Range<usize>> {
    let volume = open_fat(image, ReadPolicy::Lenient, &[]).expect("open");
    let layout = volume.layout();
    let sector = layout.bytes_per_sector as usize;
    let copies = (0..layout.fats).map(|copy| layout.fat_start_sector(copy).expect("a table"));
    copies
        .map(|start| start as usize * sector..(start + layout.fat_sectors) as usize * sector)
        .collect()
}

/// [`hold`], for a FAT volume. A sector of its allocation table is listed and damaged in one copy,
/// and then in every copy, since a read takes the one the list leaves.
fn hold_fat(what: &str, image: Vec<u8>, read: Reading, sample: usize) {
    let tables = tables(&image);
    let same = tables
        .iter()
        .all(|table| image[table.clone()] == image[tables[0].clone()]);
    assert!(
        tables.len() == 2 && same,
        "{what}: the table is there twice"
    );
    hold(what, image.clone(), read, sample);
    let copied = Sealed {
        blocks: &tables,
        seal: |_| {},
        copied: true,
    };
    hold_mended(what, image, read, sample, &copied);
}

#[test]
fn nothing_a_fat12_read_rests_on_is_silent() {
    let request = fat::FatTypeRequest::Exactly(fat::FatType::Fat12);
    hold_fat("FAT12", volume(request, 1440 << 10), fat, 80);
}

#[test]
fn nothing_a_fat16_read_rests_on_is_silent() {
    hold_fat("FAT16", fat16(), fat, 80);
}

#[test]
fn nothing_a_fat32_read_rests_on_is_silent() {
    let request = fat::FatTypeRequest::UndersizedFat32;
    hold_fat("FAT32", volume(request, 4 << 20), fat, 80);
}

/// Where the live table of `volume` holds the entry for `cluster`, on FAT16.
fn link(volume: &Volume<'_>, cluster: u32) -> u64 {
    let layout = volume.layout();
    let table = layout.fat_start_sector(0).expect("a table");
    u64::from(table) * u64::from(layout.bytes_per_sector) + u64::from(cluster) * 2
}

/// The `len` bytes at `at` of the live table of the FAT volume `image`, and the same bytes of the
/// other copy.
fn in_both(image: &[u8], at: u64, len: u64) -> [(u64, u64); 2] {
    let tables = tables(image);
    [
        (at, len),
        (at + (tables[1].start - tables[0].start) as u64, len),
    ]
}

/// The clusters of what `path` leads to.
fn clusters(volume: &mut Volume<'_>, path: &str) -> Vec<u32> {
    let node = volume.lookup(path.as_bytes()).expect("a path");
    let fat::Storage::Chain(first) = node.storage else {
        panic!("{path} has no chain");
    };
    volume.chain(first).expect("a chain")
}

/// `image`, a FAT16 volume, with what each of `paths` leads to deleted as a driver does it: the
/// first byte of its entry's slots, and every link of its chain in both tables. `names` are the
/// short names of the paths, as their entries hold them.
fn deleted(mut image: Vec<u8>, paths: &[(&str, &[u8; 11])]) -> Vec<u8> {
    let mut links = Vec::new();
    {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let table = u64::from(volume.layout().fat_sectors) * SECTOR as u64;
        for (path, _) in paths {
            for cluster in clusters(&mut volume, path) {
                let at = link(&volume, cluster);
                links.extend([at, at + table]);
            }
        }
    }
    for at in links {
        image[at as usize..][..2].fill(0);
    }
    for (_, name) in paths {
        let slot = place(&image, *name) as usize;
        image[slot] = 0xe5;
        // Its long name's slots are the ones in front of it.
        let mut at = slot - 32;
        while image[at + 11] == 0x0f && image[at] != 0xe5 {
            let first = image[at] & 0x40 != 0;
            image[at] = 0xe5;
            if first {
                break;
            }
            at -= 32;
        }
    }
    image
}

#[test]
fn nothing_a_read_of_a_fat_volumes_deleted_files_rests_on_is_silent() {
    let image = deleted(
        fat16(),
        &[
            ("/long", b"LONG       "),
            ("/inner/most/one", b"ONE        "),
            ("/inner/most", b"MOST       "),
            ("/inner", b"INNER      "),
        ],
    );
    let sound = fat_deleted(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    assert_eq!(sound.entries.len(), 4, "{:?}", sound.entries.keys());
    hold_fat("FAT16's deleted files", image, fat_deleted, 80);
}

/// The names in directory `path` of a FAT volume that a lenient read gives.
fn fat_names(image: &[u8], path: &str, bad: &[(u64, u64)]) -> Vec<String> {
    let mut volume = open_fat(image, ReadPolicy::Lenient, bad).expect("open");
    let node = volume.lookup(path.as_bytes()).expect("a directory");
    let names = volume.read_dir(&node).expect("a listing").into_iter();
    names
        .map(|entry| String::from_utf8(entry.name).expect("a name"))
        .collect()
}

/// A sector of zeros in a FAT directory takes the names that had a slot in it and no other, where
/// it is listed. A name that lost its long name's slots alone is there by its short one.
#[test]
fn a_fat_directory_is_read_past_an_end_mark_in_the_list() {
    let small = fat::FatTypeRequest::Exactly(fat::FatType::Fat12);
    for (what, image) in [
        ("FAT12", volume(small, 1440 << 10)),
        ("FAT16", fat16()),
        (
            "FAT32",
            volume(fat::FatTypeRequest::UndersizedFat32, 4 << 20),
        ),
    ] {
        let (places, names) = {
            let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
            let places: Vec<usize> = clusters(&mut volume, "/many")
                .into_iter()
                .map(|n| volume.layout().cluster_start_sector(n).expect("a cluster") as usize)
                .collect();
            let node = volume.lookup(b"/many").expect("a directory");
            (places, volume.read_dir(&node).expect("a listing"))
        };
        // The slots of each name, counted over the directory, whose first two are its own links.
        let slots: Vec<&[u8]> = places
            .iter()
            .flat_map(|at| image[at * SECTOR..][..SECTOR].chunks(32))
            .collect();
        let mut sets = Vec::new();
        let mut from = 2;
        for (n, slot) in slots.iter().enumerate().skip(2) {
            if slot[0] == 0 {
                break;
            }
            if slot[11] != 0x0f {
                sets.push(from..n + 1);
                from = n + 1;
            }
        }
        assert_eq!(sets.len(), names.len(), "{what}");

        for (index, place) in places.iter().enumerate() {
            let blank = index * SECTOR / 32..(index + 1) * SECTOR / 32;
            let mut damaged = image.clone();
            damaged[place * SECTOR..][..SECTOR].fill(0);
            let mut want = Vec::new();
            for (set, entry) in sets.iter().zip(&names) {
                if set.end <= blank.start || blank.end <= set.start {
                    want.push(String::from_utf8(entry.name.clone()).expect("a name"));
                } else if set.end > blank.end {
                    want.push(String::from_utf8(entry.short_name.clone()).expect("a name"));
                }
            }
            let at = (place * SECTOR) as u64;
            let given = fat_names(&damaged, "/many", &[(at, SECTOR as u64)]);
            assert_eq!(given, want, "{what}: {index}");
            // Without the list the first zero is where the names are over.
            let before = sets.iter().filter(|set| set.end <= blank.start).count();
            let unlisted = fat_names(&damaged, "/many", &[]);
            assert_eq!(unlisted, want[..before], "{what}: {index}");
        }
    }
}

/// The first mark outside the list ends a FAT directory, and it is the first byte of the slot that
/// is asked about.
#[test]
fn a_fat_directory_ends_at_the_first_mark_the_list_leaves() {
    let mut image = fat16();
    let most = place(&image, b"MOST       ") as usize;
    // What a deleted tail leaves behind the mark, which no read gives out: one name two slots on.
    let stale: [u8; 32] = image[most..most + 32].try_into().expect("a slot");
    image[most + 96..most + 128].copy_from_slice(&stale);
    image[most + 96..most + 107].copy_from_slice(b"STALE      ");
    let mark = most as u64 + 32;
    for (bad, want) in [
        (vec![], vec!["most"]),
        // The mark alone, whose neighbour ends the names as well.
        (vec![(mark, 1)], vec!["most"]),
        (vec![(mark, 32)], vec!["most"]),
        // All of both but their first bytes.
        (vec![(mark + 1, 31), (mark + 33, 31)], vec!["most"]),
        // Both, so the next slot is taken for one of the directory's.
        (vec![(mark, 1), (mark + 32, 1)], vec!["most", "STALE"]),
        (vec![(mark, 64)], vec!["most", "STALE"]),
    ] {
        let given = fat_names(&image, "/inner", &bad);
        assert!(
            given
                .iter()
                .map(|name| name.to_lowercase())
                .eq(want.iter().map(|name| name.to_lowercase())),
            "{bad:?}: {given:?}"
        );
    }
    // The storage is asked about as far as the mark that ended it.
    let list = [(mark, 1), (mark + 32, 1), (mark + 64 + 1, 200)];
    let read = fat(&image, ReadPolicy::Lenient, &list).expect("a lenient read");
    assert!(read.taken.contains(&(mark, 1)) && read.taken.contains(&(mark + 32, 1)));
    let list = [(mark + 32, 1)];
    let read = fat(&image, ReadPolicy::Lenient, &list).expect("a lenient read");
    assert_eq!(read.taken, [], "what is past the end is not asked about");
}

/// A long name whose short entry is under a mark in the list belongs to nothing, and is said to
/// end there: it is not held for the entry after the mark.
#[test]
fn a_long_name_ends_at_an_end_mark_in_the_list() {
    let mut image = fat16();
    let first = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let first = clusters(&mut volume, "/many")[0];
        volume.layout().cluster_start_sector(first).expect("one") as usize * SECTOR
    };
    // Two links, the four slots of the first long name, and then its short one.
    let lost = first + 32 * 6;
    image[lost..lost + 32].fill(0);
    let list = [(lost as u64, 32)];
    let mut volume = open_fat(&image, ReadPolicy::Lenient, &list).expect("open");
    let node = volume.lookup(b"/many").expect("a directory");
    let names = volume.read_dir(&node).expect("a listing");
    assert_eq!(names.len(), 119);
    assert!(names[0].name.ends_with(b"001"));
    let said = findings(volume.passed_deviations());
    let ended = "the long-name entries ending at entry 6 do not form a complete run";
    assert!(said.iter().any(|(_, said)| said == ended), "{said:?}");
}

/// A FAT volume's label, and the deleted files of a directory, are looked for past a mark in the
/// list.
#[test]
fn a_fat_label_and_deleted_files_are_read_past_an_end_mark_in_the_list() {
    let label = fat::VolumeLabel::new("BOOTS OWN").expect("a label");
    let options = fat::FormatOptions::new(0x1234_abcd, TIME).label(label);
    let mut image = fat::format(plain_tree(), 5 << 20, options)
        .expect("format")
        .into_bytes();
    let root = {
        let volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        volume.layout().root_dir_start_sector().expect("a root") as usize * SECTOR
    };
    assert_eq!(&image[root..root + 11], b"BOOTS OWN  ");
    let mut label: [u8; 32] = image[root..root + 32].try_into().expect("a slot");
    label[..11].copy_from_slice(b"THE ROOTS  ");
    let end = (root..).step_by(32).find(|&at| image[at] == 0);
    let end = end.expect("the root ends");
    image[end..end + 32].copy_from_slice(&label);
    image[root..root + 32].fill(0);
    let read = |bad: &[(u64, u64)]| {
        let mut volume = open_fat(&image, ReadPolicy::Lenient, bad).expect("open");
        volume.volume_label().expect("a label")
    };
    assert_eq!(
        read(&[(root as u64, 32)]).as_deref(),
        Some(&b"THE ROOTS"[..])
    );
    // The boot sector's copy, where the root seems to be empty.
    assert_eq!(read(&[]).as_deref(), Some(&b"BOOTS OWN"[..]));

    // Two deleted files, the first of which has lost the slot in front of its own. The directory
    // begins with its two links, and each name has four slots and then a short one.
    let mut image = fat16();
    let first = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let first = clusters(&mut volume, "/many")[0];
        volume.layout().cluster_start_sector(first).expect("one") as usize * SECTOR
    };
    for slot in 2..12 {
        image[first + 32 * slot] = 0xe5;
    }
    let lost = first + 32 * 5;
    image[lost..lost + 32].fill(0);
    let read = |bad: &[(u64, u64)]| -> Vec<(String, bool)> {
        let mut volume = open_fat(&image, ReadPolicy::Lenient, bad).expect("open");
        let node = volume.lookup(b"/many").expect("a directory");
        let deleted = volume.deleted(&node).expect("a listing").into_iter();
        deleted
            .map(|entry| {
                (
                    String::from_utf8_lossy(&entry.name).into(),
                    entry.has_long_name,
                )
            })
            .collect()
    };
    assert_eq!(read(&[]), []);
    let given = read(&[(lost as u64, 32)]);
    // What is in front of the lost slot is no part of the name after it.
    assert!(given[0].0.starts_with('?') && !given[0].1, "{given:?}");
    let second = "a name long enough to take three slots 001";
    assert_eq!(given[1..], [(second.to_string(), true)]);
}

/// A deleted file's entry leaves all of it in doubt, and the table's part for its clusters whether
/// they are free. A cluster that does not begin as a directory does is asked about as far as that.
#[test]
fn a_deleted_fat_file_is_held_to_its_entry_and_its_part_of_the_table() {
    let image = fat16();
    let sector = SECTOR as u64;
    let (long, inner, table) = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let long = clusters(&mut volume, "/long");
        let inner = clusters(&mut volume, "/inner")[0];
        let heap = volume.layout().cluster_start_sector(inner);
        let table = link(&volume, long[0]);
        (long, u64::from(heap.expect("a cluster")) * sector, table)
    };
    let mut image = deleted(
        image,
        &[("/long", b"LONG       "), ("/inner", b"INNER      ")],
    );
    let read = |image: &[u8], bad: &[(u64, u64)]| {
        fat_deleted(image, ReadPolicy::Lenient, bad).expect("a lenient read")
    };
    let sound = read(&image, &[]);
    let path = sound.entries.keys().find(|path| path.starts_with("/long#"));
    let path = path.expect("the deleted file").clone();
    let size = sound.entries[&path].1.len() as u64;
    assert_eq!(size, 150_000);

    // The length its entry records.
    let entry = place(&image, b"\xe5ONG       ");
    let read_entry = read(&image, &[(entry + 28, 4)]);
    assert_eq!(read_entry.bad[&path], [(0, size)]);

    // The last of its links, which no read of a deleted file follows.
    let last = table + 2 * (long.len() as u64 - 1);
    let everywhere = in_both(&image, last, 2);
    let read_link = read(&image, &everywhere);
    assert!(!read_link.bad.contains_key(&path));
    assert_eq!(
        read_link.said,
        [format!(
            "the allocation table is read from the 2 bytes at {last} of the image, which are \
             listed as bad: failed, so whether the clusters of a deleted file are free is in doubt"
        )]
    );
    assert!(fat_deleted(&image, ReadPolicy::Strict, &everywhere).is_err());
    // In the live table alone, the other says it.
    assert_eq!(read(&image, &everywhere[..1]).said, sound.said);
    assert!(fat_deleted(&image, ReadPolicy::Strict, &everywhere[..1]).is_ok());

    // The second name of the deleted directory, where its first says that it is one, and where
    // that is gone and nothing more is read.
    let second = [(inner + 32, 1)];
    let said = read(&image, &second).said;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].contains("inner: the directory's storage"),
        "{said:?}"
    );
    image[inner as usize] = b'X';
    assert_eq!(read(&image, &second).said, read(&image, &[]).said);
    let said = read(&image, &[(inner, 1)]).said;
    assert!(
        said[0].contains("inner: the directory's storage"),
        "{said:?}"
    );
}

/// Each record of a FAT volume is called what it is, and a directory's says what may be missing
/// and from where.
#[test]
fn a_finding_says_which_record_of_a_fat_volume_lies_in_the_list() {
    let image = fat16();
    let said = |bad: &[(u64, u64)]| -> Vec<(String, String)> {
        let mut reader = open_fat(&image, ReadPolicy::Lenient, bad).expect("open");
        entries(&mut reader, &mut BTreeMap::new()).expect("the tree reads");
        let findings = reader.passed_deviations().findings().iter();
        findings
            .map(|finding| (finding.category.to_string(), finding.detail.to_string()))
            .collect()
    };
    let from = |what: &str, at: u64, len: u64| {
        format!(
            "{what} is read from the {len} bytes at {at} of the image, which are listed as bad: \
             failed"
        )
    };
    let missing = ", so files may be missing from this directory";
    let inner = place(&image, b"INNER      ");
    let most = place(&image, b"MOST       ");
    let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
    let many = clusters(&mut volume, "/many");
    assert!(many.len() > 8);
    let step = link(&volume, many[3]);
    let storage = "the directory's storage";
    for (list, want) in [
        ((5, 1), vec![("boot sector", from("the boot sector", 5, 1))]),
        (
            (inner + 20, 1),
            vec![
                (
                    "directory",
                    format!("/: {}{missing}", from(storage, inner + 20, 1)),
                ),
                (
                    "directory",
                    format!(
                        "/inner: {}{missing}",
                        from("the directory's own entry", inner + 20, 1)
                    ),
                ),
            ],
        ),
        // Two links of the one chain are one finding, which names the first. They are listed in
        // both copies of the table.
        (
            (step, 4),
            vec![(
                "directory",
                format!(
                    "/many: {}{missing}",
                    from("the chain of the directory's clusters", step, 2)
                ),
            )],
        ),
        // The mark that ends a directory, and nothing after it.
        (
            (most + 32, 1),
            vec![(
                "directory",
                format!("/inner: {}{missing}", from(storage, most + 32, 1)),
            )],
        ),
        ((most + 33, 300), vec![]),
    ] {
        let want: Vec<_> = want
            .into_iter()
            .map(|(category, detail)| (category.to_string(), detail))
            .collect();
        let everywhere = in_both(&image, list.0, list.1);
        let list = &everywhere[..if list.0 == step { 2 } else { 1 }];
        assert_eq!(said(list), want);
        let strict = fat(&image, ReadPolicy::Strict, list);
        assert_eq!(strict.is_ok(), want.is_empty(), "{list:?}");
    }
    let steps = in_both(&image, step, 4);
    let taken = fat(&image, ReadPolicy::Lenient, &steps).expect("it reads");
    assert_eq!(taken.taken, [(step, 4)], "both links are taken");

    // The last link of a chain past a directory's mark says nothing a listing gives.
    let inner = clusters(&mut volume, "/inner");
    assert_eq!(
        said(&in_both(&image, link(&volume, inner[0]), 2)),
        [],
        "in either copy"
    );

    // A scan is of the image as it stands. The free count rests on the whole table.
    let bad = [(0, u64::MAX)];
    let mut reader = open_fat(&image, ReadPolicy::Lenient, &bad).expect("open");
    let opened = reader.passed_deviations().clone();
    let report = reader.scan();
    assert!(report.is_clean() && report.bad_ranges_unasked());
    reader.verify_tables().expect("the tables agree");
    assert_eq!(*reader.passed_deviations(), opened);
    reader.usage().expect("a count");
    let last = reader.passed_deviations().findings().last();
    let last = last.expect("a finding");
    assert_eq!(last.category, "allocation table");
    assert!(last.detail.starts_with("the allocation table is read from"));
}

/// A link of a file's chain leaves in doubt every cluster past it, whichever part is read first,
/// and its directory entry leaves all of it.
#[test]
fn a_listed_link_of_a_fat_files_chain_leaves_what_is_past_it_in_doubt() {
    let image = fat16();
    let sector = SECTOR as u64;
    let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
    let long = clusters(&mut volume, "/long");
    let size = u64::from(volume.lookup(b"/long").expect("a file").size);
    let parts = |bad: &[(u64, u64)]| {
        let read = fat(&image, ReadPolicy::Lenient, bad).expect("a lenient read");
        read.bad.get("/long").cloned().unwrap_or_default()
    };
    let at = link(&volume, long[7]);
    let past = 8 * sector;
    let everywhere = in_both(&image, at, 1);
    assert_eq!(parts(&everywhere), [(past, size - past)]);
    let last = link(&volume, long[long.len() - 1]);
    let ends = in_both(&image, last, 2);
    assert_eq!(parts(&ends), [], "the mark that ends the chain");
    let entry = place(&image, b"LONG       ");
    assert_eq!(parts(&[(entry + 28, 4)]), [(0, size)]);

    let mut volume = open_fat(&image, ReadPolicy::Lenient, &everywhere).expect("open");
    let node = volume.lookup(b"/long").expect("a file");
    let mut buf = [0u8; 100];
    // Forward, back over the link, and forward again.
    for (offset, doubted) in [
        (past + 900, true),
        (past + 5000, true),
        (0, false),
        (past, true),
    ] {
        volume.read_into(&node, offset, &mut buf).expect("a read");
        let met = volume.passed_deviations().bad_content().iter();
        let met: Vec<_> = met.map(|part| (part.offset, part.length)).collect();
        let want = if doubted {
            vec![(offset, 100)]
        } else {
            Vec::new()
        };
        assert_eq!(met, want, "{offset}");
    }
    let taken = volume.passed_deviations().bad_bytes().bytes();
    assert_eq!(taken, 1, "the listed byte alone");
}

/// Each sector of the first allocation table, blanked and listed, costs no file, since the second
/// table holds the same. Listed in both, it is in doubt.
#[test]
fn a_listed_sector_of_the_first_fat_is_read_from_the_second() {
    let small = fat::FatTypeRequest::Exactly(fat::FatType::Fat12);
    let deleted_too = deleted(fat16(), &[("/long", b"LONG       ")]);
    for (what, image, read) in [
        ("FAT12", volume(small, 1440 << 10), fat as Reading),
        ("FAT16", fat16(), fat),
        (
            "FAT32",
            volume(fat::FatTypeRequest::UndersizedFat32, 4 << 20),
            fat,
        ),
        ("FAT16's deleted files", deleted_too, fat_deleted),
    ] {
        let sound = read(&image, ReadPolicy::Strict, &[]).expect("it reads");
        let first = tables(&image).swap_remove(0);
        let used = first
            .step_by(SECTOR)
            .filter(|at| image[*at..at + SECTOR] != [0; SECTOR]);
        let mut sectors = 0;
        for at in used {
            sectors += 1;
            let everywhere = in_both(&image, at as u64, SECTOR as u64);
            let mut damaged = image.clone();
            damaged[at..at + SECTOR].fill(0);
            for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
                let given = read(&damaged, policy, &everywhere[..1]).expect("it reads");
                assert_eq!(given.entries, sound.entries, "{what}: {at}");
                assert!(given.bad.is_empty() && given.taken.is_empty(), "{what}");
                assert_eq!(given.said, [""; 0], "{what}: {at}");
            }
            // The second table's own sector in the list is one that nothing reads.
            let given = read(&image, ReadPolicy::Strict, &everywhere[1..]).expect("it reads");
            assert_eq!(given.entries, sound.entries, "{what}: {at}");

            let given = read(&image, ReadPolicy::Lenient, &everywhere).expect("it reads");
            let doubted = !given.bad.is_empty() || !given.said.is_empty();
            assert!(doubted, "{what}: {at} is in the list twice");
            assert!(read(&image, ReadPolicy::Strict, &everywhere).is_err());
        }
        assert!(sectors > 1, "{what}: {sectors}");
    }
}

/// What a copy was read in place of is counted, by a listing, a read of a file and a count of what
/// is free, and the state the volume was left in is read from it as well.
#[test]
fn what_the_second_fat_was_read_in_place_of_is_counted() {
    let mut image = fat16();
    let (at, inner) = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let many = clusters(&mut volume, "/many");
        let long = clusters(&mut volume, "/long");
        assert!(!volume.volume_dirty() && !volume.media_failure());
        (link(&volume, long[3]), link(&volume, many[2]))
    };
    let first = tables(&image)[0].start as u64;
    let spared = |image: &[u8], bad, read: &dyn Fn(&mut Volume<'_>)| {
        let mut volume = open_fat(image, ReadPolicy::Strict, bad).expect("open");
        read(&mut volume);
        assert!(volume.passed_deviations().is_empty(), "nothing is in doubt");
        let spared = volume.passed_deviations().spared_bytes().iter();
        let spared: Vec<_> = spared.map(|range| (range.offset, range.length)).collect();
        spared
    };
    let file = |volume: &mut Volume<'_>| {
        let node = volume.lookup(b"/long").expect("a file");
        volume.read_data(&node).expect("its content");
    };
    let listing = |volume: &mut Volume<'_>| {
        let node = volume.lookup(b"/many").expect("a directory");
        volume.read_dir(&node).expect("a listing");
    };
    let free = |volume: &mut Volume<'_>| {
        volume.usage().expect("a count");
    };
    let bad = [(at, 2), (inner, 2)];
    assert_eq!(spared(&image, &bad, &file), [(at, 2)]);
    assert_eq!(spared(&image, &bad, &listing), [(inner, 2)]);
    let both = joined(bad.iter().map(|&(at, len)| at..at + len));
    assert_eq!(spared(&image, &bad, &free), both);
    // A scan is of the live table.
    let scan = |volume: &mut Volume<'_>| assert!(volume.scan().is_clean());
    assert_eq!(spared(&image, &bad, &scan), []);

    // A blank second entry would say that the volume was in use and that its medium failed.
    let kept = image.clone();
    let sector = |n: usize| first as usize + n * SECTOR..first as usize + (n + 1) * SECTOR;
    image[sector(0)].fill(0);
    let volume = open_fat(&image, ReadPolicy::Strict, &[(first, SECTOR as u64)]).expect("open");
    assert!(!volume.volume_dirty() && !volume.media_failure());

    // A scan says what the first table holds, which a list does not change.
    for blank in [0, 1] {
        image = kept.clone();
        image[sector(blank)].fill(0);
        let scanned = |bad: &[(u64, u64)]| {
            let mut volume = open_fat(&image, ReadPolicy::Lenient, bad).expect("open");
            volume.scan().anomalies().to_vec()
        };
        let found = scanned(&[]);
        assert!(found.len() > 1, "{found:?}");
        let bad = [(sector(blank).start as u64, SECTOR as u64)];
        assert_eq!(scanned(&bad), found, "sector {blank}");
    }
}

/// A sector of the first table that the source fails in is not read where the list has it, whether
/// for an entry, for the volume's state, or to hold the second table to the first.
#[test]
fn a_listed_sector_of_the_first_fat_that_does_not_read_costs_nothing() {
    let image = fat16();
    let table = tables(&image)[0].start;
    let sound = fat(&image, ReadPolicy::Strict, &[]).expect("it reads");
    // In front of the volume, what puts the table's first sector where a block begins.
    let base = util::BAD_BLOCK as usize - table;
    let mut disk = vec![0; base];
    disk.extend(&image);
    for block in [1, 2, 3] {
        let bad = [(block * util::BAD_BLOCK, util::BAD_BLOCK)];
        for policy in [ReadPolicy::Lenient, ReadPolicy::Strict] {
            let (source, _) = util::BadBlock::new(Cursor::new(&disk[..]), Some(block));
            let options = fat::OpenOptions::new()
                .base(base as u64)
                .policy(policy)
                .bad_ranges(listed(&bad));
            let mut volume = fat::Reader::open_with(source, &options)
                .unwrap_or_else(|e| panic!("block {block}, {policy:?}: {e}"));
            let given = entries(&mut volume, &mut BTreeMap::new());
            let given = given.unwrap_or_else(|e| panic!("block {block}, {policy:?}: {e}"));
            assert_eq!(given, sound.entries, "block {block}, {policy:?}");
            assert!(volume.passed_deviations().is_empty());
        }
    }
}

/// What a file's chain was followed through is not said of the next file read, where that has no
/// chain to follow.
#[test]
fn what_one_files_chain_rests_on_is_not_held_against_the_next() {
    let image = fat16();
    let link = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let long = clusters(&mut volume, "/long");
        link(&volume, long[3])
    };
    let mut volume =
        open_fat(&image, ReadPolicy::Lenient, &in_both(&image, link, 2)).expect("open");
    let mut next = volume.lookup(b"/short").expect("a file");
    let past = volume.layout().clusters + 2;
    for storage in [fat::Storage::Chain(past), fat::Storage::None] {
        let long = volume.lookup(b"/long").expect("a file");
        volume.read_data(&long).expect("its content");
        assert!(!volume.passed_deviations().bad_content().is_empty());
        next.storage = storage;
        volume.read_data(&next).expect("zeros");
        let doubted = volume.passed_deviations().bad_content();
        assert!(doubted.is_empty(), "{storage:?}: {doubted:?}");
    }

    let image = fragmented(exfat_volume());
    let places = Places::of(&image);
    let mut volume = open_exfat(&image, ReadPolicy::Strict, &[]).expect("open");
    let long = volume.lookup(b"/long").expect("a file");
    let start = long.storage.first_cluster().expect("a cluster");
    let link = places.link(places.chain(&image, start)[3]) as u64;
    let mut volume = open_exfat(&image, ReadPolicy::Lenient, &[(link, 4)]).expect("open");
    let mut next = volume.lookup(b"/short").expect("a file");
    volume.read_data(&long).expect("its content");
    assert!(!volume.passed_deviations().bad_content().is_empty());
    next.storage = exfat::Storage::Chain(places.0.cluster_count + 2);
    volume.read_data(&next).expect("zeros");
    let doubted = volume.passed_deviations().bad_content();
    assert!(doubted.is_empty(), "{doubted:?}");
}

/// Of many ranges in what a volume says is free, a read of the deleted files keeps the first, and
/// its account says that there are more.
#[test]
fn an_account_of_a_deleted_file_says_where_it_holds_fewer_ranges_than_there_are() {
    // Every other byte of what says that the clusters of `/long` are free.
    let every_other = |at: u64, len: u64| (0..len).step_by(2).map(move |n| (at + n, 1));
    let image = deleted(fat16(), &[("/long", b"LONG       ")]);
    let first = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        let walk = volume.walk_deleted().expect("a walk");
        let run = walk.entries()[0].entry.run.expect("a run");
        assert_eq!(run.clusters, 293);
        link(&volume, run.first)
    };
    for (len, more) in [(2 * 293, true), (100, false)] {
        let [here, there] = in_both(&image, first, len);
        let bad: Vec<_> = [here, there]
            .into_iter()
            .flat_map(|(at, len)| every_other(at, len))
            .collect();
        let mut volume = open_fat(&image, ReadPolicy::Lenient, &bad).expect("open");
        volume.walk_deleted().expect("a walk");
        let met = volume.passed_deviations().bad_bytes();
        assert_eq!(met.has_more(), more, "{len} bytes");
        assert_eq!(met.len() as u64, (len / 2).min(100), "{len} bytes");
    }

    // A bit a cluster, so a file of 1,600 clusters and more.
    let size = 8 << 20;
    let tree = TreeBuilder::new().file("/long", vec![7; 1 << 20], Metadata::new(0o644, TIME));
    let plan = exfat::PlanRequest::new(size).cluster_size(exfat::ClusterSize::Bytes(512));
    let options = exfat::FormatOptions::new(0x1234_abcd).plan(plan);
    let image = exfat::format(tree, size, options).expect("format");
    let image = exfat_without(image.into_bytes(), &["long"]);
    let places = Places::of(&image);
    let mut volume = open_exfat(&image, ReadPolicy::Strict, &[]).expect("open");
    let walk = volume.walk_deleted().expect("a walk");
    let run = walk.entries()[0].entry.run.expect("a run");
    let at = places.cluster(places.0.bitmap_cluster) as u64 + u64::from(run.first - 2) / 8;
    for (len, more) in [(2 * 110, true), (100, false)] {
        let bad: Vec<_> = every_other(at, len).collect();
        let mut volume = open_exfat(&image, ReadPolicy::Lenient, &bad).expect("open");
        volume.walk_deleted().expect("a walk");
        let met = volume.passed_deviations().bad_bytes();
        assert_eq!(met.has_more(), more, "{len} bytes");
        assert_eq!(met.len() as u64, (len / 2).min(100), "{len} bytes");
    }
}

/// A FAT12 entry whose two bytes are in two sectors is read from a copy that has both.
#[test]
fn a_fat12_entry_over_two_sectors_is_read_from_one_copy_whole() {
    let long: Vec<u8> = (0..400_000u32).map(|n| (n % 251 + 1) as u8).collect();
    let tree = TreeBuilder::new().file("/long", long, Metadata::new(0o644, TIME));
    let plan = fat::PlanRequest::new(1440 << 10).cluster_size(fat::ClusterSize::Sectors(1));
    let options = fat::FormatOptions::new(0x1234_abcd, TIME).plan(plan);
    let image = fat::format(tree, 1440 << 10, options).expect("format");
    let image = image.into_bytes();
    let [first, second] = &tables(&image)[..] else {
        panic!("two tables")
    };
    // The entry for cluster 341 is in the last byte of the first sector and the first of the next.
    let (cluster, last) = (341u32, first.start + SECTOR - 1);
    let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
    let chain = clusters(&mut volume, "/long");
    assert!(chain.contains(&cluster), "the entry is one of a chain");
    assert_eq!(volume.layout().fat_type, fat::FatType::Fat12);
    let sound = fat(&image, ReadPolicy::Strict, &[]).expect("it reads");
    for half in [last, last + 1] {
        let mut damaged = image.clone();
        damaged[half] = !damaged[half];
        let bad = [(half as u64, 1)];
        let given = fat(&damaged, ReadPolicy::Strict, &bad).expect("it reads");
        assert_eq!(given.entries, sound.entries, "{half}");
    }
    // Half of it listed in each copy, no copy has it whole.
    let halves = [(last as u64, 1), ((second.start + SECTOR) as u64, 1)];
    let given = fat(&image, ReadPolicy::Lenient, &halves).expect("it reads");
    assert_eq!(given.entries, sound.entries);
    assert_eq!(given.taken, halves[..1], "the live table's own");
    assert_eq!(given.bad.keys().collect::<Vec<_>>(), ["/long"]);
}

/// With mirroring off one table is live, and what another holds is no copy of it.
#[test]
fn a_fat_table_that_is_not_mirrored_is_read_from_the_live_copy_alone() {
    let mut image = volume(fat::FatTypeRequest::UndersizedFat32, 4 << 20);
    let long = {
        let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
        clusters(&mut volume, "/long")
    };
    let sound = fat(&image, ReadPolicy::Strict, &[]).expect("it reads");
    // The extended flags: mirroring off, and which table is live.
    for live in [0u8, 1] {
        image[40] = 0x80 | live;
        let table = &tables(&image)[usize::from(live)];
        let at = table.start as u64 + u64::from(long[5]) * 4;
        let given = fat(&image, ReadPolicy::Lenient, &[(at, 4)]).expect("it reads");
        assert_eq!(given.entries, sound.entries);
        assert_eq!(given.taken, [(at, 4)], "table {live}");
        assert_eq!(given.bad.keys().collect::<Vec<_>>(), ["/long"]);
        assert!(fat(&image, ReadPolicy::Strict, &[(at, 4)]).is_err());
    }
}

/// A second table that says otherwise than the first where neither is listed is one a driver did
/// not keep, and a read that takes it in place of the first says so.
#[test]
fn a_second_fat_that_differs_outside_the_list_is_said_to_where_it_is_read() {
    for request in [
        fat::FatTypeRequest::Exactly(fat::FatType::Fat16),
        fat::FatTypeRequest::UndersizedFat32,
    ] {
        let image = volume(request, 5 << 20);
        let (long, wide) = {
            let mut volume = open_fat(&image, ReadPolicy::Strict, &[]).expect("open");
            let wide = match volume.layout().fat_type {
                fat::FatType::Fat32 => 4,
                _ => 2,
            };
            (clusters(&mut volume, "/long"), wide)
        };
        let [first, second] = &tables(&image)[..] else {
            panic!("two tables")
        };
        let (first, second) = (first.start as u64, second.start as u64);
        let entry = |table: u64, cluster: u32| table + u64::from(cluster) * wide;
        let bad = |table, cluster| (entry(table, cluster), wide);
        let said = |image: &[u8], list: &[(u64, u64)]| {
            let volume = open_fat(image, ReadPolicy::Lenient, list).expect("open");
            let findings = volume.passed_deviations().findings().iter();
            let findings: Vec<_> = findings.map(|found| found.detail.to_string()).collect();
            let strict = open_fat(image, ReadPolicy::Strict, list);
            assert_eq!(strict.is_ok(), findings.is_empty());
            if let Err(e) = strict {
                assert!(matches!(e, fat::ReadError::TableMismatch { .. }), "{e}");
            }
            findings
        };
        let (old, read) = (long[20], long[5]);
        let mut stale = image.clone();
        stale[entry(second, old) as usize] ^= 1;
        let want = format!(
            "file allocation table 1 holds {:#x} for cluster {old} where table 0 holds {:#x}, and \
             table 1 is read where bad ranges take in table 0, so what is read by it may be out of \
             date",
            long[21] ^ 1,
            long[21]
        );
        assert_eq!(said(&stale, &[bad(first, read)]), [want]);
        // It is not read, or what differs is in the list itself.
        assert_eq!(said(&stale, &[]), [""; 0]);
        assert_eq!(said(&stale, &[bad(second, read)]), [""; 0]);
        assert_eq!(
            said(&stale, &[bad(first, read), bad(second, read)]),
            [""; 0]
        );
        assert_eq!(said(&stale, &[bad(first, read), bad(first, old)]), [""; 0]);
        assert_eq!(said(&stale, &[bad(first, read), bad(second, old)]), [""; 0]);

        // The first two entries are no cluster's, and neither are the top four bits of a FAT32 one.
        let mut same = image.clone();
        same[entry(second, 0) as usize..][..2 * wide as usize].fill(0);
        if wide == 4 {
            same[entry(second, old) as usize + 3] |= 0xF0;
        }
        assert_eq!(said(&same, &[bad(first, read)]), [""; 0]);
        // Nor does it matter that the second is wrong in them where they alone are read there.
        assert_eq!(said(&stale, &[bad(first, 1)]), [""; 0]);
    }
}

/// The sector a FAT32 volume keeps its counts in is asked about by who reads it.
#[test]
fn a_listed_information_sector_is_named_by_a_read_of_it() {
    let image = volume(fat::FatTypeRequest::UndersizedFat32, 4 << 20);
    let bad = [(SECTOR as u64, SECTOR as u64)];
    let mut volume = open_fat(&image, ReadPolicy::Lenient, &bad).expect("open");
    entries(&mut volume, &mut BTreeMap::new()).expect("the tree reads");
    assert!(volume.passed_deviations().is_empty(), "no read of a tree");
    volume.info_sector().expect("a sector").expect("a FAT32");
    let findings = volume.passed_deviations().findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].category, "information sector");
    let mut volume = open_fat(&image, ReadPolicy::Strict, &bad).expect("open");
    assert!(volume.info_sector().is_err());
}

macro_rules! kernel_fat {
    ($($name:ident: $fixture:literal),* $(,)?) => {$(
        #[test]
        fn $name() {
            let sparse = include_bytes!(concat!("fixtures/", $fixture, ".sparse"));
            hold_fat($fixture, util::unsparse(sparse), fat, 40);
        }
    )*};
}

kernel_fat! {
    nothing_read_of_a_kernels_fat12_is_silent: "fat12-kernel-unclean",
    nothing_read_of_a_kernels_fat16_is_silent: "fat16-kernel-unclean",
    nothing_read_of_a_kernels_fat32_is_silent: "fat32-kernel-unclean",
}

/// An exFAT volume of small clusters, its root over several of them.
fn exfat_volume() -> Vec<u8> {
    let size = 8 << 20;
    let mut tree = plain_tree();
    for n in 0..58 {
        let name = format!("/one of the root's own {n:02}");
        tree = tree.file(name, vec![b'r'; n], Metadata::new(0o644, TIME));
    }
    let plan = exfat::PlanRequest::new(size).cluster_size(exfat::ClusterSize::Bytes(512));
    let options = exfat::FormatOptions::new(0x1234_abcd).plan(plan);
    let image = exfat::format(tree, size, options).expect("format");
    image.into_bytes()
}

/// Where an exFAT volume keeps things, in bytes of the image.
#[derive(Clone, Copy)]
struct Places(exfat::ExfatLayout);

impl Places {
    fn of(image: &[u8]) -> Self {
        let volume = open_exfat(image, ReadPolicy::Lenient, &[]).expect("open");
        Self(*volume.layout())
    }

    fn cluster(&self, n: u32) -> usize {
        self.0.cluster_start_byte(n).expect("a cluster") as usize
    }

    fn link(&self, n: u32) -> usize {
        self.0.fat_entry_byte(n).expect("a table entry") as usize
    }

    /// The clusters the table chains from `first`.
    fn chain(&self, image: &[u8], first: u32) -> Vec<u32> {
        let mut out = vec![first];
        loop {
            let at = self.link(out[out.len() - 1]);
            let next = image[at..].first_chunk().copied().map(u32::from_le_bytes);
            match next.expect("an entry") {
                u32::MAX => return out,
                next => out.push(next),
            }
        }
    }
}

/// The checksum of an entry set, over all of it but the two bytes that hold it.
fn set_checksum(set: &[u8]) -> u16 {
    let held = set.iter().enumerate().filter(|(n, _)| !matches!(n, 2 | 3));
    held.fold(0u16, |sum, (_, &byte)| {
        sum.rotate_right(1).wrapping_add(u16::from(byte))
    })
}

/// Where each file's entry set is in `image`, each in one piece, with its name.
fn sets(image: &[u8]) -> Vec<(std::ops::Range<usize>, String)> {
    let starts = (0..image.len() - 32).step_by(32);
    let starts = starts.filter(|&at| image[at] == 0x85 && image[at + 32] == 0xc0);
    let sets = starts.map(|at| at..at + 32 * (1 + usize::from(image[at + 1])));
    let sets = sets.filter(|set| {
        let set = &image[set.clone()];
        set_checksum(set) == u16::from_le_bytes([set[2], set[3]])
    });
    sets.map(|set| {
        let slots = image[set.start + 64..set.end].chunks(32);
        let units = slots.flat_map(|slot| slot[2..].chunks(2));
        let units: Vec<u16> = units.map(|u| u16::from_le_bytes([u[0], u[1]])).collect();
        let len = usize::from(image[set.start + 32 + 3]);
        (set, String::from_utf16(&units[..len]).expect("a name"))
    })
    .collect()
}

/// Where the entry set of `name` is.
fn set_of(image: &[u8], name: &str) -> std::ops::Range<usize> {
    let mut found = sets(image).into_iter().filter(|(_, held)| held == name);
    let (set, _) = found.next().expect("a set");
    assert!(found.next().is_none(), "one set has the name");
    set
}

/// `image`, one that keeps each file and directory in one run, with each run's clusters the other
/// way round and a chain through the table to say so: what the format allows and no formatter
/// writes.
fn fragmented(mut image: Vec<u8>) -> Vec<u8> {
    let places = Places::of(&image);
    let per = places.0.bytes_per_cluster as usize;
    let mut runs = Vec::new();
    for (set, _) in sets(&image) {
        let stream = &mut image[set.start + 32..set.start + 64];
        let first = u32::from_le_bytes(stream[20..24].try_into().expect("four"));
        let len = u64::from_le_bytes(stream[24..32].try_into().expect("eight"));
        if len == 0 {
            continue;
        }
        let clusters = len.div_ceil(per as u64) as u32;
        // The flag that says the table holds no chain for it.
        stream[1] &= !2;
        stream[20..24].copy_from_slice(&(first + clusters - 1).to_le_bytes());
        let sum = set_checksum(&image[set.clone()]).to_le_bytes();
        image[set.start + 2..set.start + 4].copy_from_slice(&sum);
        runs.push((first, clusters));
    }
    // Last, since a directory's clusters hold the sets.
    for (first, clusters) in runs {
        let run = places.cluster(first)..places.cluster(first) + clusters as usize * per;
        let turned: Vec<u8> = image[run.clone()].rchunks(per).flatten().copied().collect();
        image[run].copy_from_slice(&turned);
        for n in 0..clusters {
            let next = if n == 0 { u32::MAX } else { first + n - 1 };
            let at = places.link(first + n);
            image[at..at + 4].copy_from_slice(&next.to_le_bytes());
        }
    }
    let mut volume = open_exfat(&image, ReadPolicy::Strict, &[]).expect("open");
    let report = volume.scan();
    assert!(report.is_clean() && !report.bad_ranges_unasked());
    image
}

#[test]
fn nothing_an_exfat_read_rests_on_is_silent() {
    hold("exFAT", exfat_volume(), exfat, 80);
}

#[test]
fn nothing_a_read_of_chained_exfat_streams_rests_on_is_silent() {
    hold("exFAT in chains", fragmented(exfat_volume()), exfat, 80);
}

#[test]
fn nothing_read_of_a_kernels_exfat_is_silent() {
    let sparse = include_bytes!("fixtures/exfat-kernel-unclean.sparse");
    hold("exfat-kernel-unclean", util::unsparse(sparse), exfat, 40);
}

/// `image` with the files and directories named `names` deleted as a driver does it: the in-use
/// bit of each entry of its set, and the bit of each cluster of its run in the bitmap.
fn exfat_without(mut image: Vec<u8>, names: &[&str]) -> Vec<u8> {
    let places = Places::of(&image);
    let bitmap = places.cluster(places.0.bitmap_cluster);
    for name in names {
        let set = set_of(&image, name);
        let stream = &image[set.start + 32..];
        let first = u32::from_le_bytes(stream[20..24].try_into().expect("four"));
        let len = u64::from_le_bytes(stream[24..32].try_into().expect("eight"));
        for cluster in first..first + len.div_ceil(512) as u32 {
            let bit = cluster as usize - 2;
            image[bitmap + bit / 8] &= !(1 << (bit % 8));
        }
        for slot in set.step_by(32) {
            image[slot] &= 0x7f;
        }
    }
    image
}

#[test]
fn nothing_a_read_of_an_exfat_volumes_deleted_files_rests_on_is_silent() {
    let image = exfat_without(exfat_volume(), &["long", "one", "most", "inner"]);
    let sound = exfat_deleted(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    assert_eq!(sound.entries.len(), 4, "{:?}", sound.entries.keys());
    hold("exFAT's deleted files", image, exfat_deleted, 80);
}

/// The names in directory `path` of an exFAT volume that a lenient read gives.
fn exfat_names(image: &[u8], path: &str, bad: &[(u64, u64)]) -> Vec<String> {
    let mut volume = open_exfat(image, ReadPolicy::Lenient, bad).expect("open");
    let node = volume.lookup(path.as_bytes()).expect("a directory");
    let names = volume.read_dir(&node).expect("a listing").into_iter();
    names
        .map(|entry| String::from_utf8(entry.name).expect("a name"))
        .collect()
}

/// A sector of zeros in an exFAT directory takes the names that had a slot in it and no other,
/// where it is listed: in the root, in a directory of one run, and in one that is a chain.
#[test]
fn an_exfat_directory_is_read_past_an_end_mark_in_the_list() {
    let written = exfat_volume();
    for (what, image) in [
        ("chained", fragmented(written.clone())),
        ("in runs", written),
    ] {
        let places = Places::of(&image);
        let sets = sets(&image);
        for path in ["/", "/many"] {
            let sound = exfat_names(&image, path, &[]);
            let sectors: Vec<usize> = {
                let mut volume = open_exfat(&image, ReadPolicy::Strict, &[]).expect("open");
                let node = volume.lookup(path.as_bytes()).expect("a directory");
                let first = node.storage.first_cluster().expect("a cluster");
                let chain = match node.storage {
                    exfat::Storage::Chain(_) => places.chain(&image, first),
                    _ => (first..first + node.data_length.div_ceil(512) as u32).collect(),
                };
                chain.into_iter().map(|n| places.cluster(n)).collect()
            };
            assert!(sectors.len() > 4, "{what}: {path}");
            for (index, &at) in sectors.iter().enumerate() {
                let mut damaged = image.clone();
                damaged[at..at + SECTOR].fill(0);
                // `sets` finds a set that lies in one piece of the image, so the names it has none
                // for are those that a chain takes from one cluster to another.
                let held = |name: &String| sets.iter().find(|(_, held)| held == name);
                let given = exfat_names(&damaged, path, &[(at as u64, SECTOR as u64)]);
                let unlisted = exfat_names(&damaged, path, &[]);
                assert!(sound.starts_with(&unlisted), "{what}: {path}: {index}");
                assert!(unlisted.len() <= given.len(), "{what}: {path}: {index}");
                for name in &sound {
                    let Some((set, _)) = held(name) else { continue };
                    let apart = set.end <= at || at + SECTOR <= set.start;
                    assert_eq!(
                        given.contains(name),
                        apart,
                        "{what}: {path}: {index}: {name}"
                    );
                }
                assert!(given.iter().all(|name| sound.contains(name)));
                let lost = sound.len() - given.len();
                assert!(lost <= 6, "{what}: {path}: {index}: {lost} names lost");
            }
        }
    }
}

/// The first marker outside the list ends an exFAT directory, and it is the first byte of the slot
/// that is asked about.
#[test]
fn an_exfat_directory_ends_at_the_first_mark_the_list_leaves() {
    let mut image = exfat_volume();
    let most = set_of(&image, "most");
    let mark = most.end;
    // A whole set two slots past the marker, which no read gives out.
    let mut stale = image[most].to_vec();
    stale[64 + 2..64 + 10].copy_from_slice(b"g\0o\0n\0e\0");
    let hash = "GONE".encode_utf16().flat_map(u16::to_le_bytes);
    let hash = hash.fold(0u16, |sum, byte| {
        sum.rotate_right(1).wrapping_add(u16::from(byte))
    });
    stale[32 + 4..32 + 6].copy_from_slice(&hash.to_le_bytes());
    let sum = set_checksum(&stale);
    stale[2..4].copy_from_slice(&sum.to_le_bytes());
    image[mark + 64..mark + 64 + stale.len()].copy_from_slice(&stale);
    let mark = mark as u64;
    for (bad, want) in [
        (vec![], vec!["most"]),
        (vec![(mark, 1)], vec!["most"]),
        (vec![(mark + 1, 31), (mark + 33, 31)], vec!["most"]),
        (vec![(mark, 1), (mark + 32, 1)], vec!["most", "gone"]),
        (vec![(mark, 64)], vec!["most", "gone"]),
    ] {
        assert_eq!(exfat_names(&image, "/inner", &bad), want, "{bad:?}");
    }
    let read = exfat(&image, ReadPolicy::Lenient, &[(mark + 32, 1)]).expect("a lenient read");
    assert_eq!(read.taken, [], "what is past the end is not asked about");
}

/// What an exFAT root describes, and the deleted files of a directory, are looked for past a mark
/// in the list.
#[test]
fn an_exfat_root_and_deleted_files_are_read_past_an_end_mark_in_the_list() {
    let mut image = exfat_volume();
    let root = Places::of(&image).0.first_cluster_of_root;
    let root = Places::of(&image).cluster(root);
    // The slot in front of the bitmap's and the up-case table's.
    let bitmap = (root..).step_by(32).find(|&at| image[at] == 0x81);
    assert!(bitmap.expect("a bitmap") > root);
    image[root..root + 32].fill(0);
    let mut volume = open_exfat(&image, ReadPolicy::Lenient, &[(root as u64, 32)]).expect("open");
    let said = findings(volume.passed_deviations());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].1.contains("the directory's storage"), "{said:?}");
    volume.usage().expect("the bitmap is there to count");
    let volume = open_exfat(&image, ReadPolicy::Lenient, &[]).expect("open");
    assert!(findings(volume.passed_deviations()).len() > 1);

    // Three deleted files, a slot of the first of which is lost.
    let name = |n: u32| format!("a name long enough to take three slots {n:03}");
    let names = [name(3), name(4), name(5)];
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let sound = exfat_volume();
    let lost = set_of(&sound, names[0]).start as u64 + 64;
    let mut image = exfat_without(sound, &names);
    image[lost as usize..][..32].fill(0);
    let read = |image: &[u8], bad: &[(u64, u64)]| -> Vec<String> {
        let mut volume = open_exfat(image, ReadPolicy::Lenient, bad).expect("open");
        let node = volume.lookup(b"/many").expect("a directory");
        let deleted = volume.deleted(&node).expect("a listing").into_iter();
        deleted
            .map(|entry| String::from_utf8(entry.name).expect("a name"))
            .collect()
    };
    assert_eq!(read(&image, &[]), Vec::<String>::new());
    assert_eq!(read(&image, &[(lost, 32)]), names[1..]);

    // Lost from the end of the first name into the second, so that as many slots are left as the
    // first file's set has. They are two files' and make no name.
    let mut image = exfat_without(exfat_volume(), &names);
    let lost = lost + 64;
    image[lost as usize..][..128].fill(0);
    assert_eq!(read(&image, &[(lost, 128)]), names[2..]);
}

/// What is said of a read of `image` as a whole with `bad` listed, by category.
fn said_of_exfat(image: &[u8], bad: &[(u64, u64)]) -> Vec<(String, String)> {
    let mut reader = open_exfat(image, ReadPolicy::Lenient, bad).expect("open");
    entries(&mut reader, &mut BTreeMap::new()).expect("the tree reads");
    findings(reader.passed_deviations())
}

fn findings(passed: &PassedDeviations) -> Vec<(String, String)> {
    let findings = passed.findings().iter();
    findings
        .map(|finding| (finding.category.to_string(), finding.detail.to_string()))
        .collect()
}

/// What a finding says of `what`, read from the `len` listed bytes at `at`.
fn from(what: &str, at: usize, len: u64) -> String {
    format!(
        "{what} is read from the {len} bytes at {at} of the image, which are listed as bad: failed"
    )
}

/// Each record of an exFAT volume is called what it is, and a directory's says what may be missing
/// and from where.
#[test]
fn a_finding_says_which_record_of_an_exfat_volume_lies_in_the_list() {
    let mut image = exfat_volume();
    let places = Places::of(&image);
    let directory = |path: &str, what: &str, at: usize, len: u64| {
        let missing = "so files may be missing from this directory";
        let detail = format!("{path}: {}, {missing}", from(what, at, len));
        ("directory".to_string(), detail)
    };
    let (storage, own) = ("the directory's storage", "the directory's own entry");
    let chain = "the chain of the directory's clusters";
    let inner = set_of(&image, "inner").start;
    let mark = set_of(&image, "most").end;
    let root = places.chain(&image, places.0.first_cluster_of_root);
    assert!(root.len() > 4);
    let (step, last) = (places.link(root[1]), places.link(root[root.len() - 1]));
    let boot = ("boot region".to_string(), from("the boot sector", 5, 1));
    for ((at, len), want) in [
        ((5, 1), vec![boot]),
        // The boot region's other copy, which no read rests on.
        ((12 * SECTOR, SECTOR as u64), vec![]),
        // The attributes of a directory, and then its length.
        (
            (inner + 4, 1),
            vec![
                directory("/", storage, inner + 4, 1),
                directory("/inner", own, inner + 4, 1),
            ],
        ),
        (
            (inner + 32 + 24, 8),
            vec![
                directory("/", storage, inner + 32 + 24, 8),
                directory("/inner", own, inner + 32 + 24, 8),
            ],
        ),
        // Its name, which places nothing.
        (
            (inner + 64 + 2, 2),
            vec![directory("/", storage, inner + 64 + 2, 2)],
        ),
        // The mark that ends a directory, and nothing after it.
        ((mark, 1), vec![directory("/inner", storage, mark, 1)]),
        ((mark + 1, 300), vec![]),
        // Two links of the root's chain are one finding, which names the first.
        ((step, 8), vec![directory("/", chain, step, 4)]),
        // The last one, past the mark that ends the root.
        ((last, 4), vec![]),
    ] {
        let list = [(at as u64, len)];
        assert_eq!(said_of_exfat(&image, &list), want, "{list:?}");
        let strict = exfat(&image, ReadPolicy::Strict, &list);
        assert_eq!(strict.is_ok(), want.is_empty(), "{list:?}");
    }
    let taken = exfat(&image, ReadPolicy::Lenient, &[(step as u64, 8)]).expect("it reads");
    assert_eq!(taken.taken, [(step as u64, 8)], "both links are taken");

    // What the open said of the root, a read of it says in the same words.
    let list = [(inner as u64 + 4, 1)];
    let mut volume = open_exfat(&image, ReadPolicy::Lenient, &list).expect("open");
    let opened = findings(volume.passed_deviations());
    assert_eq!(opened, [directory("/", storage, inner + 4, 1)]);
    volume.lookup(b"/long").expect("a file");
    volume.read_dir(&volume.root()).expect("the root");
    assert_eq!(findings(volume.passed_deviations()), opened);

    // A scan is of the image as it stands.
    let bad = [(0, u64::MAX)];
    let mut reader = open_exfat(&image, ReadPolicy::Lenient, &bad).expect("open");
    let opened = reader.passed_deviations().clone();
    assert!(!opened.is_empty());
    let report = reader.scan();
    assert!(report.is_clean() && report.bad_ranges_unasked());
    assert_eq!(*reader.passed_deviations(), opened);

    // A root with no mark is as long as its chain, which its last link ends.
    let end = places.cluster(root[root.len() - 1]);
    for slot in (end..end + 512).step_by(32) {
        if image[slot] == 0 {
            image[slot] = 5;
        }
    }
    let want = [directory("/", chain, last, 4)];
    assert_eq!(said_of_exfat(&image, &[(last as u64, 4)]), want);

    // Any other directory is as long as its entry says, and its last link is not read.
    let image = fragmented(exfat_volume());
    let many = {
        let mut volume = open_exfat(&image, ReadPolicy::Strict, &[]).expect("open");
        let node = volume.lookup(b"/many").expect("a directory");
        places.chain(&image, node.storage.first_cluster().expect("a cluster"))
    };
    let link = places.link(many[3]);
    let want = [directory("/many", chain, link, 4)];
    assert_eq!(said_of_exfat(&image, &[(link as u64, 4)]), want);
    let last = places.link(many[many.len() - 1]);
    assert_eq!(said_of_exfat(&image, &[(last as u64, 4)]), []);
}

/// The two entries that place a file leave all of it in doubt, wherever each of them is. A link of
/// its chain leaves what is past it, and a run in one piece rests on no link.
#[test]
fn a_listed_link_of_an_exfat_files_chain_leaves_what_is_past_it_in_doubt() {
    let parts = |image: &[u8], path: &str, bad: &[(u64, u64)]| {
        let read = exfat(image, ReadPolicy::Lenient, bad).expect("a lenient read");
        read.bad.get(path).cloned().unwrap_or_default()
    };
    let sound = exfat_volume();
    let places = Places::of(&sound);
    let first = |image: &[u8], path: &str| {
        let mut volume = open_exfat(image, ReadPolicy::Strict, &[]).expect("open");
        let node = volume.lookup(path.as_bytes()).expect("a path");
        (node.storage.first_cluster().expect("a cluster"), node)
    };
    let run = first(&sound, "/long").0;
    let links = (places.link(run) as u64, 400);
    assert_eq!(parts(&sound, "/long", &[links]), []);

    let image = fragmented(sound);
    let (start, node) = first(&image, "/long");
    let (long, size) = (places.chain(&image, start), node.data_length);
    let at = places.link(long[7]) as u64;
    let past = 8 * 512;
    assert_eq!(parts(&image, "/long", &[(at, 1)]), [(past, size - past)]);
    let last = places.link(long[long.len() - 1]) as u64;
    assert_eq!(parts(&image, "/long", &[(last, 4)]), []);

    let mut volume = open_exfat(&image, ReadPolicy::Lenient, &[(at, 1)]).expect("open");
    let node = volume.lookup(b"/long").expect("a file");
    let mut buf = [0u8; 100];
    // Forward, back over the link, and forward again.
    for (offset, doubted) in [
        (past + 900, true),
        (past + 5000, true),
        (0, false),
        (past, true),
    ] {
        volume.read_into(&node, offset, &mut buf).expect("a read");
        let met = volume.passed_deviations().bad_content().iter();
        let met: Vec<_> = met.map(|part| (part.offset, part.length)).collect();
        let want = [(offset, 100)];
        assert_eq!(met, want[usize::from(!doubted)..], "{offset}");
    }

    // A set begun in the last slot of one cluster and ended in another, which is not the next.
    let many = places.chain(&image, first(&image, "/many").0);
    let slot = 99 * 5;
    assert_eq!(slot % 16, 15);
    let path = "/many/a name long enough to take three slots 099";
    let file = places.cluster(many[slot / 16]) + slot % 16 * 32;
    let stream = places.cluster(many[slot / 16 + 1]);
    assert_eq!((image[file], image[stream]), (0x85, 0xc0));
    assert_ne!(file + 32, stream);
    for (at, want) in [
        (file, vec![(0, 700)]),
        (stream, vec![(0, 700)]),
        (stream + 32, vec![]),
        (file + 32, vec![]),
    ] {
        assert_eq!(parts(&image, path, &[(at as u64, 32)]), want, "{at}");
    }
}

/// The up-case table is asked about where a name is found by its folding, and the bitmap where its
/// bits are counted.
#[test]
fn an_exfat_volumes_own_tables_are_asked_about_where_an_answer_rests_on_them() {
    let image = exfat_volume();
    let places = Places::of(&image);
    let upcase = places.cluster(places.0.upcase_cluster);
    assert!(
        places.0.upcase_bytes > 1024,
        "a table over several clusters"
    );
    let doubt = ", so whether two names are one is in doubt";
    let table = "the up-case table";
    for (at, len) in [
        (upcase + 600, 1),
        (places.link(places.0.upcase_cluster + 1), 4),
    ] {
        let list = [(at as u64, len)];
        assert_eq!(said_of_exfat(&image, &list), [], "a walk folds nothing");
        let read = |policy| open_exfat(&image, policy, &list).expect("open");
        let mut volume = read(ReadPolicy::Lenient);
        volume.lookup(b"/inner/most/one").expect("as it is spelled");
        assert!(volume.passed_deviations().is_empty());
        volume.lookup(b"/INNER/most/one").expect("folded");
        let want = format!("{}{doubt}", from(table, at, len));
        let want = [(table[4..].to_string(), want)];
        assert_eq!(findings(volume.passed_deviations()), want);
        let mut volume = read(ReadPolicy::Lenient);
        assert!(volume.lookup(b"/none").is_err());
        assert_eq!(findings(volume.passed_deviations()), want);
        let mut volume = read(ReadPolicy::Strict);
        volume.lookup(b"/inner/most/one").expect("as it is spelled");
        for path in [&b"/INNER/most/one"[..], b"/none"] {
            let refused = volume.lookup(path);
            assert!(matches!(refused, Err(exfat::ReadError::BadRange(_))));
        }
    }

    // What the bitmap takes in, by the part of it, and by the links that lead to its parts.
    assert!(
        places.0.bitmap_bytes.div_ceil(512) == 3,
        "a bitmap over three clusters"
    );
    let bitmap = places.0.bitmap_cluster;
    let (link, bytes) = (places.link(bitmap), places.0.bitmap_bytes);
    let from_here = places.cluster(bitmap);
    for (at, len, want) in [
        (from_here + 700, 1, true),
        (from_here + bytes as usize, 1, false),
        (link + 4, 4, true),
        (link + 8, 4, false),
    ] {
        let list = [(at as u64, len)];
        let mut volume = open_exfat(&image, ReadPolicy::Lenient, &list).expect("open");
        let _ = volume.scan();
        assert!(volume.passed_deviations().is_empty());
        volume.usage().expect("a count");
        let detail = from("the allocation bitmap", at, len);
        let said = [("allocation bitmap".to_string(), detail)];
        let met = findings(volume.passed_deviations());
        assert_eq!(met, said[usize::from(!want)..], "{at}");
        let mut volume = open_exfat(&image, ReadPolicy::Strict, &list).expect("open");
        assert_eq!(volume.usage().is_err(), want, "{at}");
    }

    // A deleted file asks for the bits of its own clusters.
    let image = exfat_without(image, &["long"]);
    let set = image
        .windows(8)
        .position(|w| w == *b"l\0o\0n\0g\0")
        .expect("the name")
        - 66;
    let first = u32::from_le_bytes(image[set + 52..set + 56].try_into().expect("four"));
    let bit = from_here + (first as usize - 2) / 8;
    let doubt = ", so whether the clusters of a deleted file are free is in doubt";
    for (at, want) in [(bit, true), (bit + 36, true), (bit + 38, false)] {
        let list = [(at as u64, 1)];
        let read = exfat_deleted(&image, ReadPolicy::Lenient, &list).expect("it reads");
        let detail = format!("{}{doubt}", from("the allocation bitmap", at, 1));
        assert_eq!(read.said, [detail][usize::from(!want)..], "{at}");
        let strict = exfat_deleted(&image, ReadPolicy::Strict, &list);
        assert_eq!(strict.is_err(), want, "{at}");
    }
    // Of a longer range, the part with those bits is what is named.
    let list = [(from_here as u64, places.0.bitmap_bytes)];
    let read = exfat_deleted(&image, ReadPolicy::Lenient, &list).expect("it reads");
    let long = u64::from_le_bytes(image[set + 56..set + 64].try_into().expect("eight"));
    let bits = first as usize - 2..first as usize - 2 + long.div_ceil(512) as usize;
    let len = bits.end.div_ceil(8) - bits.start / 8;
    let detail = format!("{}{doubt}", from("the allocation bitmap", bit, len as u64));
    assert_eq!(read.said, [detail]);
    assert_eq!(read.taken, [(bit as u64, len as u64)]);
}

fn open_btrfs<'a>(
    image: &'a [u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<btrfs::Reader<Cursor<&'a [u8]>>, btrfs::ReadError> {
    open_btrfs_from(Cursor::new(image), policy, bad)
}

fn open_btrfs_from<S: Read + Seek>(
    source: S,
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<btrfs::Reader<S>, btrfs::ReadError> {
    let options = ferrosys::OpenOptions::new()
        .policy(policy)
        .bad_ranges(listed(bad));
    btrfs::Reader::open_with(source, &options)
}

/// A btrfs filesystem's own tree.
fn btrfs(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_btrfs_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// A btrfs filesystem of tree blocks of `node` bytes, its metadata kept `metadata`, with one of
/// everything a record of its own is kept for and a subvolume.
fn btrfs_volume(node: u32, metadata: btrfs::Profile) -> Vec<u8> {
    btrfs_volume_of(tree(), node, metadata)
}

/// [`btrfs_volume`], of the files of `tree`.
fn btrfs_volume_of(tree: TreeBuilder, node: u32, metadata: btrfs::Profile) -> Vec<u8> {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(node))
        .metadata_profile(metadata);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME)
        .plan(plan)
        .subvolume(btrfs::SubvolumeRequest::new("/inner/most", [0x44; 16]));
    let image = btrfs::format(tree, size, options).expect("format");
    image.into_bytes()
}

#[test]
fn nothing_a_btrfs_read_rests_on_is_silent() {
    let kernels = [
        &include_bytes!("fixtures/btrfs-kernel-inline.sparse")[..],
        include_bytes!("fixtures/btrfs-kernel-unclean.sparse"),
    ];
    std::thread::scope(|s| {
        for node in [4096, 16384] {
            for metadata in [btrfs::Profile::Single, btrfs::Profile::Dup] {
                s.spawn(move || {
                    let image = btrfs_volume(node, metadata);
                    hold_btrfs(&format!("btrfs {node} {metadata:?}"), image);
                });
            }
        }
        for (n, sparse) in kernels.into_iter().enumerate() {
            s.spawn(move || hold_btrfs(&format!("kernel {n}"), util::unsparse(sparse)));
        }
    });
}

/// [`hold_mended`], over the blocks of a btrfs filesystem.
fn hold_btrfs(what: &str, image: Vec<u8>) {
    let blocks = util::btrfs_blocks(&image);
    assert!(blocks.len() > 8, "{what}: {blocks:?}");
    let sealed = Sealed {
        blocks: &blocks,
        seal: |block| {
            let sum = util::btrfs_checksum(block);
            block[..4].copy_from_slice(&sum);
        },
        copied: true,
    };
    hold_mended(what, image, btrfs, 80, &sealed);
}

/// The parts of files in doubt, by path.
type Parts = BTreeMap<String, Vec<(u64, u64)>>;

/// An item of a leaf: the tree the leaf is of, the item's key, and where its data is.
type Item = (u64, (u64, u8, u64), Range<usize>);

/// Every item of every leaf of a btrfs image, the first copy of each.
fn items(image: &[u8]) -> Vec<Item> {
    let long = |at: usize| u64::from_le_bytes(image[at..at + 8].try_into().expect("eight"));
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().expect("four"));
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for block in util::btrfs_blocks(image) {
        let (at, magic) = (block.start, &image[block.start + 64..][..8]);
        // The block's own address, its owner, how many items it holds, and its level.
        if magic == b"_BHRfS_M" || image[at + 100] != 0 || !seen.insert(long(at + 48)) {
            continue;
        }
        for n in 0..word(at + 96) as usize {
            let head = at + 101 + n * 25;
            let key = (long(head), image[head + 8], long(head + 9));
            let data = at + 101 + word(head + 17) as usize;
            let len = word(head + 21) as usize;
            out.push((long(at + 88), key, data..data + len));
        }
    }
    out
}

/// The records of a btrfs image, for a test to list one of.
struct Records {
    items: Vec<Item>,
    /// The inode each path names, a link's its own.
    inodes: BTreeMap<&'static str, u64>,
}

/// The tree of a filesystem's own files.
const FS_TREE: u64 = 5;
const INODE: u8 = 1;
const XATTR: u8 = 24;
const DIR_ITEM: u8 = 84;
const DIR_INDEX: u8 = 96;
const EXTENT_DATA: u8 = 108;
const EXTENT_CSUM: u8 = 128;
const ROOT_ITEM: u8 = 132;
const CHUNK_ITEM: u8 = 228;

impl Records {
    fn of(image: &[u8]) -> Self {
        let mut reader = open_btrfs(image, ReadPolicy::Strict, &[]).expect("open");
        let paths = ["/inner", "/long", "/short", "/quick"];
        let inodes = paths.map(|path| {
            let node = reader.lookup_no_follow(path.as_bytes()).expect("a path");
            (path, node.inode)
        });
        Self {
            items: items(image),
            inodes: inodes.into(),
        }
    }

    /// Where the first item of `kind` in `tree` is, of the object `id` where that is given.
    fn first(&self, tree: u64, id: Option<u64>, kind: u8) -> u64 {
        let wanted = |item: &&Item| {
            let (owner, (object, held, _), _) = **item;
            owner == tree && held == kind && id.is_none_or(|id| id == object)
        };
        self.items.iter().find(wanted).expect("an item").2.start as u64
    }

    /// Where the first item of `kind` that is kept for `path` is.
    fn at(&self, path: &str, kind: u8) -> u64 {
        self.first(FS_TREE, Some(self.inodes[path]), kind)
    }
}

/// What a lenient read of a btrfs filesystem's own tree says with `bad` listed: each finding's
/// category and text, and the parts of each file that are in doubt.
fn said_of_btrfs(image: &[u8], bad: &[(u64, u64)]) -> (Vec<(String, String)>, Parts) {
    let mut reader = open_btrfs(image, ReadPolicy::Lenient, bad).expect("open");
    let mut parts = Parts::new();
    entries(&mut reader, &mut parts).expect("the tree reads");
    (findings(reader.passed_deviations()), parts)
}

/// Each record of a btrfs filesystem is called what it is, and a directory's says what may be
/// missing and from where.
#[test]
fn a_finding_says_which_record_of_a_btrfs_lies_in_the_list() {
    let image = btrfs_volume(16384, btrfs::Profile::Single);
    let records = Records::of(&image);
    let missing = "so files may be missing from this directory";
    let item = |detail: String| ("item".to_string(), detail);
    let long = records.at("/long", EXTENT_DATA) as usize;
    let blocks = util::btrfs_blocks(&image);
    let leaf = blocks.iter().find(|block| block.contains(&long));
    let leaf = leaf.expect("the block of the record").start;
    let count = u32::from_le_bytes(image[leaf + 96..][..4].try_into().expect("four"));
    let (header, slack) = (leaf + 50, leaf + 101 + count as usize * 25);
    let none = || Parts::from([]);
    let short = |parts: &[(u64, u64)]| Parts::from([("/short".to_string(), parts.to_vec())]);
    let trees = |tree: &str, what: &str, at: u64| {
        let detail = format!("{tree}: {}", from(what, at as usize, 2));
        vec![item(detail)]
    };

    let inner = records.at("/inner", INODE);
    let index = records.at("/inner", DIR_INDEX);
    let own = records.at("/short", INODE);
    let inline = records.at("/short", EXTENT_DATA);
    let value = records.at("/short", XATTR) + 40;
    let target = records.at("/quick", EXTENT_DATA) + 21;
    let sums = records.first(7, None, EXTENT_CSUM);
    let root = records.first(1, Some(FS_TREE), ROOT_ITEM);
    let chunk = records.first(3, None, CHUNK_ITEM);
    let owner = records.inodes["/short"];
    let link = "the link's target";
    let block = |at: usize| {
        let what = from("a block of the tree", at, 2);
        let detail = format!("FS_TREE: {what}, so records of the tree may be missing");
        vec![("tree".to_string(), detail)]
    };
    for (at, findings, parts) in [
        (
            inner,
            vec![item(format!(
                "/inner: {}, {missing}",
                from("the inode", inner as usize, 2)
            ))],
            none(),
        ),
        (
            index,
            vec![item(format!(
                "/inner: {}, {missing}",
                from("the directory's storage", index as usize, 2)
            ))],
            none(),
        ),
        // The copy of an entry kept under its name's hash, which a walk only checks by.
        (records.at("/inner", DIR_ITEM), vec![], none()),
        (
            own,
            vec![item(format!(
                "/short: {}",
                from("the inode", own as usize, 2)
            ))],
            short(&[(0, 11)]),
        ),
        (
            value,
            trees(
                &format!("FS_TREE: inode {owner}"),
                "an extended attribute",
                value,
            ),
            none(),
        ),
        // What says where a short file's bytes are, and then two of the bytes.
        (inline, vec![], short(&[(0, 11)])),
        (inline + 21 + 4, vec![], short(&[(4, 2)])),
        (target, vec![], none()),
        (
            long as u64,
            vec![],
            Parts::from([("/long".to_string(), vec![(0, 400_000)])]),
        ),
        (
            sums,
            trees("CSUM_TREE", "the record of a file's checksums", sums),
            none(),
        ),
        (
            root,
            trees("ROOT_TREE", "a record of the tree", root),
            none(),
        ),
        (
            chunk,
            trees("CHUNK_TREE", "a record of the tree", chunk),
            none(),
        ),
        (header as u64, block(header), none()),
        // The last entry of the array that says where each item is.
        (slack as u64 - 2, block(slack - 2), none()),
        // Between a leaf's items and their data, where nothing is kept.
        (slack as u64, vec![], none()),
    ] {
        let list = [(at, 2)];
        let (mut said, bad) = said_of_btrfs(&image, &list);
        if at == target {
            let (category, detail) = said.pop().expect("a finding");
            assert_eq!(category, "item");
            assert!(detail.ends_with(&from(link, at as usize, 2)), "{detail}");
        }
        assert_eq!((said, bad.clone()), (findings.clone(), parts), "{list:?}");
        let sound = at != target && findings.is_empty() && bad.is_empty();
        let strict = btrfs(&image, ReadPolicy::Strict, &list);
        assert_eq!(strict.is_ok(), sound, "{list:?}");
    }

    // A lookup reads the copy under the name's hash, so it is asked about there.
    let hashed = [(records.at("/inner", DIR_ITEM), 2)];
    let mut reader = open_btrfs(&image, ReadPolicy::Lenient, &hashed).expect("open");
    reader.lookup(b"/inner/most").expect("a directory");
    let said = findings(reader.passed_deviations());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0]
            .1
            .contains("the directory's storage is read from the 2 bytes")
    );

    // A scan is of the image as it stands, and so is a check of a file's data.
    let mut reader = open_btrfs(&image, ReadPolicy::Lenient, &[(0, u64::MAX)]).expect("open");
    let file = reader.lookup(b"/long").expect("a file");
    let before = reader.passed_deviations().clone();
    assert!(!before.is_empty());
    for report in [reader.scan(), reader.scan_with_data()] {
        assert!(report.is_clean() && report.bad_ranges_unasked());
    }
    reader.verify_data(&file).expect("the data holds");
    assert_eq!(*reader.passed_deviations(), before);
}

/// A sector an imager left blank in a tree block leaves the block unreadable. The listed bytes are
/// named as what the block was refused for, and as what zeros stand for in a file it says where to
/// find.
#[test]
fn a_btrfs_block_the_list_left_unreadable_is_named_by_the_list() {
    let mut image = btrfs_volume(16384, btrfs::Profile::Single);
    let at = Records::of(&image).at("/long", EXTENT_DATA) / 512 * 512;
    image[at as usize..][..512].fill(0);
    let mut reader = open_btrfs(&image, ReadPolicy::Lenient, &[(at, 512)]).expect("open");
    // The block also holds the root's inode, so nothing is reached through it.
    let refused = entries(&mut reader, &mut Parts::new()).expect_err("the root does not read");
    assert!(refused.to_string().contains("checksum"), "{refused}");
    let said = findings(reader.passed_deviations());
    let block = from("a block of the tree", at as usize, 512);
    let want = format!("{block}, so records of the tree may be missing");
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said.contains(&("tree".to_string(), want)), "{said:?}");
    let own = said
        .iter()
        .filter(|(_, detail)| detail.contains("checksum"));
    assert_eq!(own.count(), 1, "what the block itself says: {said:?}");
    let strict = btrfs(&image, ReadPolicy::Strict, &[(at, 512)]).err();
    let strict = strict.expect("a strict read refuses");
    assert!(strict.contains(&block), "{strict}");
}

/// Where a block that says where a file's runs are does not read, the zeros that stand for them are in
/// doubt by the listed bytes under it.
#[test]
fn what_an_unreadable_btrfs_block_kept_from_a_file_is_in_doubt() {
    let kernels = [
        &include_bytes!("fixtures/btrfs-kernel-inline.sparse")[..],
        include_bytes!("fixtures/btrfs-kernel-unclean.sparse"),
    ];
    for sparse in kernels {
        zeros_are_in_doubt(util::unsparse(sparse));
    }
    // The attributes fill the block that holds the file's inode, so the record of its run is in
    // another.
    let mut tree = tree().file("/zzz", vec![b'z'; 40_000], Metadata::new(0o644, TIME));
    for name in ["user.a", "user.b", "user.c", "user.d"] {
        tree = tree.xattr(name, vec![b'v'; 1500]);
    }
    let image = btrfs_volume_of(tree, 4096, btrfs::Profile::Single);
    let changed = zeros_are_in_doubt(image);
    assert!(
        changed >= 40_000,
        "a file was read past a block it needed: {changed}"
    );
}

/// How many bytes of the files of `image` a block that does not read turned to zeros, each held
/// to being in doubt.
fn zeros_are_in_doubt(mut image: Vec<u8>) -> usize {
    let read = |image: &[u8], bad: &[(u64, u64)]| btrfs(image, ReadPolicy::Lenient, bad);
    let sound = read(&image, &[]).expect("the image reads");
    let mut changed = 0;
    for block in util::btrfs_blocks(&image) {
        let sector = block.start + SECTOR..block.start + 2 * SECTOR;
        let kept = image[sector.clone()].to_vec();
        // Some of them are blank already.
        image[sector.clone()].iter_mut().for_each(|b| *b = !*b);
        let damaged = read(&image, &[(sector.start as u64, SECTOR as u64)]);
        image[sector.clone()].copy_from_slice(&kept);
        // Most hold what the root is found by.
        let Ok(damaged) = damaged else { continue };
        for (path, (_, is)) in &damaged.entries {
            let was = &sound.entries[path].1;
            let parts = damaged.bad.get(path).map_or(&[][..], Vec::as_slice);
            assert_eq!(was.len(), is.len(), "{path}");
            for n in (0..is.len()).filter(|&n| was[n] != is[n]) {
                let mut held = parts.iter().map(|&(at, len)| at..at + len);
                assert!(held.any(|part| part.contains(&(n as u64))), "{path}: {n}");
                changed += 1;
            }
        }
    }
    changed
}

/// Metadata kept twice is read from the copy the list leaves, under either policy, and so is the
/// superblock. Listed in both, it is named.
#[test]
fn a_btrfs_record_is_read_from_the_copy_the_list_leaves() {
    let image = btrfs_volume(16384, btrfs::Profile::Dup);
    let blocks = util::btrfs_blocks(&image);
    let first = Records::of(&image).at("/inner", INODE) as usize;
    let own = blocks.iter().find(|block| block.contains(&first));
    let own = own.expect("the inode's block").clone();
    let mut copies: Vec<u64> = blocks
        .iter()
        .filter(|block| image[(*block).clone()] == image[own.clone()])
        .map(|block| (block.start + first - own.start) as u64)
        .collect();
    copies.sort_unstable();
    let supers = [(64 << 10) + 5, (64 << 20) + 5];
    assert_eq!(copies.len(), 2);
    for (places, what) in [(copies, "the inode"), (supers.to_vec(), "the superblock")] {
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            for (n, &place) in places.iter().enumerate() {
                let mut reader = open_btrfs(&image, policy, &[(place, 3)]).expect("open");
                entries(&mut reader, &mut Parts::new()).expect("the tree reads");
                let passed = reader.passed_deviations();
                assert!(passed.is_empty() && passed.bad_bytes().is_empty(), "{what}");
                // The first copy is the one read, and the second only in its place.
                assert_eq!(passed.spared_bytes().bytes(), [3, 0][n], "{what} {n}");
            }
        }
        let both: Vec<(u64, u64)> = places.iter().map(|&place| (place, 3)).collect();
        let (said, _) = said_of_btrfs(&image, &both);
        assert_eq!(said.len(), 1, "{said:?}");
        let named = from(what, places[0] as usize, 3);
        assert!(said[0].1.contains(&named), "{said:?}");
        assert!(btrfs(&image, ReadPolicy::Strict, &both).is_err());
    }

    // A listed copy that holds nothing, as an imager leaves a sector it could not read, is not one
    // that the filesystem is missing. One that is not listed is.
    for (n, at) in [64 << 10, 64 << 20].into_iter().enumerate() {
        let mut blank = image.clone();
        blank[at..][..4096].fill(0);
        let list = [(at as u64, 4096)];
        for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
            let mut reader = open_btrfs(&blank, policy, &list).expect("open");
            entries(&mut reader, &mut Parts::new()).expect("the tree reads");
            let passed = reader.passed_deviations();
            assert!(passed.is_empty(), "copy {n}: {:?}", passed.findings());
            assert_eq!(passed.spared_bytes().bytes(), [4096, 0][n], "copy {n}");
            assert!(!reader.scan().is_clean(), "a scan is of the image");
        }
        assert_eq!(said_of_btrfs(&blank, &[]).0.len(), 1, "copy {n}");
        assert!(btrfs(&blank, ReadPolicy::Strict, &[]).is_err());
    }
}

/// A directory's entries are each kept twice, and the second copy is what a listing is checked
/// against. A block of those that does not read costs a lenient read no file.
#[test]
fn a_btrfs_directory_is_listed_where_the_copies_it_is_checked_against_do_not_read() {
    let image = btrfs_volume(4096, btrfs::Profile::Single);
    let sound = btrfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    let held = items(&image);
    // A leaf of the names' hashes alone, and a name in it.
    let blocks = util::btrfs_blocks(&image);
    let mut leaves = blocks.iter().filter(|block| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within.clone().count() > 1 && within.all(|(_, (_, kind, _), _)| *kind == DIR_ITEM)
    });
    let leaf = leaves.next().expect("a leaf of one kind").clone();
    let mut damaged = image.clone();
    damaged[leaf.start..leaf.start + SECTOR].fill(0);
    let list = [(leaf.start as u64, SECTOR as u64)];
    for bad in [&[][..], &list] {
        let given = btrfs(&damaged, ReadPolicy::Lenient, bad).expect("it reads");
        assert!(given.entries == sound.entries, "{:?}", given.said);
        let found = given.said.iter().any(|said| said.contains("tree block"));
        assert!(found, "{:?}", given.said);
        assert!(btrfs(&damaged, ReadPolicy::Strict, bad).is_err());
        // Each of them is found by its path as well.
        let mut reader = open_btrfs(&damaged, ReadPolicy::Lenient, bad).expect("open");
        for path in sound.entries.keys() {
            let found = reader.lookup_no_follow(path.as_bytes());
            assert!(found.is_ok(), "{path}: {found:?}");
        }
        let absent = reader.lookup(b"/many/nothing of the name");
        assert!(matches!(absent, Err(btrfs::ReadError::NotFound { .. })));
    }
}

/// The blocks of `image` whose items are each of `tree` and of a kind that `kinds` has.
fn leaves_of(image: &[u8], tree: u64, kinds: &[u8]) -> Vec<Range<usize>> {
    let held = items(image);
    let mut blocks = util::btrfs_blocks(image);
    blocks.retain(|block| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within.clone().next().is_some()
            && within.all(|(owner, (_, kind, _), _)| *owner == tree && kinds.contains(kind))
    });
    blocks
}

/// The checksums of a file's bytes are records apart from them, so one that does not read leaves
/// nothing to hold the bytes to and takes none of them.
#[test]
fn a_btrfs_file_is_given_where_the_record_of_its_checksums_does_not_read() {
    let image = btrfs_volume(4096, btrfs::Profile::Single);
    let sound = btrfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    let leaves = leaves_of(&image, 7, &[EXTENT_CSUM]);
    assert!(!leaves.is_empty());
    let mut damaged = image;
    for leaf in &leaves {
        damaged[leaf.start + 200] ^= 1;
    }
    let mut reader = open_btrfs(&damaged, ReadPolicy::Lenient, &[]).expect("open");
    let given = entries(&mut reader, &mut Parts::new()).expect("it reads");
    assert!(given == sound.entries);
    let said = findings(reader.passed_deviations());
    let long = said.iter().find(|(_, detail)| {
        detail.contains("the record of the checksum of the data at") && detail.contains("inode")
    });
    assert_eq!(long.expect("it is said").0, "data", "{said:?}");
    let unverified = reader.unverified_data();
    assert!(unverified.count() > 0, "no byte was held to a checksum");
    let strict = btrfs(&damaged, ReadPolicy::Strict, &[]).err();
    assert!(strict.expect("it is refused").contains("checksum"));
}

/// A block of a file's extended attributes that does not read costs a lenient read the attributes
/// in it, and no more of the file or of the tree.
#[test]
fn a_btrfs_file_is_given_where_a_block_of_its_attributes_does_not_read() {
    let size = 128 << 20;
    let meta = || Metadata::new(0o644, TIME);
    let names: Vec<String> = (0..6).map(|n| format!("user.attribute{n}")).collect();
    let mut tree = TreeBuilder::new()
        .file("/before", b"one".to_vec(), meta())
        .file("/bearing", b"two".to_vec(), meta());
    for name in &names {
        tree = tree.xattr(name.as_bytes(), vec![b'v'; 1500]);
    }
    let tree = tree.file("/past", b"three".to_vec(), meta());
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let image = btrfs::format(tree, size, options)
        .expect("format")
        .into_bytes();
    let leaves = leaves_of(&image, FS_TREE, &[XATTR]);
    assert!(!leaves.is_empty(), "a leaf of attributes alone");

    let held = |image: &[u8]| {
        let mut reader = open_btrfs(image, ReadPolicy::Lenient, &[]).expect("open");
        let node = reader.lookup(b"/bearing").expect("the file");
        let held = reader.xattrs(&node).expect("those that read");
        (held.len(), findings(reader.passed_deviations()))
    };
    assert_eq!(held(&image), (names.len(), vec![]));
    for leaf in leaves {
        let mut damaged = image.clone();
        damaged[leaf.start + 200] ^= 1;
        let given = btrfs(&damaged, ReadPolicy::Lenient, &[]).expect("it reads");
        let content = |path: &str| given.entries[path].1.clone();
        assert_eq!(content("/before"), b"one");
        assert_eq!(content("/bearing"), b"two");
        assert_eq!(content("/past"), b"three");
        let (left, said) = held(&damaged);
        assert!(left < names.len());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0]
                .1
                .ends_with("; the attributes that do not read are left out"),
            "{said:?}"
        );
        assert!(btrfs(&damaged, ReadPolicy::Strict, &[]).is_err());
    }
}

fn open_apfs<'a>(
    image: &'a [u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<apfs::Reader<Cursor<&'a [u8]>>, apfs::ReadError> {
    open_apfs_from(Cursor::new(image), policy, bad)
}

fn open_apfs_from<S: Read + Seek>(
    source: S,
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<apfs::Reader<S>, apfs::ReadError> {
    let common = ferrosys::OpenOptions::new()
        .policy(policy)
        .bad_ranges(listed(bad));
    apfs::Reader::open_with(source, &apfs::OpenOptions::new().common(common))
}

/// An APFS volume's own tree.
fn apfs(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_apfs_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// The tree an APFS volume's first snapshot keeps.
fn apfs_snapshot(image: &[u8], policy: ReadPolicy, bad: &[(u64, u64)]) -> Result<Whole, String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_apfs_from(source, policy, bad).map_err(|e| e.to_string())?;
    let snapshots = reader.snapshots().map_err(|e| e.to_string())?;
    let first = snapshots.first().ok_or("no snapshot")?;
    let mut reader = reader.at_snapshot(&first.name).map_err(|e| e.to_string())?;
    let mut parts = BTreeMap::new();
    let entries = entries(&mut reader, &mut parts).map_err(|e| e.to_string())?;
    Ok(gave(entries, parts, reader.passed_deviations(), &read))
}

/// The bytes one chunk of a compressed file's content expands to.
const CHUNK: usize = 1 << 16;

/// Content of `len` bytes, no two sectors of it alike.
fn counted(len: usize) -> Vec<u8> {
    let words = (0..len.div_ceil(4) as u32).flat_map(|n| (n * 7 + 1).to_le_bytes());
    words.take(len).collect()
}

/// A file at `path` of `content`, stored compressed: in a resource fork, or beside the header of
/// its attribute.
fn compressed(path: &str, content: &[u8], fork: bool) -> ferrosys::SourceEntry {
    let kind: u32 = if fork { 10 } else { 9 };
    let mut header = b"fpmc".to_vec();
    header.extend_from_slice(&kind.to_le_bytes());
    header.extend_from_slice(&(content.len() as u64).to_le_bytes());
    // Each chunk is as it was, behind one byte that says so.
    let chunks = || content.chunks(CHUNK).map(|chunk| [&[0xCC], chunk].concat());
    let held = fork.then(|| {
        // Where each chunk begins and the last ends, then the chunks.
        let mut at = 4 * (content.len().div_ceil(CHUNK) as u32 + 1);
        let mut table = at.to_le_bytes().to_vec();
        for chunk in chunks() {
            at += chunk.len() as u32;
            table.extend_from_slice(&at.to_le_bytes());
        }
        table.extend(chunks().flatten());
        table.into()
    });
    if !fork {
        header.extend(chunks().flatten());
    }
    let form = ferrosys::CompressedFile::new(header, held);
    let kind = ferrosys::EntryKind::File(content.to_vec().into());
    ferrosys::SourceEntry::new(path, kind, Metadata::new(0o644, TIME))
        .with_darwin(ferrosys::Darwin::new(0).compressed(form))
}

/// An APFS container of blocks of `block` bytes, its volume holding one of everything a record of
/// its own is kept for, files stored compressed in each place among them, and a snapshot of it.
fn apfs_volume(block: apfs::BlockSize) -> Vec<u8> {
    let mut entries = tree().xattr("user.long", counted(9000)).into_entries();
    entries.push(compressed("/forked", &counted(3 * CHUNK + 1000), true));
    entries.push(compressed("/apart", &counted(700), false));
    // The last file of the tree, by the hash of its name, with attributes enough that the record
    // of its extent is in another block than any inode.
    let far = TreeBuilder::new().file("/far", counted(9000), Metadata::new(0o644, TIME));
    let names = ["user.a", "user.b", "user.c"];
    let far = names
        .into_iter()
        .fold(far, |file, name| file.xattr(name, vec![b'w'; 1500]));
    entries.extend(far.into_entries());
    let snapshot = apfs::RootSnapshot::new("first", [0x55; 16]).expect("a name");
    let volume =
        apfs::VolumeRequest::new(apfs::VolumeName::new("Data").expect("a name"), [0x33; 16])
            .root_snapshot(snapshot);
    let options = apfs::FormatOptions::new([0x11; 16], TIME, volume).block_size(block);
    let image = apfs::format(entries, 64 << 20, options).expect("format");
    image.into_bytes()
}

/// [`hold_mended`], over the objects of an APFS container.
fn hold_apfs(what: &str, image: Vec<u8>, read: Reading, sample: usize) {
    let blocks = util::apfs_blocks(&image);
    assert!(blocks.len() > 8, "{what}: {blocks:?}");
    let sealed = Sealed {
        blocks: &blocks,
        seal: apfs::ondisk::seal,
        copied: false,
    };
    hold_mended(what, image, read, sample, &sealed);
}

#[test]
fn nothing_an_apfs_read_rests_on_is_silent() {
    std::thread::scope(|s| {
        for block in [apfs::BlockSize::K4, apfs::BlockSize::K16] {
            s.spawn(move || hold_apfs(&format!("apfs {block:?}"), apfs_volume(block), apfs, 120));
        }
        s.spawn(|| {
            let image = apfs_volume(apfs::BlockSize::K4);
            hold_apfs("an apfs snapshot", image, apfs_snapshot, 120);
        });
    });
}

/// The image a dump of the macOS corpus is of.
fn undumped(path: &std::path::Path) -> Vec<u8> {
    let held = std::fs::read(path).expect("an image of the corpus");
    let (dump, _) = util::Dump::parse(&held);
    let mut image = vec![0; dump.size as usize];
    dump.copy_to(&mut image);
    image
}

/// Containers macOS wrote to by turns: files in several extents, clones, snapshots, and a file
/// kept compressed in its resource fork.
#[test]
fn nothing_read_of_a_macos_container_is_silent() {
    let Some(corpus) = util::macos_corpus() else {
        return;
    };
    let images = [
        ("clonerefs-macos-14", "fork-s3", apfs as Reading),
        ("clonerefs-macos-26", "src-overwritten-s3", apfs),
        ("clonerefs-xcode-27", "after-snapshot-s4", apfs_snapshot),
    ];
    std::thread::scope(|s| {
        for (release, name, read) in images {
            let path = corpus.join(release).join(format!("images/{name}.bd"));
            s.spawn(move || {
                hold_apfs(name, undumped(&path), read, 80);
            });
        }
    });
}

/// A record of a leaf of an APFS container: the subtype of the tree the leaf is of, the record's
/// key, and where its key and its value are.
type Held = (u16, Vec<u8>, Range<usize>, Range<usize>);

/// Every record of every leaf of the trees in an APFS container.
fn held(image: &[u8]) -> Vec<Held> {
    use apfs::ondisk::{EntrySizes, Node, ObjectHeader, kind};
    let mut out = Vec::new();
    for block in util::apfs_blocks(image) {
        let bytes = &image[block.clone()];
        let header = ObjectHeader::read_from(bytes).expect("a header");
        if ![kind::BTREE_ROOT, kind::BTREE_NODE].contains(&header.kind()) {
            continue;
        }
        let of = header.subtype as u16;
        let sizes = match of {
            kind::OBJECT_MAP => EntrySizes { key: 16, value: 16 },
            kind::FS_TREE | kind::SNAPSHOT_TREE => EntrySizes::default(),
            _ => continue,
        };
        let node = Node::frame(bytes, sizes).expect("a node");
        if !node.header().is_leaf() {
            continue;
        }
        let place = |part: &[u8]| {
            let at = block.start + (part.as_ptr() as usize - bytes.as_ptr() as usize);
            at..at + part.len()
        };
        for n in 0..node.len() {
            let (key, value) = node.entry(n).expect("a record");
            let value = place(value.unwrap_or(&key[key.len()..]));
            out.push((of, key.to_vec(), place(key), value));
        }
    }
    out
}

/// Where the first block of an APFS container is that holds an object of type `kind`.
fn object(image: &[u8], kind: u16) -> usize {
    let is = |block: &Range<usize>| {
        apfs::ondisk::ObjectHeader::read_from(&image[block.clone()])
            .is_ok_and(|header| header.kind() == kind)
    };
    let mut blocks = util::apfs_blocks(image).into_iter();
    blocks.find(is).expect("an object").start
}

/// What a lenient read of an APFS volume's own tree says with `bad` listed: each finding's
/// category and text, and the parts of each file that are in doubt.
fn said_of_apfs(image: &[u8], bad: &[(u64, u64)]) -> (Vec<(String, String)>, Parts) {
    let mut reader = open_apfs(image, ReadPolicy::Lenient, bad).expect("open");
    let mut parts = Parts::new();
    entries(&mut reader, &mut parts).expect("the tree reads");
    (findings(reader.passed_deviations()), parts)
}

/// Each record of an APFS volume and of its container is called what it is, and a directory's says
/// what may be missing and from where.
#[test]
fn a_finding_says_which_record_of_an_apfs_volume_lies_in_the_list() {
    use apfs::ondisk::{ID_MASK, KIND_SHIFT, NodeHeader, kind, record_kind};
    const FS: u16 = kind::FS_TREE;
    let image = apfs_volume(apfs::BlockSize::K4);
    let records = held(&image);
    let mut reader = open_apfs(&image, ReadPolicy::Strict, &[]).expect("open");
    // Where the value of the first record of `kind` that is kept for `path` is, of those whose key
    // ends in `name`.
    let mut named = |path: &str, kind: u8, name: &str| {
        let node = reader.lookup_no_follow(path.as_bytes()).expect("a path");
        let id = match kind {
            record_kind::FILE_EXTENT => node.value.private_id,
            _ => node.inode,
        };
        let word = ((u64::from(kind) << KIND_SHIFT) | (id & ID_MASK)).to_le_bytes();
        let wanted = |held: &&Held| {
            held.0 == FS && held.1.starts_with(&word) && held.1.ends_with(name.as_bytes())
        };
        records.iter().find(wanted).expect("a record").3.start
    };
    let forked = named("/forked", record_kind::XATTR, "decmpfs\0");
    let fork = named("/forked", record_kind::XATTR, "ResourceFork\0");
    let mut at = |path: &str, kind: u8| named(path, kind, "");
    let missing = "so files may be missing from this directory";
    let record = |detail: String| vec![("record".to_string(), detail)];
    let none = || Parts::from([]);
    let whole = |path: &str, len: u64| Parts::from([(path.to_string(), vec![(0, len)])]);

    let inner = at("/inner", record_kind::INODE);
    let name = at("/inner", record_kind::DIR_ENTRY);
    let own = at("/short", record_kind::INODE);
    let value = at("/short", record_kind::XATTR);
    let target = at("/quick", record_kind::XATTR);
    let long = at("/long", record_kind::FILE_EXTENT);
    let apart = at("/apart", record_kind::XATTR);
    let header = [b"fpmc".as_slice(), &9u32.to_le_bytes()].concat();
    let behind = place(&image, &header) as usize + 16 + 100;

    let (root, volume) = (
        object(&image, kind::BTREE_NODE),
        object(&image, kind::VOLUME_SUPERBLOCK),
    );
    let leaf = long / 4096 * 4096;
    let header = NodeHeader::read_from(&image[leaf..]).expect("a node");
    assert!(header.is_leaf() && header.free_space.1 > 2, "{header:?}");
    // Between a node's keys and its values, where nothing is kept.
    let slack = leaf
        + NodeHeader::SIZE
        + usize::from(header.table.0 + header.table.1)
        + usize::from(header.free_space.0);
    let mapped = |held: &&Held| held.0 == kind::OBJECT_MAP;
    let first = records.iter().find(mapped).expect("an object map's record");
    let blocks = ", so records of the tree may be missing";
    let newer = ", so a newer state of the container may be missing";
    let one = |category: &str, detail: String| vec![(category.to_string(), detail)];
    for (at, findings, parts) in [
        (
            inner,
            record(format!(
                "/inner: {}, {missing}",
                from("the inode", inner, 2)
            )),
            none(),
        ),
        (
            name,
            record(format!(
                "/inner: {}, {missing}",
                from("the directory's storage", name, 2)
            )),
            none(),
        ),
        (
            own,
            record(format!("/short: {}", from("the inode", own, 2))),
            whole("/short", 11),
        ),
        (
            value,
            record(from("an extended attribute", value, 2)),
            none(),
        ),
        (target, record(from("the link's target", target, 2)), none()),
        // What says where a file's bytes are leaves the bytes in doubt.
        (long, vec![], whole("/long", 400_000)),
        (
            forked,
            record(format!(
                "/forked: {}",
                from("the compression header", forked, 2)
            )),
            whole("/forked", 3 * CHUNK as u64 + 1000),
        ),
        (fork, vec![], whole("/forked", 3 * CHUNK as u64 + 1000)),
        (
            apart,
            record(format!(
                "/apart: {}",
                from("the compression header", apart, 2)
            )),
            whole("/apart", 700),
        ),
        // The bytes of the one chunk kept behind that header.
        (behind, vec![], whole("/apart", 700)),
        (
            root + 40,
            one(
                "tree",
                format!(
                    "the file-system tree: {}{blocks}",
                    from("a block of the tree", root + 40, 2)
                ),
            ),
            none(),
        ),
        (slack, vec![], none()),
        (
            first.3.start,
            one(
                "tree",
                format!(
                    "{}, so records of the tree it leads to may be missing",
                    from("a record of the object map", first.3.start, 2)
                ),
            ),
            none(),
        ),
        (
            volume + 40,
            one("volume", from("the volume superblock", volume + 40, 2)),
            none(),
        ),
        (
            40,
            one("checkpoint", from("block zero's superblock", 40, 2)),
            none(),
        ),
        // Past what block zero's superblock holds.
        (4090, vec![], none()),
        // The first block of the ring, which holds a checkpoint's mappings and no superblock.
        (
            4096 + 40,
            one(
                "checkpoint",
                format!(
                    "{}{newer}",
                    from("the checkpoint descriptor area", 4096 + 40, 2)
                ),
            ),
            none(),
        ),
        // A snapshot's record, which a read of the volume as it is does not come to.
        (
            records
                .iter()
                .find(|held| held.0 == kind::SNAPSHOT_TREE)
                .expect("a snapshot")
                .3
                .start,
            vec![],
            none(),
        ),
    ] {
        let list = [(at as u64, 2)];
        let said = said_of_apfs(&image, &list);
        assert_eq!(said, (findings, parts), "{list:?}");
        let sound = said.0.is_empty() && said.1.is_empty();
        let strict = apfs(&image, ReadPolicy::Strict, &list);
        assert_eq!(strict.is_ok(), sound, "{list:?}");
    }

    // A read of the snapshots is asked about their records, and one of a snapshot's own tree about
    // the superblock it keeps.
    let kept = records
        .iter()
        .find(|held| held.0 == kind::SNAPSHOT_TREE)
        .expect("a snapshot");
    let list = [(kept.3.start as u64, 2)];
    let mut reader = open_apfs(&image, ReadPolicy::Lenient, &list).expect("open");
    reader.snapshots().expect("the snapshots");
    let named = from("the record of a snapshot", kept.3.start, 2);
    assert_eq!(findings(reader.passed_deviations()), record(named));

    // A scan is of the container as it stands.
    let mut reader = open_apfs(&image, ReadPolicy::Lenient, &[(0, u64::MAX)]).expect("open");
    let before = reader.passed_deviations().clone();
    assert!(!before.is_empty());
    let report = reader.scan();
    assert!(report.is_clean() && report.bad_ranges_unasked());
    assert_eq!(*reader.passed_deviations(), before);
    let everything = ferrosys::OpenOptions::new()
        .policy(ReadPolicy::Lenient)
        .bad_ranges(listed(&[(0, u64::MAX)]));
    let container = apfs::Container::open_with(Cursor::new(&image[..]), &everything);
    let report = container.expect("open").scan();
    assert!(report.is_clean() && report.bad_ranges_unasked());
}

/// Where a block of a tree does not read, the listed bytes under it are named as what it was refused
/// for, and the zeros that stand for what it says where to find are in doubt by them.
#[test]
fn what_an_unreadable_apfs_block_kept_from_a_file_is_in_doubt() {
    let mut image = apfs_volume(apfs::BlockSize::K4);
    let read = |image: &[u8], bad: &[(u64, u64)]| apfs(image, ReadPolicy::Lenient, bad);
    let sound = read(&image, &[]).expect("the image reads");
    let mut changed = 0;
    for block in util::apfs_blocks(&image) {
        // The last sector, past what any superblock holds and in every node's values.
        let sector = block.end - SECTOR..block.end;
        let kept = image[sector.clone()].to_vec();
        image[sector.clone()].iter_mut().for_each(|b| *b = !*b);
        let list = [(sector.start as u64, SECTOR as u64)];
        let damaged = read(&image, &list);
        let strict = apfs(&image, ReadPolicy::Strict, &list);
        image[sector.clone()].copy_from_slice(&kept);
        let Ok(damaged) = damaged else {
            // Refused, and so it is under the other policy.
            assert!(strict.is_err(), "{sector:?}");
            continue;
        };
        if damaged.entries == sound.entries {
            continue;
        }
        assert!(
            strict.is_err_and(|e| e.contains("listed as bad")),
            "{sector:?}"
        );
        let refused = |said: &String| said.contains(&from("", sector.start, SECTOR as u64));
        assert!(
            damaged.said.iter().any(refused),
            "{sector:?}: {:?}",
            damaged.said
        );
        for (path, (_, is)) in &damaged.entries {
            let was = &sound.entries[path].1;
            let parts = damaged.bad.get(path).map_or(&[][..], Vec::as_slice);
            for n in (0..is.len().min(was.len())).filter(|&n| was[n] != is[n]) {
                let mut held = parts.iter().map(|&(at, len)| at..at + len);
                assert!(held.any(|part| part.contains(&(n as u64))), "{path}: {n}");
                changed += 1;
            }
        }
    }
    assert!(changed > 0, "a file was read past a block it needed");
}

/// Where the newest checkpoint is lost to the listed bytes, an earlier one is read, and what is said
/// is that a newer may be missing: for its superblock, which leaves nothing to say what was there,
/// and for an object it leads to, by the transaction it was.
#[test]
fn a_checkpoint_lost_to_the_list_is_said_to_be_missing() {
    use apfs::ondisk::{ObjectHeader, kind};
    let Some(corpus) = util::macos_corpus() else {
        return;
    };
    let mut image = undumped(&corpus.join("clonerefs-macos-26/images/src-overwritten-s3.bd"));
    let live = |image: &[u8], bad: &[(u64, u64)]| {
        let mut reader = open_apfs(image, ReadPolicy::Lenient, bad).expect("open");
        reader.root().expect("the root reads");
        let said = findings(reader.passed_deviations());
        (reader.container().xid(), said)
    };
    let (newest, said) = live(&image, &[]);
    assert_eq!(said, []);
    // The block of the newest checkpoint's object of each type, past block zero.
    let blocks = util::apfs_blocks(&image);
    let own = |of: u16| {
        let is = |block: &&Range<usize>| {
            let header = ObjectHeader::read_from(&image[(*block).clone()]).expect("a header");
            block.start > 0 && header.kind() == of && header.xid == newest
        };
        blocks.iter().find(is).expect("the newest object").start
    };
    let missing = "so a newer state of the container may be missing";
    let area = "the checkpoint descriptor area";
    let object = "an object of a checkpoint";
    let named = format!("{missing}, that of transaction {newest}");
    for (at, what, len, then) in [
        (own(kind::CONTAINER_SUPERBLOCK), area, 512, missing),
        (own(kind::VOLUME_SUPERBLOCK), object, 512, named.as_str()),
    ] {
        let kept = image[at..at + SECTOR].to_vec();
        image[at..at + SECTOR].fill(0);
        let list = [(at as u64, SECTOR as u64)];
        let (xid, said) = live(&image, &list);
        assert!(xid < newest, "{what}: {xid}");
        let lost = format!("{}, {then}", from(what, at, len));
        let lost = ("checkpoint".to_string(), lost);
        assert!(said.contains(&lost), "{what}: {said:?}");
        let strict = apfs(&image, ReadPolicy::Strict, &list);
        assert!(strict.is_err(), "{what}");
        image[at..at + SECTOR].copy_from_slice(&kept);
    }
}

/// What an APFS volume is found by, what ends a run of its records, and a record that does not parse
/// are each named, and nothing is said of an object the state that is read does not lead to.
#[test]
fn what_an_apfs_volume_is_found_by_is_named() {
    use apfs::ondisk::{KIND_SHIFT, MapKey, ObjectHeader, kind, record_kind};
    let image = apfs_volume(apfs::BlockSize::K4);
    let records = held(&image);
    let mut reader = open_apfs(&image, ReadPolicy::Strict, &[]).expect("open");
    let live = reader.container().superblock().clone();
    let (map, volume) = (live.object_map_oid, reader.superblock().clone());
    let short = reader.lookup(b"/short").expect("a file").inode;
    let named = |at: usize, detail: String| {
        let list = [(at as u64, 2)];
        let said = said_of_apfs(&image, &list).0;
        assert!(
            said.iter().any(|(_, said)| *said == detail),
            "{detail}: {said:?}"
        );
        assert!(apfs(&image, ReadPolicy::Strict, &list).is_err(), "{detail}");
        said
    };

    // The container's object map and the volume's, which their superblocks give by block.
    for block in [map, volume.object_map_oid] {
        let at = block as usize * 4096 + 40;
        assert_eq!(named(at, from("the object map", at, 2)).len(), 1);
    }
    // The record of the container's map that says where the volume's superblock is.
    let own = volume.header.oid;
    let is_own = |held: &&Held| {
        held.0 == kind::OBJECT_MAP && MapKey::read_from(&held.1).expect("a key").oid == own
    };
    let entry = records.iter().find(is_own).expect("the volume's record");
    let then = ", so records of the tree it leads to may be missing";
    let at = entry.3.start;
    named(
        at,
        format!("{}{then}", from("a record of the object map", at, 2)),
    );

    // The space manager of the state that is read, and of no other.
    let mut managers = 0;
    for block in util::apfs_blocks(&image) {
        let header = ObjectHeader::read_from(&image[block.clone()]).expect("a header");
        if header.kind() != kind::SPACE_MANAGER {
            continue;
        }
        let at = block.start + 40;
        if header.xid == live.header.xid {
            assert_eq!(named(at, from("the space manager", at, 2)).len(), 1);
            managers += 1;
        } else {
            assert_eq!(said_of_apfs(&image, &[(at as u64, 2)]).0, []);
        }
    }
    assert_eq!(managers, 1);

    // The key of a file's inode is also what says that the records before it end there.
    let word = |of: u8| ((u64::from(of) << KIND_SHIFT) | short).to_le_bytes();
    let of = |of: u8| {
        let mut held = records.iter().filter(|held| held.0 == kind::FS_TREE);
        held.find(|held| held.1.starts_with(&word(of)))
            .expect("a record")
    };
    let at = of(record_kind::INODE).2.start;
    let ends = from("a block of the tree", at, 2);
    let ends = format!("the file-system tree: {ends}, so records of the tree may be missing");
    named(at, ends);
    named(at, format!("/short: {}", from("the inode", at, 2)));

    // An attribute whose record says neither where its value is nor that it holds it, and one whose
    // value is longer than its record.
    let value = of(record_kind::XATTR).3.start;
    let block = value / 4096 * 4096;
    for (at, word) in [(value, [0, 0]), (value + 2, [0xFF, 0xFF])] {
        let mut image = image.clone();
        image[at..at + 2].copy_from_slice(&word);
        apfs::ondisk::seal(&mut image[block..block + 4096]);
        let said = said_of_apfs(&image, &[(at as u64, 2)]).0;
        let want = from("an extended attribute", at, 2);
        assert!(said.iter().any(|(_, said)| *said == want), "{said:?}");
    }
}

/// A tree of directories enough that the records of most are in blocks of their own, with one
/// whose names fill several.
fn many_directories() -> TreeBuilder {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = TreeBuilder::new();
    for d in 0..24u8 {
        tree = tree.directory(format!("/d{d:02}"), meta(0o755));
        let files = if d == 7 { 120 } else { 6 };
        for f in 0..files {
            let name = format!("/d{d:02}/file {f:03} of the directory");
            tree = tree.file(name, vec![b'a' + d; 700 + 13 * f], meta(0o644));
        }
    }
    tree
}

/// What a lenient read says of a block it goes on past that held names of the directory at a
/// path: the path, and the first and the last of the objects whose records the block held, or
/// none where nothing says the last.
fn names_left_out(said: &str) -> Option<(&str, u64, Option<u64>)> {
    let said = said.strip_suffix(", are left out, so files may be missing from this directory")?;
    // One said by a read that knows no path names the directory by its inode.
    let (path, _) = said
        .split_once(": ")
        .filter(|(path, _)| path.starts_with('/'))?;
    let (_, objects) = said.rsplit_once(", of object")?;
    let number = |word: &str| word.parse::<u64>().expect("an object's number");
    let objects = objects.strip_prefix('s').unwrap_or(objects).trim_start();
    Some(match objects.split_once(' ') {
        None => (path, number(objects), Some(number(objects))),
        Some((first, rest)) => (path, number(first), rest.strip_prefix("to ").map(number)),
    })
}

/// What [`hold_lost`] asks of an image beside reading it: the number of the inode at a path,
/// whether a lookup of a path in an image finds it, and of how many paths one is looked up.
type Asked<'a> = (
    &'a mut dyn FnMut(&str) -> u64,
    &'a dyn Fn(&[u8], &str) -> bool,
    usize,
);

/// Hold a read of `image` to going on past each of `leaves`, a block of the tree of its files
/// below the root, once the block does not read. What the read then gives is what the image
/// holds, and each path it does not give is said: by its own name, by the name of a directory
/// above it, or by a directory above it that says names may be missing. A directory says so only
/// of a block that held its records, which `inode_of` gives the number of. `stops` are the
/// blocks a read is stopped by. A path is found by a lookup of it, as `finds` says, where the
/// read of the whole tree gives it, and only there.
fn hold_lost(
    what: &str,
    image: &[u8],
    read: Reading,
    (leaves, stops): (&[Range<usize>], &[Range<usize>]),
    (inode_of, finds, stride): Asked<'_>,
) {
    let sound = read(image, ReadPolicy::Lenient, &[]).expect("the image reads");
    assert!(sound.said.is_empty(), "{what}: {:?}", sound.said);
    assert!(leaves.len() > 8, "{what}: {} blocks", leaves.len());
    let (mut partly, mut named, mut missing) = (0, 0, 0);
    for leaf in leaves {
        let mut damaged = image.to_vec();
        // Not inverted: a word of ones is a word of zeros to the checksum APFS keeps.
        let sector = leaf.start + SECTOR..leaf.start + 2 * SECTOR;
        damaged[sector].iter_mut().for_each(|byte| *byte ^= 0x5A);
        let at = leaf.start;
        let strict = read(&damaged, ReadPolicy::Strict, &[]);
        assert!(strict.is_err(), "{what}: {at}: a strict read");
        let given = match read(&damaged, ReadPolicy::Lenient, &[]) {
            Ok(given) => given,
            Err(stopped) => {
                assert!(stops.contains(leaf), "{what}: {at}: {stopped}");
                continue;
            }
        };
        assert!(!stops.contains(leaf), "{what}: {at}: read past the root");
        assert!(!given.said.is_empty(), "{what}: {at}: nothing is said");
        let directories: Vec<&str> = given
            .said
            .iter()
            .filter_map(|said| {
                let (path, first, last) = names_left_out(said)?;
                let inode = inode_of(path);
                let held = first <= inode && last.is_none_or(|last| inode <= last);
                assert!(held, "{what}: {at}: {said}, and {path} is object {inode}");
                Some(path)
            })
            .collect();
        missing += usize::from(!directories.is_empty());
        // A directory's name is left out with all that is below it, and says so.
        let left_out = |path: &str| {
            let own = format!("{path}: ");
            let below = sound.entries[path].0.starts_with("Directory");
            let end = ["the name is left out", "with all that is below it"][usize::from(below)];
            let said = |said: &String| said.starts_with(&own) && said.ends_with(end);
            given.said.iter().any(said)
        };
        for path in given.entries.keys() {
            assert!(sound.entries.contains_key(path), "{what}: {at}: {path}");
        }
        for (n, (path, held)) in sound.entries.iter().enumerate() {
            let given_whole = given.entries.get(path);
            if n % stride == 0 && !path.is_empty() {
                let found = finds(&damaged, path);
                assert_eq!(found, given_whole.is_some(), "{what}: {at}: {path}");
            }
            if let Some(got) = given_whole {
                partly += usize::from(got != held);
                continue;
            }
            // Each directory above the path, the nearest first, and the root last.
            let mut above = path.rmatch_indices('/').map(|(cut, _)| &path[..cut]);
            let said = left_out(path)
                || above.any(|dir| match dir {
                    "" => directories.contains(&"/"),
                    dir => left_out(dir) || directories.contains(&dir),
                });
            named += usize::from(left_out(path));
            assert!(said, "{what}: {at}: {path} is gone and nothing says so");
        }
    }
    // Each way a block is missed has been met: a name whose inode it held, a directory whose
    // names it held, and a file it held a record of and not the inode.
    assert!(named > 0 && missing > 0 && partly > 0, "{what}");
}

/// A block of a btrfs file tree that does not read, where the tree is kept once, costs a lenient
/// read the records in it and no more. A name whose listed copy was in it is taken from the copy
/// kept under its hash.
#[test]
fn a_btrfs_tree_is_read_past_a_block_of_it_that_does_not_read() {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let image = btrfs::format(many_directories(), size, options)
        .expect("format")
        .into_bytes();
    let held = items(&image);
    let of_files = |block: &Range<usize>| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within.next().is_some_and(|(tree, ..)| *tree == FS_TREE)
    };
    let mut leaves = util::btrfs_blocks(&image);
    leaves.retain(of_files);
    // The root directory is inode 256, and nothing is reached but through it.
    let root = leaves.iter().find(|block| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within.any(|(_, (object, kind, _), _)| (*object, *kind) == (256, INODE))
    });
    let stops = [root.expect("the root's block").clone()];
    let mut reader = open_btrfs(&image, ReadPolicy::Strict, &[]).expect("open");
    let mut inode_of = |path: &str| reader.lookup(path.as_bytes()).expect("a path").inode;
    let finds = |image: &[u8], path: &str| {
        let mut reader = open_btrfs(image, ReadPolicy::Lenient, &[]).expect("open");
        reader.lookup_no_follow(path.as_bytes()).is_ok()
    };
    let blocks = (&leaves[..], &stops[..]);
    hold_lost("btrfs", &image, btrfs, blocks, (&mut inode_of, &finds, 1));

    // A block of the copies under the names' hashes alone: the listing is whole, and nothing
    // says that a copy the block held is missing.
    let sound = btrfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    let hashed = leaves_of(&image, FS_TREE, &[DIR_ITEM]);
    assert!(!hashed.is_empty(), "a block of hashed names alone");
    for leaf in hashed {
        let mut damaged = image.clone();
        damaged[leaf.start + 200] ^= 1;
        let given = btrfs(&damaged, ReadPolicy::Lenient, &[]).expect("it reads");
        assert!(given.entries == sound.entries, "{:?}", given.said);
        let found = given
            .said
            .iter()
            .find(|said| said.contains("found by its name"));
        assert_eq!(found, None);
    }

    // A block of the listed copies alone: every name is given, from the other copy.
    let listed = leaves_of(&image, FS_TREE, &[DIR_INDEX]);
    assert!(!listed.is_empty(), "a block of listed names alone");
    for leaf in listed {
        let mut damaged = image.clone();
        damaged[leaf.start + 200] ^= 1;
        let given = btrfs(&damaged, ReadPolicy::Lenient, &[]).expect("it reads");
        assert!(given.entries == sound.entries, "{:?}", given.said);
        let said = given.said.iter().filter_map(|said| names_left_out(said));
        let said: Vec<&str> = said.map(|(path, ..)| path).collect();
        assert!(
            !said.is_empty() && said.iter().all(|path| *path == "/d07"),
            "{said:?}"
        );
        // Each is found by its path as well, and one path at a time.
        let mut reader = open_btrfs(&damaged, ReadPolicy::Lenient, &[]).expect("open");
        for path in sound.entries.keys() {
            let found = reader.lookup_no_follow(path.as_bytes());
            assert!(found.is_ok(), "{path}: {found:?}");
            // The root is in no directory.
            let Some((dir, name)) = path.rsplit_once('/') else {
                continue;
            };
            let dir = if dir.is_empty() { "/" } else { dir };
            let dir = reader.lookup(dir.as_bytes()).expect("its directory");
            let child = FsTree::child(&mut reader, &dir, name.as_bytes());
            assert!(matches!(child, Ok(Some(_))), "{path}");
        }
    }
}

/// A leaf of an APFS volume's file-system tree: its block, and the object and the kind each of
/// its records is of.
type ApfsLeaf = (Range<usize>, Vec<(u64, u8)>);

/// The leaves of the file-system tree of the volume in `image`, in the order the image holds
/// them.
fn apfs_leaves(image: &[u8]) -> Vec<ApfsLeaf> {
    use apfs::ondisk::{ID_MASK, KIND_SHIFT, kind};
    let mut leaves: Vec<ApfsLeaf> = Vec::new();
    for (of, key, place, _) in held(image) {
        if of != kind::FS_TREE {
            continue;
        }
        let word = u64::from_le_bytes(key[..8].try_into().expect("eight"));
        let record = (word & ID_MASK, (word >> KIND_SHIFT) as u8);
        let block = place.start / 4096 * 4096..place.start / 4096 * 4096 + 4096;
        match leaves.last_mut() {
            Some((last, records)) if *last == block => records.push(record),
            _ => leaves.push((block, vec![record])),
        }
    }
    leaves
}

/// A node of an APFS volume's file-system tree that does not read costs a lenient read the
/// records in it and no more.
#[test]
fn an_apfs_tree_is_read_past_a_node_of_it_that_does_not_read() {
    use apfs::ondisk::record_kind;
    let volume =
        apfs::VolumeRequest::new(apfs::VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = apfs::FormatOptions::new([0x11; 16], TIME, volume);
    let entries = many_directories().into_entries();
    let image = apfs::format(entries, 64 << 20, options).expect("format");
    let image = image.into_bytes();
    let mut leaves = apfs_leaves(&image);
    // The root directory is inode 2, and nothing is reached but through it.
    let is_root = |records: &[(u64, u8)]| records.contains(&(2, record_kind::INODE));
    let root = leaves.iter().find(|(_, records)| is_root(records));
    let stops = [root.expect("the root's node").0.clone()];
    // A walk of a directory's names reads on to the first record that is not one of them. Where
    // that is the first of a node, the node holds none of the names, and a node of that kind is
    // among these.
    leaves.sort_by_key(|(_, records)| records[0]);
    let ends = leaves.windows(2).filter(|pair| {
        let (last, first) = (pair[0].1.last().expect("a record"), pair[1].1[0]);
        last.1 == record_kind::DIR_ENTRY && first.0 != last.0
    });
    assert!(
        ends.count() > 0,
        "a directory whose names end with their node"
    );
    let blocks: Vec<Range<usize>> = leaves.into_iter().map(|(block, _)| block).collect();
    let mut reader = open_apfs(&image, ReadPolicy::Strict, &[]).expect("open");
    let mut inode_of = |path: &str| reader.lookup(path.as_bytes()).expect("a path").inode;
    let finds = |image: &[u8], path: &str| {
        let mut reader = open_apfs(image, ReadPolicy::Lenient, &[]).expect("open");
        reader.lookup_no_follow(path.as_bytes()).is_ok()
    };
    let blocks = (&blocks[..], &stops[..]);
    hold_lost("apfs", &image, apfs, blocks, (&mut inode_of, &finds, 1));
}

/// What a lenient read of `damaged` is held to where it goes on past more nodes than one read
/// keeps an account of: it gives nothing the sound image does not hold, it says something, and
/// a lookup of each `stride`th path finds what the read of the whole tree gave. Answers how
/// many entries it gave.
fn hold_what_is_left(what: &str, sound: &Whole, damaged: &[u8], stride: usize) -> usize {
    assert!(
        apfs(damaged, ReadPolicy::Strict, &[]).is_err(),
        "{what}: a strict read"
    );
    let given = apfs(damaged, ReadPolicy::Lenient, &[]).expect("a lenient read goes on");
    assert!(!given.said.is_empty(), "{what}: nothing is said");
    for path in given.entries.keys() {
        assert!(sound.entries.contains_key(path), "{what}: {path}");
    }
    let mut reader = open_apfs(damaged, ReadPolicy::Lenient, &[]).expect("open");
    for path in sound.entries.keys().step_by(stride) {
        if path.is_empty() {
            continue;
        }
        let found = reader.lookup_no_follow(path.as_bytes()).is_ok();
        assert_eq!(found, given.entries.contains_key(path), "{what}: {path}");
    }
    given.entries.len()
}

/// An APFS volume of `dirs` directories of a hundred small files each.
fn apfs_of_many(dirs: u32) -> Vec<u8> {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = TreeBuilder::new();
    for d in 0..dirs {
        tree = tree.directory(format!("/d{d:02}"), meta(0o755));
        for f in 0..100 {
            let name = format!("/d{d:02}/file {f:03}");
            tree = tree.file(name, vec![d as u8; 600], meta(0o644));
        }
    }
    let volume =
        apfs::VolumeRequest::new(apfs::VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = apfs::FormatOptions::new([0x11; 16], TIME, volume);
    let image = apfs::format(tree.into_entries(), 64 << 20, options).expect("format");
    image.into_bytes()
}

/// Each node of the file-system tree of an APFS volume: its identifier, its level, and where it
/// is.
fn apfs_tree_nodes(image: &[u8]) -> Vec<(u64, u16, usize)> {
    use apfs::ondisk::{NodeHeader, ObjectHeader, kind};
    let mut out = Vec::new();
    for block in util::apfs_blocks(image) {
        let bytes = &image[block.clone()];
        let header = ObjectHeader::read_from(bytes).expect("a header");
        let node = [kind::BTREE_ROOT, kind::BTREE_NODE].contains(&header.kind());
        if node && header.subtype == u32::from(kind::FS_TREE) {
            let level = NodeHeader::read_from(bytes).expect("a node").level;
            out.push((header.oid, level, block.start));
        }
    }
    out
}

/// A node of the volume's object map says where nodes of the file-system tree are. One that
/// does not read costs a lenient read the nodes it led to, and no others.
#[test]
fn an_apfs_tree_is_read_past_a_node_of_the_object_map_that_does_not_read() {
    use apfs::ondisk::{NodeHeader, kind};
    let image = apfs_of_many(30);
    let sound = apfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    assert!(sound.said.is_empty(), "{:?}", sound.said);
    // The root directory's inode is in the first node of each level of the tree, and the tree
    // numbers the nodes of a level in the order of their keys.
    let nodes = apfs_tree_nodes(&image);
    let top = nodes.iter().map(|node| node.1).max().expect("a tree");
    assert!(
        top >= 2,
        "a tree with nodes between its root and its leaves"
    );
    let first_of = |level: u16| {
        nodes
            .iter()
            .filter(move |node| node.1 == level)
            .map(|node| node.0)
    };
    let on_the_way: Vec<u64> = (0..=top)
        .filter_map(|level| first_of(level).min())
        .collect();
    // The leaves of an object map that are no root, each with the identifiers it leads to. The
    // container's own map is one leaf.
    let mut leaves: Vec<(usize, Vec<u64>)> = Vec::new();
    for (of, key, place, _) in held(&image) {
        let block = place.start / 4096 * 4096;
        let header = NodeHeader::read_from(&image[block..block + 4096]).expect("a node");
        if of != kind::OBJECT_MAP || header.is_root() {
            continue;
        }
        let oid = u64::from_le_bytes(key[..8].try_into().expect("eight"));
        match leaves.iter_mut().find(|leaf| leaf.0 == block) {
            Some(leaf) => leaf.1.push(oid),
            None => leaves.push((block, vec![oid])),
        }
    }
    assert!(
        leaves.len() >= 3,
        "{} leaves of the object map",
        leaves.len()
    );
    let mut gave = Vec::new();
    for (block, leads_to) in &leaves {
        let mut damaged = image.clone();
        damaged[block + 200] ^= 1;
        // Nothing is reached but through the root directory.
        if leads_to.iter().any(|oid| on_the_way.contains(oid)) {
            assert!(apfs(&damaged, ReadPolicy::Lenient, &[]).is_err(), "{block}");
            continue;
        }
        let what = format!("the object map's leaf at {block}");
        gave.push(hold_what_is_left(&what, &sound, &damaged, 40));
    }
    // One at least led to leaves alone, and cost the read a part of the tree.
    let all = sound.entries.len();
    assert!(!gave.is_empty() && gave.iter().all(|&n| n > all / 3 && n < all));
}

/// A node of the file-system tree that lies past the end of an image cut short costs a lenient
/// read what a node that does not hold to its checksum costs it.
#[test]
fn an_apfs_tree_is_read_past_a_node_the_image_ends_before() {
    use apfs::ondisk::kind;
    let mut image = apfs_of_many(4);
    let sound = apfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    // The last leaf of the tree, by its identifier, and the record of the object map that says
    // where it is.
    let nodes = apfs_tree_nodes(&image);
    let leaf = nodes.iter().filter(|node| node.1 == 0).map(|node| node.0);
    let leaf = leaf.max().expect("a leaf").to_le_bytes();
    let records = held(&image);
    let mut maps = records.iter().filter(|held| held.0 == kind::OBJECT_MAP);
    let (.., value) = maps.find(|held| held.1[..8] == leaf).expect("its mapping");
    // The image is cut where the volume's last block ends, and the leaf is said to lie past
    // that, at a block the container counts as its own.
    let used = image.iter().rposition(|&byte| byte != 0).expect("a volume");
    let end = (used / 4096 + 1) * 4096;
    let past = (end / 4096 + 8) as u64;
    image[value.start + 8..value.start + 16].copy_from_slice(&past.to_le_bytes());
    let block = value.start / 4096 * 4096;
    apfs::ondisk::seal(&mut image[block..block + 4096]);
    image.truncate(end);
    let gave = hold_what_is_left("an image cut short", &sound, &image, 7);
    assert!(gave > sound.entries.len() / 2 && gave < sound.entries.len());
    let read = apfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    // What the leaf held is said to be past the source's end, by each name it cost.
    let ends = read.said.iter().find(|said| {
        said.contains("the source ends before") && said.ends_with("the name is left out")
    });
    assert!(ends.is_some(), "{:?}", read.said);
}

/// [`many_directories`], with a directory in each that holds files and a link, and a file with
/// a second name in the directory after its own.
fn nested_directories() -> TreeBuilder {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = many_directories();
    for d in 0..24u8 {
        tree = tree.directory(format!("/d{d:02}/below"), meta(0o750));
        for f in 0..3usize {
            let name = format!("/d{d:02}/below/deep {f}");
            tree = tree.file(name, vec![b'A' + d; 300 + f], meta(0o600));
        }
        tree = tree.symlink(format!("/d{d:02}/below/link"), "deep 0", meta(0o777));
        let other = (d + 1) % 24;
        tree = tree.hardlink(
            format!("/d{other:02}/second name of {d:02}"),
            format!("/d{d:02}/below/deep 1"),
            meta(0o600),
        );
    }
    tree
}

/// The tree of what no path reaches in an image, read under a policy with ranges listed: all
/// that it holds, by its own paths, and what each name in its root is.
type Unreached = fn(
    &[u8],
    ReadPolicy,
    &[(u64, u64)],
) -> Result<(Whole, Vec<ferrosys::btrfs::UnreachedKind>), String>;

/// What tells an inode from every other in a test of [`hold_unreached`]: the tree it is in,
/// for a family that numbers its inodes in each apart, and its number.
type InodeId = (u64, u64);

/// What [`hold_unreached`] asks of a block of an image and an inode: whether the block holds
/// the inode's own record, and whether it holds any record of the inode.
type Holds<'a> = &'a dyn Fn(&Range<usize>, InodeId) -> (bool, bool);

/// What [`hold_unreached`] met: how many names it found in the tree that a read did not give,
/// how many blocks cost a read every name, how many names in a root stood for a directory
/// whose inode did not read and how many for one a path reaches, and how many names in a root
/// named a tree beside the first.
#[derive(Default, Debug)]
struct Met {
    found: usize,
    whole: usize,
    lost: usize,
    reached: usize,
    in_another_tree: usize,
}

/// What a pass over a whole tree says of a block it goes on past, after the block's own words.
const SAID_BY_THE_PASS: &str = ", so an inode among them that no path reaches is not found";

/// Hold the tree of what no path reaches in `image` to what the image holds, once each of
/// `leaves`, a block of a tree of its files, does not read. Every name a read of the damaged
/// image does not give is in that tree, with what the sound image holds there, unless the block
/// held its inode. `inodes` gives the inode at each path of the sound image, and `first` the
/// tree a name in the root is of where it names none.
fn hold_unreached(
    what: &str,
    image: &[u8],
    (read, unreached): (Reading, Unreached),
    leaves: &[Range<usize>],
    (inodes, holds, first): (&BTreeMap<String, InodeId>, Holds<'_>, u64),
) -> Met {
    use ferrosys::btrfs::UnreachedKind;
    let sound = read(image, ReadPolicy::Lenient, &[]).expect("the image reads");
    // On a sound image a path reaches every inode, strictly read as well.
    for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
        let (tree, tops) = unreached(image, policy, &[]).expect("the tree of a sound image");
        assert_eq!(tree.entries.len(), 1, "{what}: {:?}", tree.entries.keys());
        assert!(tops.is_empty() && tree.said.is_empty(), "{what}");
    }
    let by_inode: BTreeMap<InodeId, &str> = inodes
        .iter()
        .map(|(path, inode)| (*inode, path.as_str()))
        .collect();
    let mut damaged = image.to_vec();
    let (mut met, mut said_by_the_pass) = (Met::default(), 0usize);
    for leaf in leaves {
        let sector = leaf.start + SECTOR..leaf.start + 2 * SECTOR;
        let flip = |image: &mut [u8]| image[sector.clone()].iter_mut().for_each(|b| *b ^= 0x5A);
        flip(&mut damaged);
        let at = leaf.start;
        let given = read(&damaged, ReadPolicy::Lenient, &[]);
        let nothing = BTreeMap::new();
        let given = given.as_ref().map_or(&nothing, |given| &given.entries);
        let (tree, tops) = unreached(&damaged, ReadPolicy::Lenient, &[])
            .unwrap_or_else(|e| panic!("{what}: {at}: the tree of what no path reaches: {e}"));
        assert!(!tree.said.is_empty(), "{what}: {at}: nothing is said");
        for kind in &tops {
            match kind {
                UnreachedKind::LostDirectory => met.lost += 1,
                UnreachedKind::ReachedDirectory => met.reached += 1,
                _ => {}
            }
        }
        // The pass over the whole tree says of a block only what the walk did not.
        for said in tree
            .said
            .iter()
            .filter(|said| said.ends_with(SAID_BY_THE_PASS))
        {
            said_by_the_pass += 1;
            let block = said
                .split(": ")
                .find(|part| {
                    part.starts_with("tree block at ") || part.starts_with("tree node at ")
                })
                .unwrap_or_else(|| panic!("{what}: {at}: {said}"));
            let of_it = tree
                .said
                .iter()
                .filter(|other| other.contains("the records it held") && other.contains(block));
            assert_eq!(of_it.count(), 1, "{what}: {at}: {block}: {:?}", tree.said);
        }
        // Each name in the tree is a name of the sound image that the read does not give.
        let mut placed = std::collections::BTreeSet::new();
        for (path, entry) in &tree.entries {
            let Some(below) = path.strip_prefix("/#") else {
                assert!(path.is_empty(), "{what}: {at}: {path}");
                continue;
            };
            let (top, tail) = below
                .split_once('/')
                .map_or((below, None), |(top, tail)| (top, Some(tail)));
            let number = |text: &str| -> u64 {
                text.parse()
                    .unwrap_or_else(|_| panic!("{what}: {at}: {path}"))
            };
            let id = match top.split_once(':') {
                Some((tree, inode)) => (number(tree), number(inode)),
                None => (first, number(top)),
            };
            met.in_another_tree += usize::from(tail.is_none() && id.0 != first);
            let of = by_inode
                .get(&id)
                .unwrap_or_else(|| panic!("{what}: {at}: {path} is of no inode"));
            let name = match tail {
                Some(tail) => format!("{of}/{tail}"),
                // A directory standing for the one of that number is the tree's own.
                None if entry.0 != sound.entries[*of].0 => continue,
                None => (*of).to_string(),
            };
            let held = sound
                .entries
                .get(&name)
                .unwrap_or_else(|| panic!("{what}: {at}: {path} is no name of the image"));
            assert!(
                !given.contains_key(&name),
                "{what}: {at}: {path} is reached as {name}"
            );
            if !holds(leaf, inodes[&name]).1 {
                assert!(
                    held == entry,
                    "{what}: {at}: {path} is not what {name} holds"
                );
            }
            placed.insert(name);
        }
        // Each name the read does not give is in the tree, unless the block held its inode, or
        // the read gives the inode by another of its names.
        let reached: std::collections::BTreeSet<InodeId> =
            given.keys().map(|path| inodes[path]).collect();
        let mut all = true;
        for path in sound.entries.keys().filter(|path| !path.is_empty()) {
            if given.contains_key(path) {
                all = false;
                continue;
            }
            if reached.contains(&inodes[path]) || holds(leaf, inodes[path]).0 {
                assert!(!placed.contains(path), "{what}: {at}: {path}");
                continue;
            }
            assert!(
                placed.contains(path),
                "{what}: {at}: {path} is in neither tree: {:?}",
                tree.said
            );
            met.found += 1;
        }
        met.whole += usize::from(all);
        flip(&mut damaged);
    }
    assert!(
        said_by_the_pass > 0,
        "{what}: the pass over the tree said nothing"
    );
    met
}

/// The tree of what no path reaches in a btrfs filesystem.
fn btrfs_unreached(
    image: &[u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<(Whole, Vec<btrfs::UnreachedKind>), String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_btrfs_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut tree = reader.unreached().map_err(|e| e.to_string())?;
    let tops = tree.tops().iter().map(|top| top.kind).collect();
    let mut parts = BTreeMap::new();
    let entries = entries(&mut tree, &mut parts).map_err(|e| e.to_string())?;
    Ok((gave(entries, parts, tree.passed_deviations(), &read), tops))
}

/// A file of a btrfs filesystem that a block of the tree cut off from every path is found by
/// its inode, under the name the inode records and below the directory it records.
#[test]
fn a_btrfs_file_no_path_reaches_is_found_by_what_its_inode_records() {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let image = btrfs::format(nested_directories(), size, options)
        .expect("format")
        .into_bytes();
    let held = items(&image);
    let of_files = |block: &Range<usize>| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within.next().is_some_and(|(tree, ..)| *tree == FS_TREE)
    };
    let mut leaves = util::btrfs_blocks(&image);
    leaves.retain(of_files);
    let inodes = btrfs_inodes(&image);
    let holds = |block: &Range<usize>, inode: InodeId| btrfs_holds(&held, block, inode);
    let reads: (Reading, Unreached) = (btrfs, btrfs_unreached);
    let met = hold_unreached("btrfs", &image, reads, &leaves, (&inodes, &holds, FS_TREE));
    // Each way a file is lost to a path has been met: its directory's inode, its directory's
    // names, and the root directory's inode, which loses every name.
    assert!(
        met.found > 0 && met.whole > 0 && met.lost > 0 && met.reached > 0,
        "{met:?}"
    );
}

/// The subvolume and the number of the inode at each path of a btrfs filesystem.
fn btrfs_inodes(image: &[u8]) -> BTreeMap<String, InodeId> {
    let mut reader = open_btrfs(image, ReadPolicy::Strict, &[]).expect("open");
    let walked = reader.walk().expect("a walk").into_iter();
    walked
        .map(|entry| {
            let path = String::from_utf8(entry.path).expect("a path");
            (path, (entry.node.tree, entry.node.inode))
        })
        .collect()
}

/// Whether `block` holds the record of inode `inode`, and whether it holds any record of it,
/// by the items `held` of a btrfs image.
fn btrfs_holds(held: &[Item], block: &Range<usize>, (tree, inode): InodeId) -> (bool, bool) {
    let within = held.iter().filter(|(.., at)| block.contains(&at.start));
    let mut of = within.filter(|(owner, (object, ..), _)| (*owner, *object) == (tree, inode));
    let any = of.clone().next().is_some();
    (of.any(|(_, (_, kind, _), _)| *kind == INODE), any)
}

/// A file in a subvolume no path reaches is found as one in the first tree is, and a directory
/// of the subvolume stands in the root under the subvolume's id and its own number.
#[test]
fn a_btrfs_file_no_path_reaches_is_found_in_a_subvolume() {
    let meta = |mode| Metadata::new(mode, TIME);
    let mut tree = TreeBuilder::new()
        .directory("/vault", meta(0o755))
        .directory("/vault/deep", meta(0o755))
        .file("/beside", b"beside the vault".to_vec(), meta(0o644));
    for d in 0..12u8 {
        tree = tree.directory(format!("/vault/deep/d{d:02}"), meta(0o755));
        for f in 0..10usize {
            let name = format!("/vault/deep/d{d:02}/file {f:02} of directory {d:02}");
            tree = tree.file(name, vec![b'a' + d; 600 + 17 * f], meta(0o644));
        }
    }
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME)
        .plan(plan)
        .subvolume(btrfs::SubvolumeRequest::new("/vault/deep", [0x44; 16]));
    let image = btrfs::format(tree, size, options)
        .expect("format")
        .into_bytes();
    let inodes = btrfs_inodes(&image);
    let subvolume = inodes["/vault/deep"].0;
    assert_ne!(subvolume, FS_TREE, "a subvolume of its own");
    let held = items(&image);
    let mut leaves = util::btrfs_blocks(&image);
    leaves.retain(|block| {
        let mut within = held.iter().filter(|(.., at)| block.contains(&at.start));
        within
            .next()
            .is_some_and(|(tree, ..)| [FS_TREE, subvolume].contains(tree))
    });
    let holds = |block: &Range<usize>, inode: InodeId| btrfs_holds(&held, block, inode);
    let reads: (Reading, Unreached) = (btrfs, btrfs_unreached);
    let met = hold_unreached("btrfs", &image, reads, &leaves, (&inodes, &holds, FS_TREE));
    assert!(met.found > 0 && met.in_another_tree > 0, "{met:?}");

    // The subvolume's root directory is where the root tree links the subvolume, under the name
    // it is linked by: below the directory standing for the one whose inode is lost.
    let vault = inodes["/vault"];
    let record = held
        .iter()
        .find(|(tree, (object, kind, _), _)| (*tree, *object, *kind) == (vault.0, vault.1, INODE));
    let at = record.expect("the directory's record").2.start / 4096 * 4096;
    let mut damaged = image.clone();
    damaged[at + SECTOR..at + 2 * SECTOR]
        .iter_mut()
        .for_each(|byte| *byte ^= 0x5A);
    let (tree, _) = btrfs_unreached(&damaged, ReadPolicy::Lenient, &[]).expect("the tree");
    let linked = format!("/#{}/deep/d00", vault.1);
    assert!(
        tree.entries.contains_key(&linked),
        "{:?}",
        tree.entries.keys().take(8).collect::<Vec<_>>()
    );
}

/// An inode no path reaches whose record lies in the bytes a reader was told are bad is given,
/// and said to be from them. A strict read refuses it.
#[test]
fn a_btrfs_inode_no_path_reaches_is_held_to_the_list() {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let mut image = btrfs::format(nested_directories(), size, options)
        .expect("format")
        .into_bytes();
    let inodes = btrfs_inodes(&image);
    let held = items(&image);
    // The block of a directory's inode, and the record of a file in the directory that is in
    // another block.
    let dir = inodes["/d09"];
    let file = inodes["/d09/file 003 of the directory"];
    let record = |id: InodeId| {
        let of = |(tree, (object, kind, _), _): &&Item| (*tree, *object, *kind);
        let found = held.iter().find(|item| of(item) == (id.0, id.1, INODE));
        found.expect("an inode's record").2.clone()
    };
    let (lost, kept) = (record(dir), record(file));
    let block = lost.start / 4096 * 4096;
    assert!(
        !(block..block + 4096).contains(&kept.start),
        "the file's record is apart"
    );
    image[block + SECTOR..block + 2 * SECTOR]
        .iter_mut()
        .for_each(|byte| *byte ^= 0x5A);

    let listed = [(kept.start as u64, kept.len() as u64)];
    let path = format!("/#{}/file 003 of the directory", dir.1);
    let (tree, _) = btrfs_unreached(&image, ReadPolicy::Lenient, &listed).expect("the tree");
    assert!(
        tree.entries.contains_key(&path),
        "{:?}",
        tree.entries.keys()
    );
    let of_it = format!("inode {}: ", file.1);
    let said = tree.said.iter().find(|said| said.contains(&of_it));
    assert!(
        said.is_some_and(|said| said.contains("the inode") && said.contains("failed")),
        "{:?}",
        tree.said
    );
    assert_eq!(tree.taken, listed);
    // With nothing listed, nothing is said of the inode.
    let (tree, _) = btrfs_unreached(&image, ReadPolicy::Lenient, &[]).expect("the tree");
    assert!(!tree.said.iter().any(|said| said.contains(&of_it)));
}

/// A btrfs record that is the last of its block is the answer to a search for its key whatever
/// the block after it holds, so a file whose last record of where its bytes are ends a block
/// reads whole where the block after does not read.
#[test]
fn a_btrfs_file_reads_where_the_block_after_its_last_record_does_not() {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let image = btrfs::format(nested_directories(), size, options)
        .expect("format")
        .into_bytes();
    let sound = btrfs(&image, ReadPolicy::Lenient, &[]).expect("it reads");
    let inodes = btrfs_inodes(&image);
    let held = items(&image);
    // The leaves of the tree of files, in key order, each with its first and its last key.
    type Key = (u64, u8, u64);
    let mut leaves: Vec<(Range<usize>, Key, Key)> = Vec::new();
    for block in util::btrfs_blocks(&image) {
        let within = held.iter().filter(|(.., at)| block.contains(&at.start));
        let keys: Vec<_> = within
            .filter(|(tree, ..)| *tree == FS_TREE)
            .map(|(_, key, _)| *key)
            .collect();
        if let (Some(first), Some(last)) = (keys.iter().min(), keys.iter().max()) {
            leaves.push((block, *first, *last));
        }
    }
    leaves.sort_by_key(|(_, first, _)| *first);
    let mut damaged = image.clone();
    let (mut met, mut kinds) = (0, std::collections::BTreeSet::new());
    for pair in leaves.windows(2) {
        let ((_, _, last), (after, first, _)) = (&pair[0], &pair[1]);
        // The last record of a file or a directory ends the block, and the next is another's.
        if first.0 == last.0 {
            continue;
        }
        let Some((path, _)) = inodes.iter().find(|(_, id)| **id == (FS_TREE, last.0)) else {
            continue;
        };
        let sector = after.start + SECTOR..after.start + 2 * SECTOR;
        damaged[sector.clone()].iter_mut().for_each(|b| *b ^= 0x5A);
        if let Ok(given) = btrfs(&damaged, ReadPolicy::Lenient, &[])
            && let Some(got) = given.entries.get(path)
        {
            assert!(got == &sound.entries[path], "{path} at {}", after.start);
            let said = given
                .said
                .iter()
                .find(|said| said.starts_with(&format!("{path}: ")));
            assert_eq!(said, None, "{path}");
            met += 1;
            kinds.insert(last.1);
        }
        damaged[sector].iter_mut().for_each(|b| *b ^= 0x5A);
    }
    // A block ends on a record of a file's bytes, which a read of them reads on from, and on a
    // record of another kind, which a read of its attributes reads on from.
    assert!(
        met > 0 && kinds.contains(&EXTENT_DATA) && kinds.len() > 1,
        "{met} of {kinds:?}"
    );
}

/// Where the top block of a tree of files does not read, nothing of the tree is found, and the
/// tree of what no path reaches is empty and says why. A strict read refuses the filesystem.
#[test]
fn the_tree_of_what_no_path_reaches_is_empty_where_the_top_of_a_tree_does_not_read() {
    let size = 256 << 20;
    let plan = btrfs::PlanRequest::new(size)
        .node_size(btrfs::NodeSize::Bytes(4096))
        .metadata_profile(btrfs::Profile::Single);
    let options = btrfs::FormatOptions::new([0x22; 16], TIME).plan(plan);
    let of_btrfs = btrfs::format(nested_directories(), size, options)
        .expect("format")
        .into_bytes();
    // The block of the tree of files at the highest level: its owner is at byte 88 and its
    // level at byte 100.
    let tops = util::btrfs_blocks(&of_btrfs).into_iter().filter(|block| {
        let at = block.start;
        of_btrfs[at + 64..at + 72] != *b"_BHRfS_M"
            && of_btrfs[at + 88..at + 96] == 5u64.to_le_bytes()
    });
    let top = tops
        .max_by_key(|block| of_btrfs[block.start + 100])
        .expect("a block of the tree");
    assert!(
        of_btrfs[top.start + 100] > 0,
        "a tree of more blocks than one"
    );

    let volume =
        apfs::VolumeRequest::new(apfs::VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = apfs::FormatOptions::new([0x11; 16], TIME, volume);
    let entries = nested_directories().into_entries();
    let of_apfs = apfs::format(entries, 64 << 20, options)
        .expect("format")
        .into_bytes();
    let nodes = apfs_tree_nodes(&of_apfs);
    let (_, level, at) = nodes
        .iter()
        .max_by_key(|(_, level, _)| *level)
        .expect("a node");
    assert!(*level > 0, "a tree of more nodes than one");

    let images: [(&str, Vec<u8>, usize, Unreached); 2] = [
        ("btrfs", of_btrfs, top.start, btrfs_unreached),
        ("apfs", of_apfs, *at, apfs_unreached),
    ];
    for (what, mut image, at, unreached) in images {
        image[at + SECTOR..at + 2 * SECTOR]
            .iter_mut()
            .for_each(|byte| *byte ^= 0x5A);
        assert!(
            unreached(&image, ReadPolicy::Strict, &[]).is_err(),
            "{what}"
        );
        let (tree, tops) =
            unreached(&image, ReadPolicy::Lenient, &[]).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(tops.is_empty() && tree.entries.len() == 1, "{what}");
        let top = "the top of the tree";
        let said = tree.said.iter().filter(|said| said.contains(top));
        assert_eq!(said.count(), 1, "{what}: {:?}", tree.said);
        let root = "no path reaches a file";
        let said = tree.said.iter().filter(|said| said.contains(root));
        assert_eq!(said.count(), 1, "{what}: {:?}", tree.said);
    }
}

/// The tree of what no path reaches in an APFS volume.
fn apfs_unreached(
    image: &[u8],
    policy: ReadPolicy,
    bad: &[(u64, u64)],
) -> Result<(Whole, Vec<apfs::UnreachedKind>), String> {
    let (source, read) = util::Watched::new(Cursor::new(image));
    let mut reader = open_apfs_from(source, policy, bad).map_err(|e| e.to_string())?;
    let mut tree = reader.unreached().map_err(|e| e.to_string())?;
    let tops = tree.tops().iter().map(|top| top.kind).collect();
    let mut parts = BTreeMap::new();
    let entries = entries(&mut tree, &mut parts).map_err(|e| e.to_string())?;
    Ok((gave(entries, parts, tree.passed_deviations(), &read), tops))
}

/// A file of an APFS volume that a node of the tree cut off from every path is found by its
/// inode, under the name the inode records and below the directory it records.
#[test]
fn an_apfs_file_no_path_reaches_is_found_by_what_its_inode_records() {
    use apfs::ondisk::record_kind;
    let volume =
        apfs::VolumeRequest::new(apfs::VolumeName::new("Data").expect("a name"), [0x33; 16]);
    let options = apfs::FormatOptions::new([0x11; 16], TIME, volume);
    let entries = nested_directories().into_entries();
    let image = apfs::format(entries, 64 << 20, options).expect("format");
    let image = image.into_bytes();
    let leaves = apfs_leaves(&image);
    let mut inodes = BTreeMap::new();
    let mut reader = open_apfs(&image, ReadPolicy::Strict, &[]).expect("open");
    for entry in reader.walk().expect("a walk") {
        let path = String::from_utf8(entry.path).expect("a path");
        inodes.insert(path, (0, entry.node.inode));
    }
    let holds = |block: &Range<usize>, (_, inode): InodeId| {
        let (_, records) = leaves
            .iter()
            .find(|(leaf, _)| leaf == block)
            .expect("a leaf");
        let mut of = records.iter().filter(|(object, _)| *object == inode);
        let any = of.clone().next().is_some();
        (of.any(|(_, kind)| *kind == record_kind::INODE), any)
    };
    let blocks: Vec<Range<usize>> = leaves.iter().map(|(block, _)| block.clone()).collect();
    let reads: (Reading, Unreached) = (apfs, apfs_unreached);
    let met = hold_unreached("apfs", &image, reads, &blocks, (&inodes, &holds, 0));
    // Each way a file is lost to a path has been met: its directory's inode, its directory's
    // names, and the root directory's inode, which loses every name.
    assert!(
        met.found > 0 && met.whole > 0 && met.lost > 0 && met.reached > 0,
        "{met:?}"
    );
}
