//! What the reader targets share: the answers a reader's parts are held to, and a mutation that
//! keeps the checksums it found.
//!
//! An image a fuzzer made has no right answer to compare with. It has the reader's own: a
//! filesystem read two ways is one filesystem. [`one_tree`] holds a family's reader to that,
//! through the surface every family answers by, so one body holds all of them.
//!
//! A structure under a checksum is refused at the checksum when a mutation lands in it, and
//! nothing past the refusal is reached. The functions here that begin `seals_in_` find what holds
//! in an input before it is mutated, and [`mutate`] seals half of the mutated inputs again.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::mem::discriminant;
use std::ops::Range;

use ferrosys::{
    choose, Attributes, BadRanges, FsTree, Limits, NodeKind, OpenOptions, ReadPolicy, Synthesis,
    TreeError,
};

/// The most of one file [`one_tree`] reads. A file's length is a number the image declares.
const FILE_CAP: usize = 64 * 1024;

/// The most file content one listing of a tree reads.
const CONTENT_BUDGET: usize = 1 << 20;

/// The most names one listing of a tree gathers.
const NAMES: usize = 2048;

/// The most of those that are looked up by path, each a descent from the root.
const LOOKUPS: usize = 256;

/// How far into an input every other sector is listed as bad.
const HOLED: usize = 1 << 20;

/// The bytes a filesystem is moved along by, to be read at a base.
const BASE: u64 = 512;

/// The fuzzer's bytes as a source, with [`BASE`] bytes in front of them or none.
pub struct Placed<'d> {
    data: &'d [u8],
    base: u64,
    at: u64,
}

impl Read for Placed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = if self.at < self.base {
            let n = buf.len().min((self.base - self.at) as usize);
            // No byte of any structure, so a read that forgets the base does not find zeros.
            buf[..n].fill(0xA5);
            n
        } else {
            let from = usize::try_from(self.at - self.base).unwrap_or(usize::MAX);
            let rest = self.data.get(from..).unwrap_or_default();
            let n = buf.len().min(rest.len());
            buf[..n].copy_from_slice(&rest[..n]);
            n
        };
        self.at += n as u64;
        Ok(n)
    }
}

impl Seek for Placed<'_> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
            SeekFrom::End(by) => (self.base + self.data.len() as u64).checked_add_signed(by),
        };
        self.at = at.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

/// What a read of one property answered: the property, or which kind of refusal.
type Answer<P> = Result<P, TreeError>;

/// One name of a tree, and everything read of what it leads to.
struct Seen {
    path: Vec<u8>,
    kind: NodeKind,
    shared: Option<u64>,
    attributes: Answer<Attributes>,
    /// A file's content as far as it was read, as its length and a digest; a link's target the
    /// same way.
    content: Answer<(usize, u64)>,
}

/// `path` as a message shows it.
fn shown(path: &[u8]) -> String {
    path.escape_ascii().to_string()
}

fn digest(bytes: &[u8]) -> (usize, u64) {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    (bytes.len(), hasher.finish())
}

/// Up to `cap` bytes of `node` from its start, read `window` bytes at a time.
fn content<T: FsTree>(tree: &mut T, node: &T::Node, cap: usize, window: usize) -> Answer<Vec<u8>> {
    let mut whole = Vec::new();
    let mut buf = vec![0u8; window];
    while whole.len() < cap {
        let want = window.min(cap - whole.len());
        let n = tree.read_bytes(node, whole.len() as u64, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        whole.extend_from_slice(&buf[..n]);
    }
    Ok(whole)
}

/// Every name of `tree` and what it leads to, up to the bounds above.
///
/// Each file is read twice, by windows of two sizes, and the two reads are the same bytes.
fn listing<T: FsTree>(tree: &mut T) -> Result<Vec<Seen>, TreeError> {
    let synthesis = Synthesis::default();
    let mut seen: Vec<Seen> = Vec::new();
    let mut budget = CONTENT_BUDGET;
    tree.walk_tree(|tree, entry| -> Result<(), TreeError> {
        let content = match entry.kind {
            NodeKind::File { .. } => {
                let cap = FILE_CAP.min(budget);
                let whole = content(tree, &entry.node, cap, 4096);
                if let Ok(whole) = &whole {
                    budget -= whole.len();
                    if let Ok(again) = content(tree, &entry.node, cap, 1021) {
                        assert!(
                            *whole == again,
                            "{} reads as other bytes through another window",
                            shown(&entry.path)
                        );
                    }
                }
                whole
            }
            NodeKind::Symlink => tree.link_target(&entry.node),
            _ => Ok(Vec::new()),
        };
        seen.push(Seen {
            attributes: tree.stat(&entry.node, &synthesis),
            content: content.map(|bytes| digest(&bytes)),
            path: entry.path,
            kind: entry.kind,
            shared: entry.shared,
        });
        Ok(())
    })?;
    Ok(seen)
}

/// Whether two reads of one property answered alike: the same property, or the same kind of
/// refusal.
fn alike<P: PartialEq>(a: &Answer<P>, b: &Answer<P>) -> bool {
    match (a, b) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => discriminant(a) == discriminant(b),
        _ => false,
    }
}

/// Whether `error` says the image is damaged.
fn blames(error: &TreeError) -> bool {
    matches!(error, TreeError::Malformed { .. })
}

/// Hold a walk of the part that is every path of `whole` to `whole`.
///
/// More paths than [`LOOKUPS`] are not looked for, and a bound that stops a lookup says nothing
/// of the image.
fn choose_every<T: FsTree>(tree: &mut T, whole: &[Seen]) {
    if whole.len() > LOOKUPS {
        return;
    }
    // Last first, so that a directory is not simply whole before what is in it is looked for.
    let below = whole.iter().rev().filter(|entry| !entry.path.is_empty());
    let Ok(chosen) = choose(tree, below.map(|entry| &entry.path)) else {
        return;
    };
    tree.keep_to(Some(chosen.part))
        .expect("a reader takes a part");
    let mut paths = Vec::new();
    let walked = tree.walk_tree(|_, entry| -> Result<(), TreeError> {
        paths.push(entry.path);
        Ok(())
    });
    assert!(
        walked.is_ok(),
        "a part does not walk where the whole does: {walked:?}"
    );
    let whole: Vec<_> = whole.iter().map(|entry| shown(&entry.path)).collect();
    let paths: Vec<_> = paths.iter().map(|path| shown(path)).collect();
    assert_eq!(paths, whole, "a part of every path is not the whole");
}

/// Hold a reader's answers about one input to each other.
///
/// `open` opens the filesystem at the options' base in the source it is given, and `clean`
/// scans it and says whether the scan found nothing. `beyond` is whether a refusal of a file's
/// content is one the family's scan documents that it does not look for.
///
/// - The same filesystem further into its source, read at that base, gives the same tree.
/// - What a strict read gives, a lenient one gives.
/// - Where the scan finds nothing, a strict read opens the filesystem and walks it, refuses
///   nothing in it as damage, and reads each file to the length it declares. A lenient read
///   goes past nothing. Each path the walk made resolves to what the walk found there.
/// - A lenient read held to every path the walk made gives those paths again.
///
/// Two more lenient reads are made, and are only to end: one told that every byte is bad, and one
/// told so of every other sector, which has records that another copy is read for.
pub fn one_tree<'d, T: FsTree>(
    data: &'d [u8],
    open: impl Fn(Placed<'d>, OpenOptions) -> Result<T, TreeError>,
    clean: impl Fn(&mut T) -> bool,
    beyond: impl Fn(&TreeError) -> bool,
) {
    let placed = |base| Placed { data, base, at: 0 };
    let options = OpenOptions::new()
        .policy(ReadPolicy::Lenient)
        .limits(Limits::new().max_walk_entries(NAMES));

    let at_start = open(placed(0), options.clone());
    let further = open(placed(BASE), options.clone().base(BASE));
    let (mut tree, mut moved) = match (at_start, further) {
        (Ok(tree), Ok(moved)) => (tree, moved),
        (Err(_), Err(_)) => return,
        (Ok(_), Err(e)) => panic!("opens at the source's start and not further in: {e}"),
        (Err(e), Ok(_)) => panic!("opens further into the source and not at its start: {e}"),
    };
    let clean = clean(&mut tree);
    let lenient = match (listing(&mut tree), listing(&mut moved)) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.len(), b.len(), "a base changes how many names there are");
            for (a, b) in a.iter().zip(&b) {
                assert!(
                    a.path == b.path
                        && a.kind == b.kind
                        && a.shared == b.shared
                        && alike(&a.attributes, &b.attributes)
                        && alike(&a.content, &b.content),
                    "a base changes what {} is, or {}",
                    shown(&a.path),
                    shown(&b.path)
                );
            }
            Some(a)
        }
        (Err(a), Err(b)) if discriminant(&a) == discriminant(&b) => {
            assert!(!(clean && blames(&a)), "a clean image does not walk: {a}");
            None
        }
        (a, b) => panic!(
            "a base changes whether the tree walks: {:?}, {:?}",
            a.err(),
            b.err()
        ),
    };
    if clean {
        let past = tree.passed_deviations();
        assert!(
            past.is_empty(),
            "a lenient read goes past {:?} on an image the scan calls clean",
            past.findings()
        );
    }

    if let (Some(whole), Ok(mut tree)) = (&lenient, open(placed(0), options.clone())) {
        choose_every(&mut tree, whole);
    }

    // Bytes listed as bad, which are asked about at each step and refuse nothing.
    let every_byte = "0 18446744073709551615 listed\n".to_string();
    let every_other = (0..data.len().min(HOLED))
        .step_by(1024)
        .map(|at| format!("{at} 512 listed\n"))
        .collect();
    for list in [every_byte, every_other] {
        let bad = BadRanges::parse(list.as_bytes()).expect("a list of ranges");
        if let Ok(mut listed) = open(placed(0), options.clone().bad_ranges(bad)) {
            let _ = listing(&mut listed);
        }
    }

    let mut tree = match open(placed(0), options.policy(ReadPolicy::Strict)) {
        Ok(tree) => tree,
        Err(e) => {
            assert!(!(clean && blames(&e)), "a clean image does not open: {e}");
            return;
        }
    };
    let strict = match listing(&mut tree) {
        Ok(strict) => strict,
        Err(e) => {
            assert!(!(clean && blames(&e)), "a clean image does not walk: {e}");
            return;
        }
    };
    if let Some(lenient) = &lenient {
        assert_eq!(strict.len(), lenient.len(), "a policy changes the names");
        for (s, l) in strict.iter().zip(lenient) {
            assert!(
                s.path == l.path
                    && s.kind == l.kind
                    && s.shared == l.shared
                    && (s.attributes.is_err() || s.attributes == l.attributes)
                    && (s.content.is_err() || s.content == l.content),
                "a strict read and a lenient one disagree about {}",
                shown(&s.path)
            );
        }
    }
    if !clean {
        return;
    }
    let synthesis = Synthesis::default();
    let mut budget = CONTENT_BUDGET;
    for (at, entry) in strict.iter().enumerate() {
        let path = shown(&entry.path);
        let content = entry.content.as_ref().err().filter(|e| !beyond(e));
        for refused in [entry.attributes.as_ref().err(), content] {
            if let Some(refused) = refused.filter(|e| blames(e)) {
                panic!("a clean image's {path} is refused: {refused}");
            }
        }
        if let (NodeKind::File { size }, Ok((read, _))) = (entry.kind, &entry.content) {
            let cap = FILE_CAP.min(budget);
            budget -= read;
            let all = usize::try_from(size).unwrap_or(usize::MAX).min(cap);
            assert_eq!(*read, all, "a clean image's {path} is not its own length");
        }
        // A link's path resolves to what the link leads to, which the walk found elsewhere.
        if at < LOOKUPS && entry.kind != NodeKind::Symlink {
            let path_or_root = if entry.path.is_empty() {
                &b"/"[..]
            } else {
                &entry.path
            };
            match tree.find(path_or_root) {
                Ok(found) => {
                    assert_eq!(found.kind, entry.kind, "{path} looks up as another thing");
                    let attributes = tree.stat(&found.node, &synthesis);
                    assert!(
                        alike(&attributes, &entry.attributes),
                        "{path} looks up with other attributes"
                    );
                }
                Err(e) => assert!(
                    matches!(e, TreeError::LimitExceeded { .. }),
                    "a clean image's {path} does not look up: {e}"
                ),
            }
        }
    }
}

/// Something in an input that a checksum covers and holds, and how to write that checksum again.
pub struct Seal {
    at: Range<usize>,
    write: fn(&mut [u8]),
}

/// Read the tree of what no path reaches, `tree`, as a caller can: every name of it, what is
/// there, and a few paths it may or may not hold.
pub fn drive_unreached<T: FsTree>(tree: &mut T) {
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

/// Mutate the first `size` bytes of `data`, and in half the cases, by `seed`, write the checksum
/// again over each of `seals` that is still inside it.
///
/// The seals are of the input before the mutation. What did not hold there is left as it is, so
/// a checksum that is wrong stays an input as well.
pub fn mutate(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    seals: fn(&[u8]) -> Vec<Seal>,
) -> usize {
    if seed & 1 == 0 {
        return libfuzzer_sys::fuzzer_mutate(data, size, max_size);
    }
    let seals = seals(&data[..size]);
    let size = libfuzzer_sys::fuzzer_mutate(data, size, max_size);
    for seal in seals {
        if let Some(object) = data[..size].get_mut(seal.at) {
            (seal.write)(object);
        }
    }
    size
}

fn get_u32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Every whole object of `len` bytes in `data` for which `holds`, one after another from its
/// start, all-zero checksums passed over.
fn objects(data: &[u8], len: usize, holds: fn(&[u8]) -> bool, write: fn(&mut [u8])) -> Vec<Seal> {
    data.chunks_exact(len)
        .enumerate()
        .filter(|(_, object)| object[..4] != [0; 4] && holds(object))
        .map(|(i, _)| Seal {
            at: i * len..(i + 1) * len,
            write,
        })
        .collect()
}

/// The superblock of an ext filesystem, where its checksum holds.
pub fn seals_in_ext(data: &[u8]) -> Vec<Seal> {
    use ferrosys::ext::ondisk::superblock_checksum;
    const AT: Range<usize> = 1024..2048;
    const CHECKSUM: usize = 1020;
    let holds = data
        .get(AT)
        .is_some_and(|sb| get_u32(sb, CHECKSUM) == Some(superblock_checksum(sb)));
    let write = |sb: &mut [u8]| {
        let sum = superblock_checksum(sb);
        sb[CHECKSUM..].copy_from_slice(&sum.to_le_bytes());
    };
    holds
        .then_some(Seal { at: AT, write })
        .into_iter()
        .collect()
}

/// Every object of an APFS container, a block each, whose checksum holds.
pub fn seals_in_apfs(data: &[u8]) -> Vec<Seal> {
    use ferrosys::apfs::ondisk::{seal, verify};
    objects(data, 4096, verify, seal)
}

/// The superblock and every tree block of a btrfs filesystem whose crc32c holds.
pub fn seals_in_btrfs(data: &[u8]) -> Vec<Seal> {
    use ferrosys::btrfs::ondisk::checksum;
    const SUPERBLOCK: Range<usize> = 65536..69632;
    const NODE_SIZE: usize = 0x94;
    fn holds(object: &[u8]) -> bool {
        get_u32(object, 0) == Some(checksum(object))
    }
    fn write(object: &mut [u8]) {
        let sum = checksum(object);
        object[..4].copy_from_slice(&sum.to_le_bytes());
    }
    let Some(sb) = data.get(SUPERBLOCK) else {
        return Vec::new();
    };
    let node = match get_u32(sb, NODE_SIZE) {
        Some(n @ 4096..=65536) if n.is_power_of_two() => n as usize,
        _ => return Vec::new(),
    };
    let mut seals = objects(data, node, holds, write);
    if holds(sb) {
        seals.push(Seal {
            at: SUPERBLOCK,
            write,
        });
    }
    seals
}

/// Both boot regions of an exFAT volume, and every directory entry set, whose checksums hold.
pub fn seals_in_exfat(data: &[u8]) -> Vec<Seal> {
    use ferrosys::exfat::ondisk::{
        boot_checksum, checksum_sector_value, entry_set_checksum, write_checksum_sector,
    };
    /// Sectors a boot region's checksum covers; the one after them holds it.
    const COVERED: usize = 11;
    const SECTOR_SHIFT: usize = 108;
    const FILE: u8 = 0x85;
    const ENTRY: usize = 32;

    let sector = match data.get(SECTOR_SHIFT) {
        Some(shift @ 9..=12) => 1usize << shift,
        _ => return Vec::new(),
    };
    let write_region = |region: &mut [u8]| {
        let (covered, last) = region.split_at_mut(region.len() / (COVERED + 1) * COVERED);
        write_checksum_sector(last, boot_checksum(covered));
    };
    let mut seals = Vec::new();
    for at in 0..2 {
        let at = at * sector * (COVERED + 1)..(at + 1) * sector * (COVERED + 1);
        if let Some(region) = data.get(at.clone()) {
            let (covered, last) = region.split_at(sector * COVERED);
            if checksum_sector_value(last) == Some(boot_checksum(covered)) {
                seals.push(Seal {
                    at,
                    write: write_region,
                });
            }
        }
    }
    for at in (0..data.len()).step_by(ENTRY) {
        // A set is its file entry and the entries that counts, 2 to 18 of them.
        if data[at] != FILE || !matches!(data.get(at + 1), Some(2..=18)) {
            continue;
        }
        let set = at..at + ENTRY * (1 + usize::from(data[at + 1]));
        if let Some(entries) = data.get(set.clone()) {
            if entries[2..4] == entry_set_checksum(entries).to_le_bytes() {
                seals.push(Seal {
                    at: set,
                    write: |entries| {
                        let sum = entry_set_checksum(entries);
                        entries[2..4].copy_from_slice(&sum.to_le_bytes());
                    },
                });
            }
        }
    }
    seals
}
