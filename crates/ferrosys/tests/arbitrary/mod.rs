//! An arbitrary source tree for the families that write one through the shared
//! [`TreeBuilder`], and the one comparison that holds what comes back to what went in.
//!
//! Each family's property target draws its own geometry and states its own [`Envelope`]: how
//! long a name is, which kinds of entry the format has, and what it keeps of the metadata. The
//! tree is built **inside** that envelope, constructively: a name is unique in its directory, a
//! hard link names a file that exists, a time is one the format holds. So a refusal that is not
//! about capacity is a finding, and never an input the generator should not have made.
//!
//! What goes in is compared with what comes back through [`FsTree`] alone, which is how every
//! sink reads a filesystem. [`compare`] walks it, then asks for every path and every directory
//! again by name.

// Each family's target uses its own subset; what it leaves out would otherwise fail the
// dead-code lint in that target alone.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{FileFailurePersistence, TestRunner};

use ferrosys::{
    Child, FsTree, Metadata, NodeKind, Synthesis, Timestamp, TreeBuilder, TreeEntry, TreeError,
};

/// The case count for a tier, with `PROPTEST_CASES` overriding it for a longer campaign, and
/// failures kept in `regressions`.
///
/// The default failure persistence does not work here and fails quietly: proptest looks for the
/// source file's crate root and, from an integration test, does not find one, so it warns and
/// persists nothing. Named, a failing case is written to the file and replayed on every run
/// after it.
pub fn config(cases: u32, regressions: &'static str) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(cases);
    ProptestConfig {
        cases,
        max_shrink_iters: 4096,
        // In milliseconds: a case with a large file is slow to run, and a failure is worth
        // reporting before it is worth making small.
        max_shrink_time: 20_000,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(regressions))),
        ..ProptestConfig::default()
    }
}

/// Bytes in one page of a [`Sparse`] image.
const PAGE: usize = 4096;

/// An image in memory as its pages that hold a byte other than zero, so that a volume of many
/// gigabytes costs what is written into it.
#[derive(Default)]
pub struct Sparse {
    pages: BTreeMap<u64, Box<[u8; PAGE]>>,
    len: u64,
    at: u64,
}

impl Sparse {
    /// The first byte two images differ at, or `None` where they are the same image.
    pub fn first_difference(&self, other: &Self) -> Option<u64> {
        static ZEROS: [u8; PAGE] = [0; PAGE];
        let numbers: BTreeSet<u64> = self
            .pages
            .keys()
            .chain(other.pages.keys())
            .copied()
            .collect();
        let differing = numbers.into_iter().find_map(|number| {
            let page = |image: &'_ Self| *image.pages.get(&number).map_or(&ZEROS, |p| &**p);
            let (a, b) = (page(self), page(other));
            let at = a.iter().zip(&b).position(|(x, y)| x != y)?;
            Some(number * PAGE as u64 + at as u64)
        });
        differing.or_else(|| (self.len != other.len).then(|| self.len.min(other.len)))
    }

    /// Write the image to `path` as a sparse file.
    pub fn write_file(&self, path: &Path) {
        let mut file = std::fs::File::create(path).expect("create the image");
        for (number, page) in &self.pages {
            let at = number * PAGE as u64;
            file.seek(SeekFrom::Start(at)).expect("seek the image");
            let bytes = usize::try_from(self.len - at).map_or(PAGE, |left| left.min(PAGE));
            file.write_all(&page[..bytes]).expect("write the image");
        }
        file.set_len(self.len).expect("size the image");
    }
}

impl Write for Sparse {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let (number, within) = (self.at / PAGE as u64, (self.at % PAGE as u64) as usize);
            let take = (PAGE - within).min(buf.len() - done);
            let bytes = &buf[done..done + take];
            if let Some(page) = self.pages.get_mut(&number) {
                page[within..within + take].copy_from_slice(bytes);
            } else if bytes.iter().any(|&b| b != 0) {
                let mut page = Box::new([0; PAGE]);
                page[within..within + take].copy_from_slice(bytes);
                self.pages.insert(number, page);
            }
            self.at += take as u64;
            done += take;
        }
        self.len = self.len.max(self.at);
        Ok(done)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Sparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (number, within) = (self.at / PAGE as u64, (self.at % PAGE as u64) as usize);
        let left = usize::try_from(self.len.saturating_sub(self.at)).unwrap_or(usize::MAX);
        let take = (PAGE - within).min(buf.len()).min(left);
        match self.pages.get(&number) {
            Some(page) => buf[..take].copy_from_slice(&page[within..within + take]),
            None => buf[..take].fill(0),
        }
        self.at += take as u64;
        Ok(take)
    }
}

impl Seek for Sparse {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => self.len.checked_add_signed(by),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
        }
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.at)
    }
}

/// What a name's length is counted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameUnit {
    /// UTF-16 code units: FAT, exFAT, and what macOS holds an APFS name to.
    Utf16,
    /// Bytes.
    Byte,
}

/// The longest name every family here holds, in its own [`NameUnit`].
const LONGEST_NAME: usize = 255;

impl NameUnit {
    fn of(self, c: char) -> usize {
        match self {
            NameUnit::Utf16 => c.len_utf16(),
            NameUnit::Byte => c.len_utf8(),
        }
    }
}

/// What one family holds of a tree, which is what the generator stays inside.
pub struct Envelope {
    /// The unit a file's bytes are placed in: a cluster, a sector or a block. File lengths are
    /// drawn from either side of its multiples.
    pub unit: u32,
    /// The longest file, which is at most [`LONGEST_FILE`].
    pub longest_file: u64,
    /// The longest a [`Tree`]'s one large file is, or zero for a volume with no room for one.
    pub largest: u64,
    /// What a name's length is counted in.
    pub name_unit: NameUnit,
    /// The first and the last whole second an entry's times reach.
    pub seconds: (i64, i64),
    /// The first whole second a birth time reaches, where that is later.
    pub first_birth: i64,
    /// Whether the format has an owner, a mode and a change time of its own, and with them
    /// every kind of entry: links, devices, pipes and sockets.
    pub posix: bool,
    /// The longest symbolic link target.
    pub longest_target: usize,
    /// Attribute value lengths to draw beside the small ones, each one an entry can hold under
    /// a name of up to [`XATTR_NAME_LEN`] bytes. Empty for a format with no attributes.
    pub xattr_edges: Vec<usize>,
    /// Whether a directory may be the root of a subvolume, which no hard link reaches into.
    pub subvolumes: bool,
    /// What the format keeps of an entry's metadata.
    pub kept: fn(&Metadata, directory: bool) -> Metadata,
}

/// The length of every attribute name the generator makes.
pub const XATTR_NAME_LEN: usize = 8;

/// The longest file a case holds, where its volume has room for one. Past the mebibyte a btrfs
/// extent ends at, and small enough that a tree of the longest is held in memory.
pub const LONGEST_FILE: u64 = (2 << 20) + 5;

/// The shapes a name takes. What differs between them is what FAT's short names are made from,
/// and the rest are names like any other to a family without them.
#[derive(Clone, Copy, Debug)]
pub enum Style {
    /// A name that is its own short name.
    Short,
    /// The same in lower case, which a short name records in a bit or a long name beside it.
    Lower,
    /// Mixed case, which only a long name holds.
    Mixed,
    /// More than one dot.
    Dotted,
    /// Spaces inside.
    Spaced,
    /// The name a shortened one is given, held by a file of its own.
    Tail,
    /// One six-letter beginning for every name, so each short name needs a number.
    Long,
}

/// Letters a name is made longer with, in and out of ASCII and of the first Unicode plane.
const LETTERS: &[char] = &['n', 'é', 'ß', 'ω', 'Ж', 'Ａ', '漢', '𝔉'];

/// A name: its shape, which of a few it is, so that the same name turns up in more than one
/// directory, and the letter and length it is padded to.
#[derive(Clone, Copy, Debug)]
pub struct Name {
    style: Style,
    number: u8,
    pad: Option<(char, u8)>,
}

impl Name {
    fn text(self, unit: NameUnit) -> String {
        let n = self.number;
        let mut name = match self.style {
            Style::Short => format!("F{n}.TXT"),
            Style::Lower => format!("g{n}.txt"),
            Style::Mixed => format!("Hh{n}.Txt"),
            Style::Dotted => format!("j.{n}.tar.gz"),
            Style::Spaced => format!("k {n} k"),
            Style::Tail => format!("LONGNA~{n}"),
            Style::Long => format!("longname {n}"),
        };
        if let Some((letter, to)) = self.pad {
            let mut units: usize = name.chars().map(|c| unit.of(c)).sum();
            while units + unit.of(letter) <= usize::from(to) {
                name.push(letter);
                units += unit.of(letter);
            }
        }
        name
    }
}

/// A file's length.
#[derive(Clone, Copy, Debug)]
pub enum Size {
    /// This many units, and one byte short of them, exactly them, or one byte past them.
    Units(u8, i8),
    /// About a mebibyte, which is where a btrfs extent ends, to the byte either side.
    Mebibyte(i8),
    /// A count of bytes.
    Bytes(u32),
}

impl Size {
    fn resolve(self, unit: u32, longest: u64) -> u64 {
        match self {
            Size::Units(units, delta) => {
                (u64::from(units) * u64::from(unit)).saturating_add_signed(delta.into())
            }
            Size::Mebibyte(delta) => (1u64 << 20).saturating_add_signed(delta.into()),
            Size::Bytes(bytes) => bytes.into(),
        }
        .min(longest)
    }
}

/// What a file holds.
#[derive(Clone, Copy, Debug)]
pub enum Fill {
    /// Words that say which file they are of and how far into it they are, so that a unit in
    /// the wrong place, or of the wrong file, reads as neither.
    Words,
    /// Zeros, which a writer may leave out.
    Zeros,
    /// Words with whole units of zeros between them.
    Holes,
}

/// The bytes of the `file`th file of a tree.
fn content(file: usize, len: u64, fill: Fill, unit: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len as usize + 8);
    while (bytes.len() as u64) < len {
        let at = bytes.len() as u64;
        let zero = match fill {
            Fill::Words => false,
            Fill::Zeros => true,
            Fill::Holes => (at / u64::from(unit)) % 3 == 1,
        };
        let word = if zero {
            0
        } else {
            (file as u64 + 1) << 40 | (at / 8 + 1)
        };
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.truncate(len as usize);
    bytes
}

/// An instant within the seconds a format reaches.
#[derive(Clone, Copy, Debug)]
pub struct Instant {
    at: Second,
    nanos: u32,
}

/// Where in the range.
#[derive(Clone, Copy, Debug)]
enum Second {
    First,
    Last,
    /// This far past the first, turned round within the range.
    Past(u64),
}

impl Instant {
    fn resolve(self, (first, last): (i64, i64)) -> Timestamp {
        let secs = match self.at {
            Second::First => first,
            Second::Last => last,
            Second::Past(by) => first + (by % (last - first + 1).cast_unsigned()).cast_signed(),
        };
        let mut time = Timestamp::from_secs(secs);
        time.nanos = self.nanos;
        time
    }
}

/// What an entry is. A selector is resolved against what the tree holds by then.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// A directory, and whether it is asked for as the root of a subvolume.
    Dir(bool),
    File(Size, Fill),
    /// A symbolic link, and the length of its target.
    Symlink(u16),
    /// A second name for one of the entries before it that is not a directory.
    HardLink(u16),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
    Socket,
}

/// One entry, before its selectors are resolved.
#[derive(Clone, Debug)]
pub struct Item {
    /// Which of the directories before it holds it.
    parent: u16,
    name: Name,
    kind: Kind,
    mode: u16,
    owner: (u32, u32),
    modified: Instant,
    accessed: Instant,
    changed: Instant,
    born: Option<Instant>,
    /// Each attribute's value length, as a small count or one of the envelope's edges.
    xattrs: Vec<Result<u8, u8>>,
}

/// A tree, before it is held to an [`Envelope`].
#[derive(Clone, Debug)]
pub struct Tree {
    items: Vec<Item>,
    /// Small files beside each other in one directory, which is what makes one that is longer
    /// than the unit it is stored in.
    crowd: (u16, u16),
    /// A file ahead of every other, in 255ths of the envelope's largest, so that what follows
    /// it lies where only a volume with much in it puts anything.
    large: u8,
}

impl Tree {
    /// The tree with the largest file its envelope has.
    pub fn with_the_largest(mut self) -> Self {
        self.large = u8::MAX;
        self
    }
}

fn name() -> impl Strategy<Value = Name> {
    let style = prop::sample::select(vec![
        Style::Short,
        Style::Lower,
        Style::Mixed,
        Style::Dotted,
        Style::Spaced,
        Style::Tail,
        Style::Long,
        Style::Long,
    ]);
    // A FAT long name is stored thirteen units to an entry, and an exFAT one fifteen.
    let lengths = vec![
        12u8, 13, 14, 15, 16, 25, 26, 27, 30, 31, 38, 39, 40, 254, 255,
    ];
    let pad = (prop::sample::select(LETTERS), prop::sample::select(lengths));
    (style, 0u8..12, prop::option::weighted(0.4, pad)).prop_map(|(style, number, pad)| Name {
        style,
        number,
        pad,
    })
}

fn instant() -> impl Strategy<Value = Instant> {
    let at = prop_oneof![
        1 => Just(Second::First),
        1 => Just(Second::Last),
        6 => any::<u64>().prop_map(Second::Past),
    ];
    let nanos = prop_oneof![
        Just(0u32),
        Just(1),
        Just(9_999_999),
        Just(10_000_000),
        Just(999_999_999),
        0u32..1_000_000_000,
    ];
    (at, nanos).prop_map(|(at, nanos)| Instant { at, nanos })
}

fn size() -> impl Strategy<Value = Size> {
    prop_oneof![
        5 => (0u8..5, -1i8..=1).prop_map(|(units, delta)| Size::Units(units, delta)),
        1 => (0u8..40, -1i8..=1).prop_map(|(units, delta)| Size::Units(units, delta)),
        1 => (-1i8..=1).prop_map(Size::Mebibyte),
        4 => (0u32..20_000).prop_map(Size::Bytes),
    ]
}

fn fill() -> impl Strategy<Value = Fill> {
    prop_oneof![
        8 => Just(Fill::Words),
        1 => Just(Fill::Zeros),
        2 => Just(Fill::Holes),
    ]
}

fn kind(posix: bool) -> BoxedStrategy<Kind> {
    let dir = any::<bool>().prop_map(Kind::Dir);
    let file = (size(), fill()).prop_map(|(size, fill)| Kind::File(size, fill));
    if !posix {
        return prop_oneof![1 => dir, 3 => file].boxed();
    }
    let target = prop_oneof![1u16..80, 1u16..5000];
    let device = (0u32..=255, prop_oneof![0u32..256, 0u32..=0xF_FFFF]);
    prop_oneof![
        5 => dir,
        12 => file,
        3 => target.prop_map(Kind::Symlink),
        4 => any::<u16>().prop_map(Kind::HardLink),
        1 => device.clone().prop_map(|(major, minor)| Kind::CharDevice(major, minor)),
        1 => device.prop_map(|(major, minor)| Kind::BlockDevice(major, minor)),
        1 => Just(Kind::Fifo),
        1 => Just(Kind::Socket),
    ]
    .boxed()
}

fn item(posix: bool) -> impl Strategy<Value = Item> {
    let id = prop::sample::select(vec![0u32, 1, 1000, 65_534, 65_536, u32::MAX - 1]);
    let xattr = prop_oneof![any::<u8>().prop_map(Ok), any::<u8>().prop_map(Err)];
    (
        (any::<u16>(), name(), kind(posix)),
        (0u16..0o10000, (id.clone(), id)),
        (instant(), instant(), instant(), prop::option::of(instant())),
        prop::collection::vec(xattr, 0..4),
    )
        .prop_map(
            |((parent, name, kind), (mode, owner), (modified, accessed, changed, born), xattrs)| {
                Item {
                    parent,
                    name,
                    kind,
                    mode,
                    owner,
                    modified,
                    accessed,
                    changed,
                    born,
                    xattrs,
                }
            },
        )
}

/// A tree of a family that holds every kind of entry, or of one that holds files and
/// directories alone.
pub fn tree(posix: bool) -> impl Strategy<Value = Tree> {
    let crowd = prop_oneof![3 => Just(0u16), 1 => 1u16..40, 1 => 100u16..600];
    (
        prop::collection::vec(item(posix), 0..40),
        (any::<u16>(), crowd),
        prop_oneof![7 => Just(0u8), 1 => any::<u8>()],
    )
        .prop_map(|(items, crowd, large)| Tree {
            items,
            crowd,
            large,
        })
}

/// What a node is and holds.
#[derive(Clone, PartialEq, Eq)]
pub enum What {
    Directory,
    File(Vec<u8>),
    Symlink(Vec<u8>),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
    Socket,
}

impl std::fmt::Debug for What {
    /// A file by its length, since its bytes would fill the report of whatever else is wrong.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            What::Directory => f.write_str("Directory"),
            What::File(bytes) => write!(f, "File({} bytes)", bytes.len()),
            What::Symlink(target) => write!(f, "Symlink({})", target.escape_ascii()),
            What::CharDevice(major, minor) => write!(f, "CharDevice({major}, {minor})"),
            What::BlockDevice(major, minor) => write!(f, "BlockDevice({major}, {minor})"),
            What::Fifo => f.write_str("Fifo"),
            What::Socket => f.write_str("Socket"),
        }
    }
}

/// One entry of a tree: what it is, its metadata, and its attributes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub what: What,
    pub meta: Metadata,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// A tree inside its envelope: the source a formatter takes, and what must come back.
pub struct Realized {
    pub source: TreeBuilder,
    /// The root, where the format keeps anything of it.
    pub root: Option<Entry>,
    /// Every other entry by its path.
    pub entries: BTreeMap<Vec<u8>, Entry>,
    /// The names of each file that has more than one.
    pub links: BTreeSet<BTreeSet<Vec<u8>>>,
    /// The directories asked for as subvolumes.
    pub subvolumes: Vec<Vec<u8>>,
}

/// Hold `tree` to `envelope`.
pub fn realize(tree: &Tree, envelope: &Envelope) -> Realized {
    let mut source = TreeBuilder::new();
    let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    // Each directory, and the subvolume it is in.
    let mut dirs: Vec<(Vec<u8>, usize)> = vec![(Vec::new(), 0)];
    // Each file a link may name, by the subvolume it is in, and every name it has.
    let mut files: Vec<(usize, BTreeSet<Vec<u8>>)> = Vec::new();
    let mut subvolumes = Vec::new();

    // The root takes the metadata of whichever entry is first.
    let root = tree.items.first().filter(|_| envelope.posix).map(|first| {
        let meta = metadata(first, envelope);
        let kept = (envelope.kept)(&meta, true);
        (meta, kept)
    });
    if let Some((meta, _)) = &root {
        source = source.root(*meta);
    }

    let plain = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
    let large = envelope.largest * u64::from(tree.large) / 255;
    if large > 0 {
        let bytes = content(tree.items.len(), large, Fill::Words, envelope.unit);
        source = source.file("/a large file", bytes.clone(), plain);
        let entry = Entry {
            what: What::File(bytes),
            meta: (envelope.kept)(&plain, false),
            xattrs: BTreeMap::new(),
        };
        entries.insert(b"/a large file".to_vec(), entry);
    }

    for (index, item) in tree.items.iter().enumerate() {
        let (parent, volume) = dirs[usize::from(item.parent) % dirs.len()].clone();
        let join = |name: &str| [&parent[..], b"/", name.as_bytes()].concat();
        let mut path = join(&item.name.text(envelope.name_unit));
        if entries.contains_key(&path) {
            path = join(&format!("other {index}"));
        }
        let meta = metadata(item, envelope);

        let mut kind = item.kind;
        if let Kind::HardLink(selector) = kind {
            let here: Vec<usize> = (0..files.len()).filter(|&f| files[f].0 == volume).collect();
            if let Some(&file) = here.get(usize::from(selector) % here.len().max(1)) {
                let target = files[file].1.first().expect("a file has a name").clone();
                source = source.hardlink(path.clone(), target.clone(), meta);
                entries.insert(path.clone(), entries[&target].clone());
                files[file].1.insert(path);
                continue;
            }
            kind = Kind::File(Size::Units(1, 0), Fill::Words);
        }

        let what = match kind {
            Kind::Dir(subvolume) => {
                let inside = if subvolume && envelope.subvolumes {
                    subvolumes.push(path.clone());
                    subvolumes.len()
                } else {
                    volume
                };
                dirs.push((path.clone(), inside));
                source = source.directory(path.clone(), meta);
                What::Directory
            }
            Kind::File(size, fill) => {
                let len = size.resolve(envelope.unit, envelope.longest_file);
                let bytes = content(index, len, fill, envelope.unit);
                source = source.file(path.clone(), bytes.clone(), meta);
                What::File(bytes)
            }
            Kind::Symlink(len) => {
                let len = usize::from(len).min(envelope.longest_target);
                let target: Vec<u8> = b"to/".iter().copied().cycle().take(len).collect();
                source = source.symlink(path.clone(), target.clone(), meta);
                What::Symlink(target)
            }
            Kind::CharDevice(major, minor) => {
                source = source.char_device(path.clone(), major, minor, meta);
                What::CharDevice(major, minor)
            }
            Kind::BlockDevice(major, minor) => {
                source = source.block_device(path.clone(), major, minor, meta);
                What::BlockDevice(major, minor)
            }
            Kind::Fifo => {
                source = source.fifo(path.clone(), meta);
                What::Fifo
            }
            Kind::Socket => {
                source = source.socket(path.clone(), meta);
                What::Socket
            }
            Kind::HardLink(_) => unreachable!("a link that names nothing became a file above"),
        };

        // Attributes go on what a Linux and a Darwin filesystem both take them on.
        let mut xattrs = BTreeMap::new();
        if matches!(what, What::Directory | What::File(_)) && !envelope.xattr_edges.is_empty() {
            for (which, len) in item.xattrs.iter().enumerate() {
                let len = match *len {
                    Ok(small) => small.into(),
                    Err(edge) => {
                        envelope.xattr_edges[usize::from(edge) % envelope.xattr_edges.len()]
                    }
                };
                let name = format!("user.a{which:02}").into_bytes();
                assert_eq!(name.len(), XATTR_NAME_LEN);
                let value = content(index, len as u64, Fill::Words, envelope.unit);
                source = source.xattr(name.clone(), value.clone());
                xattrs.insert(name, value);
            }
        }

        if what != What::Directory {
            files.push((volume, BTreeSet::from([path.clone()])));
        }
        let meta = (envelope.kept)(&meta, what == What::Directory);
        entries.insert(path, Entry { what, meta, xattrs });
    }

    let (home, _) = &dirs[usize::from(tree.crowd.0) % dirs.len()];
    for n in 0..tree.crowd.1 {
        let path = [&home[..], format!("/crowded file {n:04}").as_bytes()].concat();
        let bytes = content(tree.items.len() + 1 + usize::from(n), 20, Fill::Words, 1);
        source = source.file(path.clone(), bytes.clone(), plain);
        let entry = Entry {
            what: What::File(bytes),
            meta: (envelope.kept)(&plain, false),
            xattrs: BTreeMap::new(),
        };
        entries.insert(path, entry);
    }

    Realized {
        source,
        root: root.map(|(_, meta)| Entry {
            what: What::Directory,
            meta,
            xattrs: BTreeMap::new(),
        }),
        entries,
        links: files
            .into_iter()
            .map(|(_, names)| names)
            .filter(|names| names.len() > 1)
            .collect(),
        subvolumes,
    }
}

/// An entry's metadata as the source states it.
fn metadata(item: &Item, envelope: &Envelope) -> Metadata {
    let modified = item.modified.resolve(envelope.seconds);
    let accessed = item.accessed.resolve(envelope.seconds);
    let directory = matches!(item.kind, Kind::Dir(_));
    let meta = if envelope.posix {
        let changed = item.changed.resolve(envelope.seconds);
        Metadata::new(item.mode, modified)
            .owned_by(item.owner.0, item.owner.1)
            .with_times(accessed, changed, modified)
    } else {
        // What a read hands back where the format has no field for it, so nothing is lost. The
        // one bit there is a field for is whether the entry can be written.
        let mode = if directory { 0o755 } else { 0o644 };
        let writable = item.mode & 1 == 0;
        Metadata::new(if writable { mode } else { mode & !0o222 }, modified)
            .with_times(accessed, modified, modified)
    };
    match item.born {
        Some(born) => {
            let first = envelope.seconds.0.max(envelope.first_birth);
            meta.with_birth_time(born.resolve((first, envelope.seconds.1)))
        }
        None => meta,
    }
}

/// A failed comparison, or a read that failed, either of which fails the case.
struct Wrong(String);

impl From<TreeError> for Wrong {
    fn from(e: TreeError) -> Self {
        Wrong(format!("a read failed: {e}"))
    }
}

/// Every byte of a file, taken in pieces that begin and end off every boundary.
fn bytes_of<T: FsTree>(tree: &mut T, node: &T::Node, size: u64) -> Result<Vec<u8>, TreeError> {
    let mut bytes = Vec::with_capacity(size as usize);
    let mut piece = vec![0u8; 65_521];
    loop {
        let got = tree.read_bytes(node, bytes.len() as u64, &mut piece)?;
        if got == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&piece[..got]);
    }
}

fn entry_of<T: FsTree>(tree: &mut T, kind: &NodeKind, node: &T::Node) -> Result<Entry, Wrong> {
    let what = match *kind {
        NodeKind::Directory => What::Directory,
        NodeKind::File { size, .. } => {
            let bytes = bytes_of(tree, node, size)?;
            if bytes.len() as u64 != size {
                return Err(Wrong(format!(
                    "a file of {size} bytes read back {}",
                    bytes.len()
                )));
            }
            What::File(bytes)
        }
        NodeKind::Symlink => What::Symlink(tree.link_target(node)?),
        NodeKind::CharDevice { major, minor, .. } => What::CharDevice(major, minor),
        NodeKind::BlockDevice { major, minor, .. } => What::BlockDevice(major, minor),
        NodeKind::Fifo => What::Fifo,
        NodeKind::Socket => What::Socket,
        _ => return Err(Wrong("a kind of node this does not know".to_string())),
    };
    let attributes = tree.stat(node, &Synthesis::new())?;
    Ok(Entry {
        what,
        meta: attributes.meta,
        xattrs: attributes
            .xattrs
            .into_iter()
            .map(|x| (x.name, x.value))
            .collect(),
    })
}

fn same(how: &str, path: &[u8], want: &Entry, got: &Entry) -> Result<(), Wrong> {
    if want == got {
        return Ok(());
    }
    let path = path.escape_ascii();
    if let (What::File(want), What::File(got)) = (&want.what, &got.what)
        && want != got
    {
        let at = want.iter().zip(got).position(|(a, b)| a != b);
        return Err(Wrong(format!(
            "{how} {path}: the content differs, {} bytes for {}, first at {at:?}",
            got.len(),
            want.len()
        )));
    }
    if want.xattrs != got.xattrs {
        let shape = |e: &Entry| -> Vec<(String, usize)> {
            e.xattrs
                .iter()
                .map(|(name, value)| (name.escape_ascii().to_string(), value.len()))
                .collect()
        };
        return Err(Wrong(format!(
            "{how} {path}: the attributes differ, {:?} for {:?}",
            shape(got),
            shape(want)
        )));
    }
    Err(Wrong(format!(
        "{how} {path}: {:?} {:?} came back for {:?} {:?}",
        got.what, got.meta, want.what, want.meta
    )))
}

/// Hold everything `tree` gives to what went in.
pub fn compare<T: FsTree>(tree: &mut T, want: &Realized) -> Result<(), TestCaseError> {
    compared(tree, want).map_err(|Wrong(why)| TestCaseError::fail(why))
}

fn compared<T: FsTree>(tree: &mut T, want: &Realized) -> Result<(), Wrong> {
    // Every name a walk gives.
    let mut left: BTreeSet<&[u8]> = want.entries.keys().map(Vec::as_slice).collect();
    let mut names: BTreeMap<u64, BTreeSet<Vec<u8>>> = BTreeMap::new();
    tree.walk_tree(|tree, entry: TreeEntry<T::Node>| -> Result<(), Wrong> {
        if entry.path.is_empty() {
            return match &want.root {
                Some(root) => same(
                    "the root",
                    b"/",
                    root,
                    &entry_of(tree, &entry.kind, &entry.node)?,
                ),
                None => Ok(()),
            };
        }
        let path = entry.path;
        let Some(expected) = want.entries.get(&path) else {
            return Err(Wrong(format!("{} was never written", path.escape_ascii())));
        };
        if !left.remove(path.as_slice()) {
            return Err(Wrong(format!("{} is walked twice", path.escape_ascii())));
        }
        same(
            "walked",
            &path,
            expected,
            &entry_of(tree, &entry.kind, &entry.node)?,
        )?;
        if let Some(id) = entry.shared {
            names.entry(id).or_default().insert(path);
        }
        Ok(())
    })?;
    if let Some(path) = left.first() {
        return Err(Wrong(format!("{} is not walked", path.escape_ascii())));
    }
    let links: BTreeSet<BTreeSet<Vec<u8>>> = names
        .into_values()
        .filter(|names| names.len() > 1)
        .collect();
    if links != want.links {
        return Err(Wrong(format!(
            "{} files with more than one name came back for {}, or not under the same names",
            links.len(),
            want.links.len()
        )));
    }

    // Every path asked for by name. A path that ends at a symbolic link is followed, to where
    // the tree has nothing.
    for (path, expected) in &want.entries {
        if matches!(expected.what, What::Symlink(_)) {
            continue;
        }
        let found: Child<T::Node> = tree.find(path)?;
        same(
            "found",
            path,
            expected,
            &entry_of(tree, &found.kind, &found.node)?,
        )?;
    }

    // Every directory listed.
    let mut listed: BTreeMap<&[u8], Vec<&[u8]>> = BTreeMap::from([(&b""[..], Vec::new())]);
    for (path, entry) in &want.entries {
        let at = path
            .iter()
            .rposition(|&b| b == b'/')
            .expect("a path has a separator");
        listed.entry(&path[..at]).or_default().push(&path[at + 1..]);
        if entry.what == What::Directory {
            listed.entry(path).or_default();
        }
    }
    for (path, mut names) in listed {
        names.sort_unstable();
        let dir = tree.find(if path.is_empty() { b"/" } else { path })?;
        let got: Vec<Vec<u8>> = tree.list(&dir.node)?.into_iter().map(|c| c.name).collect();
        if got != names {
            return Err(Wrong(format!(
                "{} lists {} names and holds {}, or not the same",
                path.escape_ascii(),
                got.len(),
                names.len()
            )));
        }
    }

    let usage = tree.usage()?;
    if usage.free > usage.total {
        return Err(Wrong(format!("more room free than there is: {usage:?}")));
    }
    Ok(())
}

/// One case of a family's property target: a geometry, and a tree to put in it.
pub trait Case: std::fmt::Debug {
    /// What the family holds of a tree at this geometry.
    fn envelope(&self) -> Envelope;

    /// The tree.
    fn tree(&self) -> &Tree;

    /// Format `want` into `image`. `false` is a refusal for want of room, and an error is any
    /// other.
    fn format(&self, want: &Realized, image: &mut Sparse) -> Result<bool, String>;

    /// Read `image` back with the family's own reader: a scan that finds nothing, and
    /// [`compare`].
    fn read_back(&self, image: Sparse, want: &Realized) -> Result<(), TestCaseError>;

    /// The image, and what is in it, or `None` where there was no room.
    fn build(&self) -> Result<Option<(Sparse, Realized)>, TestCaseError> {
        let want = realize(self.tree(), &self.envelope());
        let mut image = Sparse::default();
        match self.format(&want, &mut image) {
            Ok(built) => Ok(built.then_some((image, want))),
            Err(why) => Err(TestCaseError::fail(format!(
                "a tree inside the envelope was refused, and not for want of room: {why}"
            ))),
        }
    }

    /// What is written comes back.
    fn reads_back(&self) -> Result<(), TestCaseError> {
        match self.build()? {
            Some((image, want)) => self.read_back(image, &want),
            None => Ok(()),
        }
    }

    /// Two formats of one tree are one image.
    fn formats_alike_twice(&self) -> Result<(), TestCaseError> {
        match (self.build()?, self.build()?) {
            (Some((a, _)), Some((b, _))) => {
                let at = a.first_difference(&b);
                prop_assert!(at.is_none(), "two formats of one tree differ at {at:?}");
            }
            (None, None) => {}
            _ => prop_assert!(false, "one tree was written once and refused once"),
        }
        Ok(())
    }

    /// `checker`, the family's own, finds nothing wrong with the image.
    fn checks_clean(
        &self,
        checker: impl FnOnce(&Path) -> Result<String, String>,
    ) -> Result<(), TestCaseError> {
        if let Some((image, _)) = self.build()? {
            let dir = tempfile::tempdir().expect("a scratch directory");
            let path = dir.path().join("volume.img");
            image.write_file(&path);
            checker(&path).map_err(TestCaseError::fail)?;
        }
        Ok(())
    }
}

/// Hold a family's generator to building most of what it draws: 120 cases of a fixed run.
///
/// A property whose every case is refused passes and proves nothing.
pub fn mostly_builds<S: Strategy>(strategy: S)
where
    S::Value: Case,
{
    const SAMPLES: u32 = 120;
    let mut runner = TestRunner::deterministic();
    let mut built = 0;
    for _ in 0..SAMPLES {
        let case = strategy
            .new_tree(&mut runner)
            .expect("generate a case")
            .current();
        match case.build() {
            Ok(image) => built += u32::from(image.is_some()),
            Err(e) => panic!("the generator left the envelope: {e}\n{case:?}"),
        }
    }
    eprintln!("built {built} of {SAMPLES}");
    assert!(
        built * 4 > SAMPLES * 3,
        "only {built} of {SAMPLES} cases built an image"
    );
}
