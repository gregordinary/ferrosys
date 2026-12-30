//! The extraction surface: [`FsTree`], what a sink and a caller need of any family's
//! reader.
//!
//! Opening an image hands back that family's own reader, whole, because the families'
//! readers are not interchangeable. Draining one into somewhere else is the exception: a
//! tar archive, a directory tree on this host, and a listing all want the same four things
//! — walk the names, stat one, stream a file's bytes, resolve a link — and none of them
//! wants to know which format is underneath. A caller answering one request at a time wants
//! more: find a path, list a directory, find one name in it, and report the room. And a caller
//! after part of a tree holds the walk to that part.
//!
//! So this trait is those, kept to what those consumers call. Anything one
//! family alone can answer stays on that family's concrete reader, where a caller reaches
//! it by matching on what opening an image hands back.
//!
//! # What a stat means when the format has no such field
//!
//! [`stat`](FsTree::stat) hands back a complete [`Attributes`] whatever the family is,
//! because a sink writing a host file needs an owner and a mode and there is no such thing
//! as half of one. A family with no field for a property fills it from the [`Synthesis`]
//! the caller supplied and names the property in
//! [`synthesized`](Attributes::synthesized), so a sink records what was invented without
//! knowing which family invented it.

use crate::bad_ranges::RangesMet;
use crate::fidelity::{DoubtfulTime, Property, Synthesis};
use crate::finding::{Family, PassedDeviations};
use crate::mode;
use crate::part::TreePart;
use crate::source::Metadata;
#[cfg(any(feature = "fat", feature = "exfat"))]
use crate::time::ClockDoubt;
use crate::xattr::Xattr;

/// The most bytes of a file a sink asks [`FsTree::read_bytes`] for at a time. Large enough
/// that a big file is not a read per block, small enough that the buffer is not worth
/// thinking about.
///
/// It is a ceiling rather than the size: a file shorter than this gets a buffer its own size,
/// so a root filesystem of many small files does not allocate and zero a mebibyte per entry
/// to move a few hundred bytes through it.
pub(crate) const BODY_WINDOW: usize = 1 << 20;

/// The buffer a file of `size` bytes is read through: its own size, up to [`BODY_WINDOW`].
pub(crate) fn body_window(size: u64) -> usize {
    usize::try_from(size).unwrap_or(usize::MAX).min(BODY_WINDOW)
}

/// A failure reading a filesystem through the extraction surface.
///
/// The classification is shared: whether the source could not be read at all, whether the
/// filesystem's own bytes are wrong, whether it uses something this build does not follow,
/// whether a bound stopped the read, and whether a path names nothing are the answers a sink
/// acts on, and they mean the same thing for every family. The family's own message rides
/// along, and a caller that needs the family's *typed* error opens that family's reader
/// directly rather than going through this surface.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TreeError {
    /// The underlying source could not be read or sought.
    ///
    /// A failure of the environment, and no verdict on the filesystem: a disk that returns an
    /// error, or a permission withheld. A source that *ends* before what the filesystem says
    /// it holds is a property of what is being read, and is
    /// [`Malformed`](Self::Malformed) whichever family reads it.
    ///
    /// The `kind` is [`std::io::Error`]'s own classification, kept beside the message rather
    /// than folded into it because it is what a caller *acts* on, and acting on it should not
    /// require matching on text.
    ///
    /// It does not appear in the rendered message, because the message already says it:
    /// `message` is the underlying error rendered by [`std::io::Error`], which opens with the
    /// kind's own description. The field is the machine-readable half of a fact the text
    /// already carries.
    ///
    /// Every error in this crate records an i/o failure this way. They are separate variants
    /// on separate enums because their *other* variants are, and a caller matching on one
    /// should not reach through a wrapper for the two fields it wants.
    #[error("i/o error: {message}")]
    #[non_exhaustive]
    Io {
        /// How the underlying [`std::io::Error`] classified itself.
        kind: std::io::ErrorKind,
        /// The error rendered as text, for a message a person reads.
        message: String,
    },
    /// The filesystem's bytes are not what its format requires: a structure did not parse,
    /// a reference pointed outside the image, something failed its own checksum, or the
    /// source ends before the filesystem does.
    #[error("malformed {family} filesystem: {detail}", family = .family.as_str())]
    #[non_exhaustive]
    Malformed {
        /// The family whose reader refused.
        family: Family,
        /// That reader's own message.
        detail: String,
    },
    /// The image uses something this build's reader does not follow, so what it holds
    /// cannot be reported faithfully.
    #[error("unsupported {family} filesystem: {detail}", family = .family.as_str())]
    #[non_exhaustive]
    Unsupported {
        /// The family whose reader refused.
        family: Family,
        /// That reader's own message.
        detail: String,
    },
    /// What was asked for lies in one of the [`BadRanges`](crate::BadRanges) the reader was
    /// opened with, and the reader is strict.
    ///
    /// A statement about where the bytes came from, by the caller's own list, and no verdict
    /// on the filesystem.
    #[error("{family} filesystem over a bad range: {detail}", family = .family.as_str())]
    #[non_exhaustive]
    BadRange {
        /// The family whose reader refused.
        family: Family,
        /// That reader's own message, naming the bytes of the image.
        detail: String,
    },
    /// A read or an extraction would have exceeded a bound: one the caller set, through
    /// [`Limits`](crate::Limits) or as a sink's budget, or the longest path a walk builds.
    ///
    /// No verdict that the filesystem is malformed: a sound one can reach the caller's caps
    /// and the longest path. [`Bound::Entries`] is also reached by an image whose storage
    /// describes fewer names than it claims.
    #[error("{family} limit reached: {detail}", family = .family.as_str())]
    #[non_exhaustive]
    LimitExceeded {
        /// The family whose reader stopped.
        family: Family,
        /// Which bound applied.
        bound: Bound,
        /// That reader's own message, naming the bound that applied.
        detail: String,
    },
    /// A path names nothing in the filesystem: a component that is not there, one that is not a
    /// directory with a name after it, or a chain of symbolic links that does not end.
    ///
    /// A statement about the path that was asked for, and none about the filesystem.
    #[error(
        "no such path in the {family} filesystem: {}",
        crate::escape::printable(.path),
        family = .family.as_str()
    )]
    #[non_exhaustive]
    NotFound {
        /// The family whose reader looked.
        family: Family,
        /// The path, as it was given.
        path: Vec<u8>,
    },
}

impl TreeError {
    /// What [`FsTree::find`] answers for a `path` that names nothing in a tree of `family`:
    /// [`NotFound`](TreeError::NotFound), with the path as it was given.
    ///
    /// A tree implemented outside this crate answers a lookup the way every reader here does,
    /// so a caller matching on the variant reads one answer whichever tree it asked.
    #[must_use]
    pub fn not_found(family: Family, path: &[u8]) -> Self {
        TreeError::NotFound {
            family,
            path: path.to_vec(),
        }
    }

    /// What a read of `family`'s source that failed with `kind` reports.
    ///
    /// A source that ended is one shorter than the filesystem on it, which is the image's own
    /// fault and the same verdict in every family; any other failure is the source's.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    pub(crate) fn source(family: Family, kind: std::io::ErrorKind, message: String) -> Self {
        if kind == std::io::ErrorKind::UnexpectedEof {
            return TreeError::Malformed {
                family,
                detail: "the source ends before the filesystem does".to_string(),
            };
        }
        TreeError::Io { kind, message }
    }

    /// What a read `bound` stopped reports, in `family`'s words: `reason` is the family's own
    /// account of the bound it reached.
    pub(crate) fn limit(family: Family, bound: Bound, reason: &impl std::fmt::Display) -> Self {
        TreeError::LimitExceeded {
            family,
            bound,
            detail: reason.to_string(),
        }
    }
}

/// Which bound stopped a read, as [`TreeError::LimitExceeded`] reports it.
///
/// [`FileBytes`](Self::FileBytes) is the caller's, set through [`Limits`](crate::Limits), and a
/// read past it is one a larger setting carries out. [`Entries`](Self::Entries) is the
/// caller's cap too, or the names the image's storage has room to describe where that is
/// lower, which a well-formed filesystem never reaches. [`TotalBytes`](Self::TotalBytes) is the
/// caller's as well, set on the sink an extraction writes through or the manifest a tree is
/// recorded in.
/// [`PathBytes`](Self::PathBytes) is this crate's own and has no setting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Bound {
    /// [`Limits::max_file_bytes`](crate::Limits::max_file_bytes): a file, or an attribute's
    /// value, longer than the cap.
    FileBytes,
    /// [`Limits::max_walk_entries`](crate::Limits::max_walk_entries), or the names the
    /// image's storage has room to describe where that is lower: a walk, a directory, or a
    /// tree holding more entries than a read gathers.
    Entries,
    /// The longest path a walk builds, 4,096 bytes, which is Linux's `PATH_MAX`: a tree
    /// nested deeper than the paths a walk hands out reach. Every format here holds such a
    /// tree, and a scan reads one whole.
    PathBytes,
    /// The budget of a sink or a manifest, which is the caller's: the files and the attributes of
    /// one extraction, or the files a manifest reads and the lines it writes, coming to more
    /// bytes between them than it was given.
    TotalBytes,
}

/// What one extraction may write as file content and attribute values, or one manifest read as
/// content and write as lines, and how much of it the entries have come to.
///
/// A file's length is a claim the image makes, and [`Limits::max_file_bytes`](crate::Limits)
/// holds each claim alone. A tree of many files, each within that cap and each a hole or an
/// unwritten tail that reads as zeros, declares their sum, and an extraction writes it. So does
/// a tree whose nodes' attributes name one stored value between them, which is written once
/// for each. The budget is what holds the sum. It is a sink's, since the sum is of one
/// extraction and a reader serves any number of them.
#[derive(Debug)]
pub(crate) struct Budget {
    cap: u64,
    declared: u64,
}

impl Budget {
    /// A budget of `cap` bytes, none of them declared.
    pub(crate) const fn new(cap: u64) -> Self {
        Self { cap, declared: 0 }
    }

    /// How many bytes were counted.
    pub(crate) const fn declared(&self) -> u64 {
        self.declared
    }

    /// Count the `size` bytes the entry at `path` declares, as its content or as the values of
    /// its attributes, before any of them is written, or that the line recording it takes.
    ///
    /// `family` names the family the error reports, and is called only when the count passes
    /// the budget.
    ///
    /// # Errors
    ///
    /// [`TreeError::LimitExceeded`] naming [`Bound::TotalBytes`], the path whose length
    /// passed the budget, and the budget.
    // With no family compiled in, `family()` cannot return, for the reason
    // [`FsTree::check_file_size`] gives, and that build has no tree to call this for.
    #[cfg_attr(
        not(any(
            feature = "ext",
            feature = "fat",
            feature = "exfat",
            feature = "btrfs",
            feature = "apfs"
        )),
        allow(unreachable_code, unused_variables)
    )]
    pub(crate) fn declare(
        &mut self,
        family: impl FnOnce() -> Family,
        path: &[u8],
        size: u64,
    ) -> Result<(), TreeError> {
        self.declared = self.declared.saturating_add(size);
        if self.declared > self.cap {
            return Err(TreeError::limit(
                family(),
                Bound::TotalBytes,
                &format_args!(
                    "{}: the entries reached so far come to {} bytes between them, more than the \
                     {}-byte budget this run is held to",
                    crate::escape::printable(path),
                    self.declared,
                    self.cap
                ),
            ));
        }
        Ok(())
    }
}

/// The first name a walk met for each node that has more than one, and what its sink keeps
/// beside it: what a later name for the node is written as a link to.
///
/// Which nodes have more than one name is the image's claim, by the link count each records,
/// so an image can have every one of its files held here. Each is held as its own name beside
/// the directory's path, which the names in one directory share as a walk's frontier does, so
/// what an entry costs is its name however deep the directory lies.
pub(crate) struct FirstNames<A> {
    /// The directory of the name held last. A walk is depth-first, so the next is most often
    /// in it.
    dir: std::rc::Rc<[u8]>,
    held: std::collections::HashMap<u64, FirstName<A>>,
}

/// One node's first name, split where its directory ends.
struct FirstName<A> {
    dir: std::rc::Rc<[u8]>,
    name: Box<[u8]>,
    beside: A,
}

impl<A> FirstNames<A> {
    /// No node met.
    pub(crate) fn new() -> Self {
        Self {
            dir: std::rc::Rc::from(&b""[..]),
            held: std::collections::HashMap::new(),
        }
    }

    /// Hold `path` as the first name of the node `id`, with `beside` for a later name to take.
    pub(crate) fn insert(&mut self, id: u64, path: &[u8], beside: A) {
        let at = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
        let (dir, name) = path.split_at(at);
        if *self.dir != *dir {
            self.dir = std::rc::Rc::from(dir);
        }
        let first = FirstName {
            dir: std::rc::Rc::clone(&self.dir),
            name: Box::from(name),
            beside,
        };
        self.held.insert(id, first);
    }

    /// The first name of the node `id`, and what was kept beside it, where a walk has met one.
    pub(crate) fn get(&self, id: u64) -> Option<(Vec<u8>, &A)> {
        let first = self.held.get(&id)?;
        Some(([&first.dir, &first.name[..]].concat(), &first.beside))
    }
}

/// What a node in a filesystem tree is, as an extraction sees it.
///
/// This is the read-side mirror of [`EntryKind`](crate::EntryKind), and it differs in one
/// way: there is no hard-link variant. A second name for a node is not a *kind* — the node
/// is still a file — so it is reported through [`TreeEntry::shared`], which says which node
/// two names are both for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NodeKind {
    /// A directory.
    Directory,
    /// A regular file.
    File {
        /// The file's length in bytes, which is how much
        /// [`read_bytes`](FsTree::read_bytes) will yield.
        size: u64,
    },
    /// A symbolic link, whose target is read with [`link_target`](FsTree::link_target).
    Symlink,
    /// A character-special device node.
    CharDevice {
        /// Device major number.
        major: u32,
        /// Device minor number.
        minor: u32,
    },
    /// A block-special device node.
    BlockDevice {
        /// Device major number.
        major: u32,
        /// Device minor number.
        minor: u32,
    },
    /// A named pipe (FIFO).
    Fifo,
    /// A Unix-domain socket node.
    Socket,
}

impl NodeKind {
    /// What a node whose POSIX mode is `mode` is, or `None` where the mode's file-type bits
    /// name none of the seven types.
    ///
    /// `size` is the length a regular file has, and `device` the major and minor numbers a
    /// device node names. Neither is read for a node of another kind.
    ///
    /// ```
    /// # use ferrosys::NodeKind;
    /// assert_eq!(NodeKind::from_mode(0o100_644, 5, (0, 0)), Some(NodeKind::File { size: 5 }));
    /// assert_eq!(NodeKind::from_mode(0o644, 5, (0, 0)), None);
    /// ```
    #[must_use]
    pub const fn from_mode(mode: u16, size: u64, device: (u32, u32)) -> Option<Self> {
        let (major, minor) = device;
        Some(match mode & mode::TYPE_MASK {
            mode::DIR => Self::Directory,
            mode::REG => Self::File { size },
            mode::LNK => Self::Symlink,
            mode::CHR => Self::CharDevice { major, minor },
            mode::BLK => Self::BlockDevice { major, minor },
            mode::FIFO => Self::Fifo,
            mode::SOCK => Self::Socket,
            _ => return None,
        })
    }

    /// The file-type bits a POSIX mode has for a node of this kind.
    ///
    /// ```
    /// # use ferrosys::NodeKind;
    /// assert_eq!(NodeKind::Directory.mode_type(), 0o040_000);
    /// ```
    #[must_use]
    pub const fn mode_type(&self) -> u16 {
        match self {
            Self::Directory => mode::DIR,
            Self::File { .. } => mode::REG,
            Self::Symlink => mode::LNK,
            Self::CharDevice { .. } => mode::CHR,
            Self::BlockDevice { .. } => mode::BLK,
            Self::Fifo => mode::FIFO,
            Self::Socket => mode::SOCK,
        }
    }
}

/// One name in a directory: what it is called, what is there, and the family's own handle to
/// it — what [`FsTree::list`] hands back for each name, and [`FsTree::find`] for the one a path
/// ends at.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Child<N> {
    /// The name. For a name [`FsTree::list`] hands back, it is the one the directory stores.
    /// For the node [`FsTree::find`] reaches, it is the last component of the path as the
    /// caller wrote it: the caller's spelling where a family compares names without case, `..`
    /// or `.` where the path ends in one, and empty for the root and for a path of separators
    /// alone. A separator at the end of a path ends no component.
    pub name: Vec<u8>,
    /// What is there.
    pub kind: NodeKind,
    /// The family's own handle to it, which the by-node operations take.
    pub node: N,
}

impl<N> Child<N> {
    /// A name `name`, holding `kind`, reached through `node`.
    pub fn new(name: Vec<u8>, kind: NodeKind, node: N) -> Self {
        Self { name, kind, node }
    }
}

/// How much room a filesystem has, counted in the unit it allocates in.
///
/// The count is the filesystem's own account of itself, read from what it records: each family
/// documents at [`FsTree::usage`] where its numbers come from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Usage {
    /// Bytes one unit holds: the block, the cluster, or the sector the format allocates in.
    pub unit: u64,
    /// How many units the filesystem holds.
    pub total: u64,
    /// How many of them are not allocated to anything, by the filesystem's own account. Where
    /// a format stores some blocks more than once, its account may count each once; each
    /// family's [`FsTree::usage`] says which account it reads.
    pub free: u64,
}

impl Usage {
    /// `total` units of `unit` bytes, `free` of them unallocated.
    pub fn new(unit: u64, total: u64, free: u64) -> Self {
        Self { unit, total, free }
    }
}

/// The names a listing hands back, out of a directory's entries: `.` and `..` left out, every
/// other name held to the rule a walk holds a name to, and the rest in byte order of their
/// names.
///
/// The one place a listing's names are decided, for every family: what a walk would refuse to
/// make a path of is refused here too, so a caller resolving a name it was listed reaches what
/// a walk reaches. A name the directory lists twice is held as a walk holds it: `policy`
/// refuses the directory for it where it refuses integrity damage, and otherwise the listing
/// keeps the entry listed first, as a walk yields it.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn listed<T>(
    family: Family,
    policy: crate::policy::ReadPolicy,
    entries: impl IntoIterator<Item = (Vec<u8>, T)>,
) -> Result<Vec<(Vec<u8>, T)>, TreeError> {
    let mut out = Vec::new();
    for (name, keep) in entries {
        if crate::path::is_dot_entry(&name) {
            continue;
        }
        if crate::path::is_hostile_component(&name) {
            return Err(TreeError::Malformed {
                family,
                detail: format!(
                    "a directory entry carries a name no directory can hold: {}",
                    crate::escape::printable(&name)
                ),
            });
        }
        out.push((name, keep));
    }
    // A stable sort, so of two entries under one name the one listed first comes first.
    out.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(pair) = out.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        if policy.is_fatal(crate::finding::Severity::Integrity) {
            return Err(TreeError::Malformed {
                family,
                detail: format!(
                    "a directory lists the name {} twice",
                    crate::escape::printable(&pair[0].0)
                ),
            });
        }
        out.dedup_by(|later, earlier| later.0 == earlier.0);
    }
    Ok(out)
}

/// The name a path ends at, as [`FsTree::find`] reports it: its last component, empty for the
/// root.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn last_name(path: &[u8]) -> Vec<u8> {
    crate::path::canonical_parts(path)
        .last()
        .map_or_else(Vec::new, |name| name.to_vec())
}

/// A node `find` resolved that is not a directory, handed to `list`, as every family refuses it.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn not_a_directory(family: Family) -> TreeError {
    TreeError::Malformed {
        family,
        detail: "the node is not a directory".to_string(),
    }
}

/// One name a walk reached: where it is, what is there, and the family's own handle to it.
///
/// The handle is what the three by-node operations take, so a family hands back whatever it
/// already has — an inode for ext, a directory entry for FAT — and a sink never re-resolves
/// a path it was just given.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct TreeEntry<N> {
    /// Absolute path from the filesystem root, `/`-joined, always beginning with `/`.
    /// Empty for the root itself, which is the first entry a walk yields.
    pub path: Vec<u8>,
    /// What is at the path.
    pub kind: NodeKind,
    /// The node's identity, when the family says it may be reached by more than one name.
    ///
    /// Two entries carrying the same value are two names for one node — a hard link — and
    /// a sink writes the second as a link to the first rather than copying the contents.
    /// `None` where the family has no notion of a second name for one node, and where it
    /// has one but this node has only one name, which is what keeps a sink's table down to
    /// the tree's actual links rather than a path per file in it.
    pub shared: Option<u64>,
    /// The family's own handle to the node.
    pub node: N,
}

impl<N> TreeEntry<N> {
    /// An entry at `path` holding `kind`, reached through `node`, with no second name.
    #[must_use]
    pub fn new(path: Vec<u8>, kind: NodeKind, node: N) -> Self {
        Self {
            path,
            kind,
            shared: None,
            node,
        }
    }

    /// Declare that the node may be reached by more than one name, under the identity `id`.
    #[must_use]
    pub fn shared(mut self, id: u64) -> Self {
        self.shared = Some(id);
        self
    }
}

/// Everything a sink records about one node beyond what the walk carried.
///
/// Complete whichever family produced it: a sink writing a host file needs an owner, a
/// mode, and times, and a family with no field for one fills it from the caller's
/// [`Synthesis`] rather than leaving a hole. [`synthesized`](Self::synthesized) is what
/// says which of them that happened to.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Attributes {
    /// Ownership, permission bits, and the three times.
    pub meta: Metadata,
    /// The node's extended attributes, empty for a node with none and for a family that
    /// has no such thing. Each value is in the boundary form [`Xattr`] describes, whatever
    /// the family stored it as.
    pub xattrs: Vec<Xattr>,
    /// The properties in `meta` that the family invented rather than read, because its
    /// format has no field for them. Empty for a family that records everything, which
    /// costs nothing.
    pub synthesized: Vec<Property>,
    /// The times in `meta` whose instant is in doubt: ones a FAT or exFAT volume records no zone
    /// for, that fall where the clock the reader was told wrote them was changed. Empty but
    /// where such a clock was named.
    pub doubtful_times: Vec<DoubtfulTime>,
}

impl Attributes {
    /// Attributes read whole from the filesystem, with nothing invented.
    #[must_use]
    pub fn read(meta: Metadata, xattrs: Vec<Xattr>) -> Self {
        Self {
            meta,
            xattrs,
            synthesized: Vec::new(),
            doubtful_times: Vec::new(),
        }
    }

    /// What a [`stat`](FsTree::stat) answers for a directory of a tree that is no inode of the
    /// filesystem, as the root of a tree of files no path reaches is: a directory owned as
    /// `synthesis` says, with its mode, and every time zero.
    #[cfg(any(feature = "ext", feature = "btrfs", feature = "apfs"))]
    pub(crate) fn of_no_inode(synthesis: &Synthesis) -> Self {
        let mut meta = Metadata::new(synthesis.dir_mode, crate::time::Timestamp::from_secs(0));
        (meta.uid, meta.gid) = (synthesis.uid, synthesis.gid);
        let mut attributes = Self::read(meta, Vec::new());
        attributes.synthesized = vec![
            Property::Ownership,
            Property::Permissions,
            Property::ChangeTime,
            Property::AccessTime,
            Property::ModificationTime,
        ];
        attributes
    }

    /// What a [`stat`](FsTree::stat) answers on a family whose whole record of a node is a
    /// read-only bit and three times.
    ///
    /// This is the read-side mirror of
    /// [`LossPolicy::record_losses`](crate::fidelity::LossPolicy), which is the one place
    /// that says what such a format *drops*. The two families in that class lose the same
    /// six properties for the same reason and invent the same four back, so both answers
    /// have one home and neither can gain a clause the other does not.
    ///
    /// `times` is `(access, modification, birth)`, or `None` for a node the format stores no
    /// entry for — the root directory on both families, which therefore has no times at all
    /// rather than invented ones. The access and birth times are `None` where the entry records
    /// that one was not kept. There is no change time in either format, so the modification
    /// time stands for it, and for an access time not kept: it is the closest thing the volume
    /// records, and the alternative is a value invented out of nothing.
    ///
    /// The read-only bit is the single permission bit either format holds, and it clears the
    /// write bits of whatever mode the caller named. The other eight still came from the
    /// caller and nothing in the volume speaks to them, which is why the mode is named as
    /// invented either way.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn from_read_only_bit(
        synthesis: &Synthesis,
        is_dir: bool,
        read_only: bool,
        times: Option<(
            Option<crate::time::Timestamp>,
            crate::time::Timestamp,
            Option<crate::time::Timestamp>,
        )>,
    ) -> Self {
        let mut mode = if is_dir {
            synthesis.dir_mode
        } else {
            synthesis.file_mode
        };
        if read_only {
            mode &= !crate::fidelity::WRITE_BITS;
        }
        let zero = crate::time::Timestamp::from_secs(0);
        let (atime, mtime, btime) = times.unwrap_or((None, zero, None));
        let mut synthesized = vec![
            Property::Ownership,
            Property::Permissions,
            Property::ChangeTime,
        ];
        // An access time the volume did not keep is the modification time, as the change time
        // the format has no field for is.
        if atime.is_none() {
            synthesized.push(Property::AccessTime);
        }
        if times.is_none() {
            synthesized.push(Property::ModificationTime);
        }
        let atime = atime.unwrap_or(mtime);
        Self {
            meta: Metadata {
                mode,
                uid: synthesis.uid,
                gid: synthesis.gid,
                atime,
                ctime: mtime,
                mtime,
                btime,
            },
            xattrs: Vec::new(),
            synthesized,
            doubtful_times: Vec::new(),
        }
    }

    /// These attributes, with what is in doubt about the access, modification and birth times
    /// their node's entry records, in that order.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    pub(crate) fn with_doubts(mut self, doubts: [Option<ClockDoubt>; 3]) -> Self {
        let properties = [
            Property::AccessTime,
            Property::ModificationTime,
            Property::BirthTime,
        ];
        self.doubtful_times = properties
            .into_iter()
            .zip(doubts)
            .filter_map(|(property, doubt)| {
                Some(DoubtfulTime {
                    property,
                    doubt: doubt?,
                })
            })
            .collect();
        self
    }
}

/// The operations an extraction, a lookup, and a listing need of a filesystem, whichever
/// family it is.
///
/// Implemented by each family's reader. A sink is written once against this and drains an
/// image of any family without a `match` and without knowing what it is draining.
///
/// The trait is deliberately narrow. It is not a general filesystem interface and is not
/// meant to grow into one: a question only one family can answer belongs on that family's
/// concrete reader, which a caller reaches by matching on what opening an image hands
/// back.
pub trait FsTree {
    /// The family's own handle to a node — an inode, a directory entry, whatever it
    /// already holds. A sink treats it as opaque and hands it back unchanged.
    type Node;

    /// Which family this reader is of, which is what a [`TreeError`] it produces names.
    fn family(&self) -> Family;

    /// The cap a read through this reader is held to — the caller's
    /// [`Limits::max_file_bytes`](crate::Limits::max_file_bytes), which defaults to no cap
    /// at all.
    ///
    /// The reader answers rather than the caller because the limits are the ones the
    /// reader was opened under, and a sink draining it never saw them.
    fn max_file_bytes(&self) -> u64;

    /// Walk every name in the tree, calling `visit` for each.
    ///
    /// The root comes first, under the empty path, so a sink that has to apply the root's
    /// own metadata does not need a second way to reach it. After that the order is
    /// depth-first with a parent before its children and siblings in a deterministic order,
    /// which is what lets a sink hold one open handle per directory on the current path
    /// rather than one per directory in the tree.
    ///
    /// The visitor is handed the reader back, so it can stat, read, and resolve while the
    /// walk is in progress and nothing has to be gathered up front. The error type is the
    /// visitor's, so a sink's own failures and the filesystem's stop the walk as
    /// themselves.
    ///
    /// # Errors
    ///
    /// Whatever the visitor returns, and a [`TreeError`] converted into it when the
    /// filesystem cannot be walked.
    fn walk_tree<E, F>(&mut self, visit: F) -> Result<(), E>
    where
        E: From<TreeError>,
        F: FnMut(&mut Self, TreeEntry<Self::Node>) -> Result<(), E>;

    /// Hold each later [`walk_tree`](Self::walk_tree) to the paths `part` takes in, or to the
    /// whole tree again where it is [`None`]. `choose` makes a part from paths
    /// as a person writes them.
    ///
    /// A path left out is dropped as its directory is listed, with everything below it: its node
    /// is not read, so damage there neither stops a walk nor is met by one. What a walk does hand
    /// out comes in the order, and as the entries, a walk of the whole gives, with the root first.
    /// A sink, a listing and a manifest are each a walk, so each is of the part. The operations
    /// that take a path or a node answer for the whole tree still.
    ///
    /// # Errors
    ///
    /// [`TreeError::Unsupported`] from a tree that is only walked whole, which is every tree's
    /// answer unless it says otherwise. Each reader in this crate takes a part.
    #[cfg_attr(
        not(any(
            feature = "ext",
            feature = "fat",
            feature = "exfat",
            feature = "btrfs",
            feature = "apfs"
        )),
        allow(unreachable_code)
    )]
    fn keep_to(&mut self, part: Option<TreePart>) -> Result<(), TreeError> {
        if part.is_none() {
            return Ok(());
        }
        Err(TreeError::Unsupported {
            family: self.family(),
            detail: "this tree is walked whole, and not a part at a time".to_string(),
        })
    }

    /// Everything recorded about one node: its ownership, mode, and times, and its extended
    /// attributes.
    ///
    /// A property the family's format has no field for is filled from `synthesis` and named
    /// in [`Attributes::synthesized`], so what comes back is always complete and always
    /// says what in it was invented. A family that records a property ignores the
    /// corresponding input.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the node's metadata or attributes cannot be read.
    fn stat(&mut self, node: &Self::Node, synthesis: &Synthesis) -> Result<Attributes, TreeError>;

    /// Fill `buf` from `offset` in a regular file, returning how many bytes were placed.
    ///
    /// A short fill means the file ends there. Reading a whole file is a loop over this
    /// rather than one call, which is what keeps a sink's memory the size of its buffer
    /// instead of the size of the largest file in the tree.
    ///
    /// A node that is not a regular file holds no bytes, and this yields none of them: a
    /// directory's storage is its entries and a device node's is a pair of numbers, and
    /// handing either back as file contents would be a block pointer or a device number
    /// read as data. Every implementation answers that way, so a sink that asks gets the
    /// same nothing whichever family it is draining.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the file's bytes cannot be read.
    fn read_bytes(
        &mut self,
        node: &Self::Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError>;

    /// The node's BSD flags, which a Darwin filesystem records: 0 on every family but those,
    /// which is every family's answer unless it says otherwise.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the node's record cannot be read.
    fn bsd_flags(&mut self, node: &Self::Node) -> Result<u32, TreeError> {
        let _ = node;
        Ok(0)
    }

    /// A compressed file's content as a Darwin filesystem stores it: its compression header,
    /// and how long its resource fork is, whose bytes [`read_fork`](Self::read_fork) reads.
    /// [`None`] for any other node, and on every family but those.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the node's record or its compressed form cannot be read.
    fn compressed_form(&mut self, node: &Self::Node) -> Result<Option<CompressedForm>, TreeError> {
        let _ = node;
        Ok(None)
    }

    /// Fill `buf` from a compressed file's resource fork, starting `offset` bytes into it,
    /// returning how many bytes were placed, as [`read_bytes`](Self::read_bytes) does for the
    /// file's content. Nothing for a node with no fork that
    /// [`compressed_form`](Self::compressed_form) gives.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the fork's bytes cannot be read.
    fn read_fork(
        &mut self,
        node: &Self::Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        let (_, _, _) = (node, offset, buf);
        Ok(0)
    }

    /// A symbolic link's target, exactly as the filesystem records it.
    ///
    /// The target is reproduced as it stands — a link pointing at `/etc/passwd` or at
    /// `../../..` is that link, and reproducing it is what an extraction is for. Nothing
    /// here resolves it.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] if the target cannot be read. Calling it on a node that is not a
    /// symbolic link is a [`TreeError::Malformed`].
    fn link_target(&mut self, node: &Self::Node) -> Result<Vec<u8>, TreeError>;

    /// The node `path` names, resolved from the root the way the family's own `lookup`
    /// resolves it: through symbolic links in every component, the last one included, against
    /// the filesystem's own root.
    ///
    /// The [`Child`]'s name is the path's last component, empty for the root.
    ///
    /// # Errors
    ///
    /// [`TreeError::NotFound`] where the path names nothing, and a [`TreeError`] where what it
    /// passes through cannot be read.
    fn find(&mut self, path: &[u8]) -> Result<Child<Self::Node>, TreeError>;

    /// The names in directory `dir`, in byte order of their names, without `.` and `..`.
    ///
    /// Each name is one a walk would make a path of: one carrying a separator or a NUL, or
    /// standing for the directory itself or its parent, is refused rather than listed. Reading
    /// one directory reads that directory and the nodes it names, and nothing below them.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] where the directory or a node it names cannot be read. Calling it on a
    /// node that is not a directory is a [`TreeError::Malformed`].
    fn list(&mut self, dir: &Self::Node) -> Result<Vec<Child<Self::Node>>, TreeError>;

    /// What directory `dir` holds under `name`, by the rule the family's own `lookup` has for
    /// which names are the same, or [`None`] where it holds no such name.
    ///
    /// The [`Child`]'s name is the one the directory stores, which on a family that compares names
    /// without case may not be `name`. A symbolic link is handed back as itself.
    ///
    /// Each reader in this crate reads as much of the directory as finds the name, and the one
    /// node it leads to. FAT and exFAT keep a directory in no order, so those two read it whole
    /// and hold the names of the directories last asked after. A tree that takes the default
    /// lists the directory and finds the name that is byte for byte `name`.
    ///
    /// # Errors
    ///
    /// As [`list`](Self::list).
    fn child(
        &mut self,
        dir: &Self::Node,
        name: &[u8],
    ) -> Result<Option<Child<Self::Node>>, TreeError> {
        let mut children = self.list(dir)?.into_iter();
        Ok(children.find(|child| child.name == name))
    }

    /// How much room the filesystem has, by its own account.
    ///
    /// # Errors
    ///
    /// A [`TreeError`] where what the account is read from cannot be read.
    fn usage(&mut self) -> Result<Usage, TreeError>;

    /// What this reader has read on through: each deviation from its format that a read met and
    /// went past, where a strict read stops. Empty for a strict reader, and for a lenient one
    /// whose reads met none.
    ///
    /// A caller that drains a filesystem leniently asks this afterwards, and learns whether
    /// what it was handed is what a strict read would have handed it. The bytes of a file that
    /// failed their checksum are named here, as a structure that did is.
    fn passed_deviations(&self) -> &PassedDeviations {
        static NONE: PassedDeviations = PassedDeviations::new();
        &NONE
    }

    /// Go on past `error`, which stopped a read of a file's content, where this reader reads on
    /// past what is wrong with the filesystem: the deviation is kept among
    /// [`passed_deviations`](Self::passed_deviations), and the caller has zeros stand for the
    /// bytes the filesystem could not give it. [`write_content`] is what does.
    ///
    /// `Ok` is the answer of a lenient reader to a [`TreeError::Malformed`] and of no other. A
    /// strict one hands `error` back, and so does every reader where the source failed, where
    /// the content is stored in a way this build does not follow, and where a bound stopped the
    /// read: none of those is the filesystem's own damage.
    ///
    /// # Errors
    ///
    /// `error` itself, where this reader does not go on past it.
    fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
        Err(error)
    }

    /// The fewest bytes of a file's content one read of this filesystem gives or fails on: its
    /// block, or the sector it reads a cluster in. 512, the least any format here reads in,
    /// unless the family says otherwise.
    ///
    /// A caller going on past content a read could not give takes the run again in pieces this
    /// size, so zeros stand for no more than the units the filesystem does not give.
    fn content_unit(&self) -> u64 {
        512
    }

    /// Refuse a file whose declared length is past the cap this read is held to — the
    /// caller's [`Limits::max_file_bytes`](crate::Limits::max_file_bytes), which defaults to
    /// no cap at all.
    ///
    /// A sink asks so that the cap governs what an *extraction writes*, and not only what a
    /// whole-file read returns. Every sink here streams a file through a fixed buffer, so a
    /// sink's own memory is bounded whatever the file claims — but the bytes it writes are
    /// driven entirely by the size the image declares, and a hole reads back as zeros. An
    /// inode claiming sixteen tebibytes and mapping nothing therefore costs an extraction
    /// sixteen tebibytes of zeros written into the destination, from an image of a hundred
    /// kilobytes, with no setting a caller could reach that prevented it.
    ///
    /// The check is on the declared length and happens before a byte is written, so what a
    /// sink refuses is exactly what a whole-file read of the same node would refuse.
    ///
    /// The rule is one rule and the refusal is one sentence, so this is written here rather
    /// than once per family: what varies between them is the family in the message and the
    /// cap being applied, and both are asked for above.
    ///
    /// # Errors
    ///
    /// [`TreeError::LimitExceeded`] naming the path and the cap.
    // In a build with no family compiled in, [`Family`] has no variants, so `family()`
    // cannot return and everything after it here is unreachable. That build also has no
    // implementor of this trait, which is what makes the body dead rather than wrong. The
    // predicate names every family, so a build carrying any one of them reaches every line
    // here and carries no allowance hiding what the allowance was scoped to expose.
    #[cfg_attr(
        not(any(
            feature = "ext",
            feature = "fat",
            feature = "exfat",
            feature = "btrfs",
            feature = "apfs"
        )),
        allow(unreachable_code, unused_variables)
    )]
    fn check_file_size(&self, path: &[u8], size: u64) -> Result<(), TreeError> {
        let cap = self.max_file_bytes();
        if size > cap {
            return Err(TreeError::limit(
                self.family(),
                Bound::FileBytes,
                &format_args!(
                    "{}: the file is {size} bytes, more than the {cap}-byte cap this read is \
                     held to",
                    crate::escape::printable(path)
                ),
            ));
        }
        Ok(())
    }
}

/// Whether an entry is a directory `family`'s format makes for itself: `/lost+found`, on an ext
/// filesystem.
///
/// Every ext filesystem holds that directory from its first format. No other family's format
/// makes one, and there a directory of that name is the volume's own.
fn made_by_the_format(path: &[u8], kind: NodeKind, family: Family) -> bool {
    #[cfg(feature = "ext")]
    if family == Family::Ext {
        return path == b"/lost+found" && kind == NodeKind::Directory;
    }
    let _ = (path, kind, family);
    false
}

/// Walk what `tree` holds, as a sink writes it out and an image source reads it in: every entry
/// but a directory the format makes for itself, where that directory is empty.
///
/// An ext filesystem's `/lost+found` is there from the first format, so an empty one says
/// nothing of the tree and every filesystem it is written into next makes its own. One holding
/// anything holds what a repair recovered, or what somebody put there, and is the tree's like
/// any other directory. Which of the two it is shows at the entry after it: a walk is
/// depth-first with a directory ahead of what it holds, so the directory waits for that one.
///
/// `visit` is handed each entry beside whether the reads that reached it went on past a
/// deviation: resolving it, listing it where it is a directory, and classifying it. What the
/// visitor's own reads of it go past, it measures itself. A walk lists the root after it hands
/// the root out, so the root waits for the entry after it as well, and what reached the root is
/// everything the walk met before it began to reach that entry.
// With no family compiled in, `family()` cannot return, for the reason
// [`FsTree::check_file_size`] gives, and that build has no tree to walk.
#[cfg_attr(
    not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )),
    allow(unreachable_code, unused_variables)
)]
pub(crate) fn walk_contents<T, E, F>(tree: &mut T, mut visit: F) -> Result<(), E>
where
    T: FsTree,
    E: From<TreeError>,
    F: FnMut(&mut T, TreeEntry<T::Node>, bool) -> Result<(), E>,
{
    let start = tree.passed_deviations().met();
    let mut root: Option<TreeEntry<T::Node>> = None;
    let mut waiting: Option<(TreeEntry<T::Node>, bool)> = None;
    // Where the reads of the entry handed out next began at the earliest: the end of the visit
    // before it.
    let mut since = start;
    tree.walk_tree(|tree, entry| -> Result<(), E> {
        let account = tree.passed_deviations();
        let met = account.met();
        if entry.path.is_empty() {
            root = Some(entry);
            return Ok(());
        }
        // A walk marks where it begins to reach each entry. What it met between the visit before
        // and that mark, it met reaching no entry this is handed: the root's listing, before
        // the first, and otherwise an entry it passed over.
        let begun = account.reaching().max(since);
        let reached = met != begun;
        if let Some(root) = root.take() {
            visit(tree, root, begun != start)?;
        }
        if made_by_the_format(&entry.path, entry.kind, tree.family()) {
            waiting = Some((entry, reached));
        } else {
            if let Some((dir, dir_reached)) = waiting.take()
                && entry.path.starts_with(&dir.path)
                && entry.path.get(dir.path.len()) == Some(&b'/')
            {
                visit(tree, dir, dir_reached)?;
            }
            visit(tree, entry, reached)?;
        }
        since = tree.passed_deviations().met();
        Ok(())
    })?;
    match root {
        // A tree of the root alone: everything the walk met, it met reaching the root.
        Some(root) => {
            let reached = tree.passed_deviations().met() != start;
            visit(tree, root, reached)
        }
        None => Ok(()),
    }
}

/// Keep `error` in `passed`, where `policy` reads on past damage and the error is the
/// filesystem's: what each family's [`FsTree::read_on_past`] answers with.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) fn read_on_past(
    policy: crate::policy::ReadPolicy,
    passed: &mut PassedDeviations,
    error: TreeError,
) -> Result<(), TreeError> {
    use crate::finding::{Finding, Severity};
    match &error {
        TreeError::Malformed { family, detail } if !policy.is_fatal(Severity::Structural) => {
            passed.note(Finding {
                severity: Severity::Structural,
                family: *family,
                category: "file content".into(),
                offset: None,
                coordinates: Vec::new(),
                detail: format!("{detail}; zeros stand for what does not read"),
            });
            Ok(())
        }
        _ => Err(error),
    }
}

/// Which bytes of a regular file a read takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Part {
    /// Its content.
    Content,
    /// The resource fork a Darwin filesystem stores its content compressed in, as stored.
    Fork,
}

impl Part {
    /// Fill `buf` from `offset` in this part of `node`, as [`FsTree::read_bytes`] does for the
    /// content and [`FsTree::read_fork`] for the fork.
    pub(crate) fn read<T: FsTree>(
        self,
        tree: &mut T,
        node: &T::Node,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        match self {
            Part::Content => tree.read_bytes(node, offset, buf),
            Part::Fork => tree.read_fork(node, offset, buf),
        }
    }

    /// What this part is called in a message.
    const fn noun(self) -> &'static str {
        match self {
            Part::Content => "file",
            Part::Fork => "resource fork",
        }
    }
}

/// The bytes a read that failed is taken again in, so that what does read of them is kept.
const SALVAGE: usize = 4096;

/// [`Part::read`], for a caller writing a part of a file out at its whole length: where a
/// lenient reader cannot give some of `buf`, zeros stand for what it cannot and the rest is
/// read.
///
/// What it cannot give is found a piece at a time, and a piece that does not read is taken
/// again a [unit](FsTree::content_unit) at a time, so zeros stand for the units the image does
/// not give and for no unit it does.
///
/// `bad` takes in the parts of what `buf` holds that came from the reader's
/// [`BadRanges`](crate::BadRanges), the zeros among them that stand for what a listed byte kept
/// from being read.
pub(crate) fn read_part<T: FsTree>(
    tree: &mut T,
    node: &T::Node,
    part: Part,
    offset: u64,
    buf: &mut [u8],
    bad: &mut RangesMet,
) -> Result<usize, TreeError> {
    match part.read(tree, node, offset, buf) {
        Ok(filled) => {
            take_bad(tree, bad);
            return Ok(filled);
        }
        Err(error) => tree.read_on_past(error)?,
    }
    // The run failed as one, for any part of it. A piece at a time keeps the parts that read.
    let unit = usize::try_from(tree.content_unit())
        .unwrap_or(SALVAGE)
        .clamp(1, SALVAGE);
    let mut at = offset;
    for piece in buf.chunks_mut(SALVAGE) {
        if !salvage(tree, node, part, at, piece, bad)? {
            if unit < piece.len() {
                let mut from = at;
                for unit in piece.chunks_mut(unit) {
                    if !salvage(tree, node, part, from, unit, bad)? {
                        take_bad(tree, bad);
                        unit.fill(0);
                    }
                    from += unit.len() as u64;
                }
            } else {
                take_bad(tree, bad);
                piece.fill(0);
            }
        }
        at += piece.len() as u64;
    }
    Ok(buf.len())
}

/// Take what the read `tree` made last took from its listed ranges into `bad`.
fn take_bad<T: FsTree>(tree: &T, bad: &mut RangesMet) {
    let met = tree.passed_deviations().bad_content();
    if !met.is_empty() {
        bad.add_all(met);
    }
}

/// Fill `buf` from `offset` in `part` of `node`, zeros past where it ends, and say whether it
/// read: `false` where the filesystem's own damage stopped it, and nothing in `buf` is to be
/// kept.
fn salvage<T: FsTree>(
    tree: &mut T,
    node: &T::Node,
    part: Part,
    offset: u64,
    buf: &mut [u8],
    bad: &mut RangesMet,
) -> Result<bool, TreeError> {
    match part.read(tree, node, offset, buf) {
        Ok(filled) => {
            take_bad(tree, bad);
            buf[filled..].fill(0);
            Ok(true)
        }
        Err(TreeError::Malformed { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// What a lenient read of a file went on past, as [`write_content`] answers it: nothing, for a
/// file handed out as a strict read hands it out.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ContentRead {
    /// Whether any of it was read by going on past what a strict read stops at, a listed range
    /// among them.
    pub read_past: bool,
    /// The parts of the file that came from the [`BadRanges`](crate::BadRanges) the reader was
    /// opened with, counted from the file's start.
    pub bad_ranges: RangesMet,
}

/// Write the content of the regular file `node`, which `size` is the length of, to `out`.
///
/// The bytes are read a window at a time, so a file of any length costs a working set. A strict
/// reader stops at the first it cannot give. A lenient one goes on: zeros stand for what the
/// filesystem does not hold, `out` takes the file's whole length, and
/// [`passed_deviations`](FsTree::passed_deviations) says what was gone past.
///
/// What it returns says which of the bytes came from the reader's
/// [`BadRanges`](crate::BadRanges), and whether any was read by going on past a deviation.
///
/// # Errors
///
/// A [`TreeError`] where the content does not read and this reader does not go on past it, and
/// [`TreeError::Io`] where `out` refuses a write. [`TreeError::Malformed`] also where the file
/// yields fewer bytes than its length.
pub fn write_content<T: FsTree>(
    tree: &mut T,
    node: &T::Node,
    size: u64,
    out: &mut (impl std::io::Write + ?Sized),
) -> Result<ContentRead, TreeError> {
    write_part(tree, node, Part::Content, size, out)
}

/// [`write_content`], for either part of a file: its content, or the resource fork it is
/// stored compressed in, which `size` is then the length of.
// With no family compiled in, `family()` cannot return, for the reason
// [`FsTree::check_file_size`] gives.
#[cfg_attr(
    not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )),
    allow(unreachable_code, unused_variables)
)]
pub(crate) fn write_part<T: FsTree>(
    tree: &mut T,
    node: &T::Node,
    part: Part,
    size: u64,
    out: &mut (impl std::io::Write + ?Sized),
) -> Result<ContentRead, TreeError> {
    let before = tree.passed_deviations().met();
    let mut bad_ranges = RangesMet::new();
    let window = body_window(size);
    let mut buf = vec![0u8; window];
    let mut at = 0u64;
    while at < size {
        let want = usize::try_from(size - at).unwrap_or(usize::MAX).min(window);
        let filled = read_part(tree, node, part, at, &mut buf[..want], &mut bad_ranges)?;
        if filled == 0 {
            return Err(TreeError::Malformed {
                family: tree.family(),
                detail: format!(
                    "the {} holds {at} of the {size} bytes it records",
                    part.noun()
                ),
            });
        }
        out.write_all(&buf[..filled]).map_err(|e| {
            let (kind, message) = crate::io::io_fault(&e);
            TreeError::Io { kind, message }
        })?;
        at += filled as u64;
    }
    Ok(ContentRead {
        read_past: tree.passed_deviations().met() != before,
        bad_ranges,
    })
}

/// What [`survey`] found a tree to hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct Survey {
    /// The names in the tree, its root among them.
    pub entries: u64,
    /// The bytes its regular files declare between them, a file with more than one name
    /// counted once: what an extraction of the tree writes as file content.
    pub file_bytes: u64,
    /// The bytes the values of its extended attributes hold between them, a node with more
    /// than one name counted once: what an extraction writes beside the file content.
    ///
    /// A filesystem may store one value for any number of nodes, so the sum has no relation
    /// to the room the values take in the image.
    pub attribute_bytes: u64,
}

impl Survey {
    /// The bytes an extraction of the tree writes as file content and attribute values, which
    /// is what a sink's budget counts.
    #[must_use]
    pub const fn declared_bytes(&self) -> u64 {
        self.file_bytes.saturating_add(self.attribute_bytes)
    }
}

/// The bytes the values of `attrs`' extended attributes hold between them.
pub(crate) fn attribute_bytes(attrs: &Attributes) -> u64 {
    attrs
        .xattrs
        .iter()
        .fold(0, |sum, xattr| sum.saturating_add(xattr.value.len() as u64))
}

/// Ask of every entry in `tree` what an extraction asks of it before reading a file's bytes,
/// and write nothing.
///
/// Each entry's attributes are read, a link's target, a node's flags, and a regular file's
/// length is held to the reader's cap. A read that refuses the tree for a deviation in what
/// it walks or in an entry's metadata therefore refuses here, before an extraction has
/// written a byte it cannot take back: a caller who would rather read such a tree leniently
/// learns so while that is still a choice. What only a file's content holds is met when the
/// content is read.
///
/// # Errors
///
/// A [`TreeError`], as the walk and each question return it.
pub fn survey<T: FsTree>(tree: &mut T, synthesis: &Synthesis) -> Result<Survey, TreeError> {
    let mut seen = std::collections::HashSet::new();
    let mut found = Survey::default();
    walk_contents(tree, |tree, entry, _| -> Result<(), TreeError> {
        found.entries += 1;
        // A second name for a node is written as a link to the first, which states the node
        // once, so it is asked about once.
        if entry.shared.is_some_and(|id| !seen.insert(id)) {
            return Ok(());
        }
        let attrs = tree.stat(&entry.node, synthesis)?;
        found.attribute_bytes = found
            .attribute_bytes
            .saturating_add(attribute_bytes(&attrs));
        tree.bsd_flags(&entry.node)?;
        match entry.kind {
            NodeKind::Symlink => {
                tree.link_target(&entry.node)?;
            }
            NodeKind::File { size } => {
                tree.check_file_size(&entry.path, size)?;
                found.file_bytes = found.file_bytes.saturating_add(size);
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(found)
}

/// A compressed file's content as a Darwin filesystem stores it, but for the bytes of its
/// resource fork: what [`FsTree::compressed_form`] answers.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct CompressedForm {
    /// The compression header, the `com.apple.decmpfs` attribute, whole.
    pub header: Vec<u8>,
    /// The length of the resource fork in bytes, where the content is held in one.
    pub fork_len: Option<u64>,
}

impl CompressedForm {
    /// A form of `header`, and of a resource fork `fork_len` bytes long where it has one.
    #[must_use]
    pub const fn new(header: Vec<u8>, fork_len: Option<u64>) -> Self {
        Self { header, fork_len }
    }
}

/// The BSD flags of `node` an extraction does not carry, since no destination it writes holds
/// them: every one the node records but [`Darwin::COMPRESSED`](crate::Darwin::COMPRESSED),
/// whose content a read decodes.
#[cfg(any(
    feature = "tar",
    all(feature = "dir", any(target_os = "linux", target_os = "android"))
))]
pub(crate) fn flags_not_carried<T: FsTree>(tree: &mut T, node: &T::Node) -> Result<u32, TreeError> {
    Ok(crate::source::Darwin::new(tree.bsd_flags(node)?).stated_flags())
}

/// Every failure a walk through [`FsTree::walk_tree`] can have, kept apart until the walk
/// ends.
///
/// A family's walk carries one error type; a walk through this surface has three sources for
/// one — the filesystem's own, a node the shared frame cannot describe, and the visitor's,
/// which is the sink's. Collapsing them at the point they occur would report a sink's failure
/// as a fault in the image, so they ride separately for the length of the walk and are
/// unwrapped at the end.
///
/// `R` is the family's own read error. It is a parameter rather than a fixed type because the
/// conversion that makes `?` work on it — `From<R>` — is what each family writes for itself;
/// a blanket one here would collide with the reflexive `From<T> for T`.
///
/// Compiled where a family is: with none there is no tree to walk.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub(crate) enum WalkFail<R, E> {
    /// The filesystem's own failure, which the family's walk produced.
    Read(R),
    /// A node the walk reached that the shared frame cannot describe.
    ///
    /// A property of this surface rather than of any family, which is why every family's
    /// walk handles it. The ext and APFS families produce one, for a mode naming no file
    /// type, where btrfs gives its own failure for one; every FAT and exFAT node is a
    /// directory or a file, and both are kinds the frame has.
    #[cfg_attr(not(any(feature = "ext", feature = "apfs")), allow(dead_code))]
    Tree(TreeError),
    /// The visitor's own failure, which is the sink's.
    Visitor(E),
}

#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
impl<R, E> WalkFail<R, E>
where
    TreeError: From<R>,
    E: From<TreeError>,
{
    /// The failure as the walk's caller takes it: the filesystem's through [`TreeError`], and
    /// the visitor's as it is.
    pub(crate) fn into_caller(self) -> E {
        match self {
            Self::Read(e) => E::from(TreeError::from(e)),
            Self::Tree(e) => E::from(e),
            Self::Visitor(e) => e,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeKind, TreeEntry};

    #[cfg(feature = "ext")]
    #[test]
    fn a_survey_counts_a_nodes_attributes_once_however_many_names_it_has() {
        use crate::ext::{FormatOptions, format};
        use crate::source::{Metadata, TreeBuilder};
        use crate::time::Timestamp;

        let time = Timestamp::from_secs(1_700_000_000);
        let meta = Metadata::new(0o644, time);
        let source = TreeBuilder::new()
            .file(b"/a".to_vec(), b"four", meta)
            .xattr(b"user.k".to_vec(), vec![7; 30])
            .hardlink(b"/b".to_vec(), b"/a".to_vec(), meta)
            .hardlink(b"/c".to_vec(), b"/a".to_vec(), meta);
        let options = FormatOptions::new([1; 16], time, [2; 16]);
        let image = format(source, 8 << 20, options)
            .expect("format")
            .into_bytes();
        let mut reader = crate::read::Reader::open(std::io::Cursor::new(image)).expect("open");

        let found = super::survey(&mut reader, &Default::default()).expect("survey");
        assert_eq!(found.entries, 4, "the root and three names");
        assert_eq!(found.file_bytes, 4);
        assert_eq!(found.attribute_bytes, 30);
        assert_eq!(found.declared_bytes(), 34);
    }

    #[cfg(any(
        feature = "tar",
        all(feature = "dir", any(target_os = "linux", target_os = "android"))
    ))]
    #[test]
    fn a_first_name_comes_back_whole_and_shares_its_directory_with_its_siblings() {
        let mut names = super::FirstNames::new();
        for (id, path) in [
            (1, &b"/a/b/one"[..]),
            (2, b"/a/b/two"),
            (3, b"/top"),
            (4, b""),
        ] {
            names.insert(id, path, id * 10);
        }
        for (id, path) in [
            (1, &b"/a/b/one"[..]),
            (2, b"/a/b/two"),
            (3, b"/top"),
            (4, b""),
        ] {
            let (held, beside) = names.get(id).expect("held");
            assert_eq!((held.as_slice(), *beside), (path, id * 10));
        }
        assert!(names.get(5).is_none());
        assert!(std::rc::Rc::ptr_eq(
            &names.held[&1].dir,
            &names.held[&2].dir
        ));
    }

    /// A tree of one file, every byte its offset's own, of which the bytes from 5,000 to 9,000
    /// fail any read that takes one of them, read in units of `unit` bytes.
    #[cfg(feature = "ext")]
    struct Holed {
        policy: crate::policy::ReadPolicy,
        error: super::TreeError,
        passed: super::PassedDeviations,
        unit: u64,
    }

    #[cfg(feature = "ext")]
    impl super::FsTree for Holed {
        type Node = ();

        fn family(&self) -> crate::finding::Family {
            crate::finding::Family::Ext
        }

        fn max_file_bytes(&self) -> u64 {
            u64::MAX
        }

        fn content_unit(&self) -> u64 {
            self.unit
        }

        fn walk_tree<E, F>(&mut self, _: F) -> Result<(), E>
        where
            E: From<super::TreeError>,
            F: FnMut(&mut Self, TreeEntry<()>) -> Result<(), E>,
        {
            unreachable!("nothing walks it")
        }

        fn stat(
            &mut self,
            (): &(),
            _: &super::Synthesis,
        ) -> Result<super::Attributes, super::TreeError> {
            unreachable!("nothing stats it")
        }

        fn read_bytes(
            &mut self,
            (): &(),
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, super::TreeError> {
            if offset < 9_000 && offset + buf.len() as u64 > 5_000 {
                return Err(self.error.clone());
            }
            for (at, byte) in (offset..).zip(buf.iter_mut()) {
                *byte = at as u8 | 1;
            }
            Ok(buf.len())
        }

        fn link_target(&mut self, (): &()) -> Result<Vec<u8>, super::TreeError> {
            unreachable!("it is no link")
        }

        fn find(&mut self, _: &[u8]) -> Result<super::Child<()>, super::TreeError> {
            unreachable!("nothing looks a path up")
        }

        fn list(&mut self, (): &()) -> Result<Vec<super::Child<()>>, super::TreeError> {
            unreachable!("nothing lists it")
        }

        fn usage(&mut self) -> Result<super::Usage, super::TreeError> {
            unreachable!("nothing asks for the room")
        }

        fn passed_deviations(&self) -> &super::PassedDeviations {
            &self.passed
        }

        fn read_on_past(&mut self, error: super::TreeError) -> Result<(), super::TreeError> {
            super::read_on_past(self.policy, &mut self.passed, error)
        }
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_tree_that_takes_no_part_says_so_and_is_still_walked_whole() {
        use super::FsTree;

        let mut tree = Holed {
            policy: crate::policy::ReadPolicy::Strict,
            error: super::TreeError::not_found(crate::finding::Family::Ext, b"/"),
            passed: super::PassedDeviations::default(),
            unit: 1,
        };
        let refused = tree.keep_to(Some(super::TreePart::new(["/a"])));
        assert!(
            matches!(&refused, Err(super::TreeError::Unsupported { detail, .. })
                if detail.contains("walked whole")),
            "{refused:?}"
        );
        assert_eq!(tree.keep_to(None), Ok(()));
    }

    #[cfg(feature = "ext")]
    #[test]
    fn content_a_lenient_read_cannot_give_is_zeros_at_the_files_whole_length() {
        use super::TreeError;
        use crate::policy::ReadPolicy;

        let malformed = TreeError::Malformed {
            family: crate::finding::Family::Ext,
            detail: "a block past the image".to_string(),
        };
        let written_in = |unit, policy, error| {
            let mut tree = Holed {
                policy,
                error,
                passed: super::PassedDeviations::new(),
                unit,
            };
            let mut out = Vec::new();
            let past = super::write_content(&mut tree, &(), 20_000, &mut out);
            (past, out, tree.passed.findings().len())
        };
        let written = |policy, error| written_in(4096, policy, error);

        // The units the failing bytes lie in, and no more than those, whatever the unit.
        for (unit, lost) in [
            (4096, 4_096..12_288),
            (1024, 4_096..9_216),
            (512, 4_608..9_216),
            (1, 5_000..9_000),
        ] {
            let (past, out, kept) = written_in(unit, ReadPolicy::Lenient, malformed.clone());
            assert_eq!(
                (past.map(|past| past.read_past), kept),
                (Ok(true), 1),
                "one run of bytes is one account of it"
            );
            assert_eq!(out.len(), 20_000);
            for (at, &byte) in out.iter().enumerate() {
                let want = if lost.contains(&at) { 0 } else { at as u8 | 1 };
                assert_eq!(byte, want, "byte {at} in units of {unit}");
            }
        }

        // A strict read stops there, and so does any read where what failed is not the
        // filesystem's own damage.
        let (past, _, kept) = written(ReadPolicy::Strict, malformed.clone());
        assert_eq!((past, kept), (Err(malformed), 0));
        for other in [
            TreeError::Io {
                kind: std::io::ErrorKind::Other,
                message: "the medium failed".to_string(),
            },
            TreeError::Unsupported {
                family: crate::finding::Family::Ext,
                detail: "encrypted".to_string(),
            },
        ] {
            let (past, _, kept) = written(ReadPolicy::Lenient, other.clone());
            assert_eq!((past, kept), (Err(other), 0));
        }
    }

    /// One step of a [`Marked`] walk.
    #[cfg(feature = "ext")]
    #[derive(Clone, Copy)]
    enum Step {
        /// A read the walk makes goes past a deviation.
        Meet,
        /// The walk begins to reach an entry.
        Reach,
        /// The walk hands an entry out.
        Hand(&'static [u8], NodeKind),
    }

    /// A tree whose walk is the steps it is given, and whose account is what they meet.
    #[cfg(feature = "ext")]
    struct Marked {
        steps: Vec<Step>,
        passed: super::PassedDeviations,
    }

    #[cfg(feature = "ext")]
    impl Marked {
        fn new(steps: &[Step]) -> Self {
            Self {
                steps: steps.to_vec(),
                passed: super::PassedDeviations::new(),
            }
        }

        /// Each entry `walk_contents` hands out, beside whether the walk met a deviation
        /// reaching it.
        fn handed(&mut self) -> Vec<(Vec<u8>, bool)> {
            let mut handed = Vec::new();
            super::walk_contents(self, |_, entry, reached| -> Result<(), super::TreeError> {
                handed.push((entry.path, reached));
                Ok(())
            })
            .expect("the walk");
            handed
        }
    }

    #[cfg(feature = "ext")]
    impl super::FsTree for Marked {
        type Node = ();

        fn family(&self) -> crate::finding::Family {
            crate::finding::Family::Ext
        }

        fn max_file_bytes(&self) -> u64 {
            u64::MAX
        }

        fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
        where
            E: From<super::TreeError>,
            F: FnMut(&mut Self, TreeEntry<()>) -> Result<(), E>,
        {
            use crate::finding::{Finding, Severity};
            for (at, step) in self.steps.clone().into_iter().enumerate() {
                match step {
                    Step::Meet => self.passed.note(Finding {
                        severity: Severity::Integrity,
                        family: crate::finding::Family::Ext,
                        category: "directory".into(),
                        offset: None,
                        coordinates: Vec::new(),
                        detail: format!("step {at}"),
                    }),
                    Step::Reach => self.passed.reach(),
                    Step::Hand(path, kind) => visit(self, TreeEntry::new(path.to_vec(), kind, ()))?,
                }
            }
            Ok(())
        }

        fn stat(
            &mut self,
            (): &(),
            _: &super::Synthesis,
        ) -> Result<super::Attributes, super::TreeError> {
            unreachable!("nothing stats it")
        }

        fn read_bytes(&mut self, (): &(), _: u64, _: &mut [u8]) -> Result<usize, super::TreeError> {
            unreachable!("nothing reads it")
        }

        fn link_target(&mut self, (): &()) -> Result<Vec<u8>, super::TreeError> {
            unreachable!("it holds no link")
        }

        fn find(&mut self, _: &[u8]) -> Result<super::Child<()>, super::TreeError> {
            unreachable!("nothing looks a path up")
        }

        fn list(&mut self, (): &()) -> Result<Vec<super::Child<()>>, super::TreeError> {
            unreachable!("nothing lists it")
        }

        fn usage(&mut self) -> Result<super::Usage, super::TreeError> {
            unreachable!("nothing asks for the room")
        }

        fn passed_deviations(&self) -> &super::PassedDeviations {
            &self.passed
        }
    }

    #[cfg(feature = "ext")]
    #[test]
    fn what_a_walk_meets_reaching_an_entry_is_put_on_that_entry() {
        use Step::{Hand, Meet, Reach};
        let dir = NodeKind::Directory;
        let file = NodeKind::File { size: 0 };
        // The walk hands the root out before it lists it, so the root's listing is met after
        // the root and is the root's. A directory's own listing is met before the walk hands the
        // directory out, and is the directory's. An entry the walk passes over is on no entry,
        // and the entry after it is not named for it.
        let mut tree = Marked::new(&[
            Hand(b"", dir),
            Meet,
            Reach,
            Hand(b"/a", file),
            Reach,
            Meet,
            Hand(b"/b", file),
            Reach,
            Meet,
            Reach,
            Hand(b"/c", file),
            Reach,
            Meet,
            Hand(b"/d", dir),
            Reach,
            Hand(b"/d/e", file),
        ]);
        let named = |path: &[u8], reached| (path.to_vec(), reached);
        assert_eq!(
            tree.handed(),
            [
                named(b"", true),
                named(b"/a", false),
                named(b"/b", true),
                named(b"/c", false),
                named(b"/d", true),
                named(b"/d/e", false),
            ]
        );

        // A tree of the root alone: what the walk met is the root's.
        assert_eq!(
            Marked::new(&[Hand(b"", dir), Meet]).handed(),
            [named(b"", true)]
        );
        assert_eq!(Marked::new(&[Hand(b"", dir)]).handed(), [named(b"", false)]);
        // What the account met before the walk began is no entry's.
        let mut opened = Marked::new(&[Hand(b"", dir), Reach, Hand(b"/a", file)]);
        opened.steps.insert(0, Meet);
        assert_eq!(opened.handed(), [named(b"", true), named(b"/a", false)]);
        let mut before = Marked::new(&[Hand(b"", dir), Reach, Hand(b"/a", file)]);
        let mut met_at_open = Marked::new(&[Meet]);
        met_at_open.handed();
        before.passed = met_at_open.passed;
        assert_eq!(before.handed(), [named(b"", false), named(b"/a", false)]);
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_format_made_directory_waits_with_what_reached_it() {
        use Step::{Hand, Meet, Reach};
        let dir = NodeKind::Directory;
        let file = NodeKind::File { size: 0 };
        // `/lost+found` is handed out once the entry after it shows it holds something, with
        // what reaching it met; an empty one is handed out not at all.
        let mut tree = Marked::new(&[
            Hand(b"", dir),
            Reach,
            Meet,
            Hand(b"/lost+found", dir),
            Reach,
            Hand(b"/lost+found/17", file),
            Reach,
            Hand(b"/z", file),
        ]);
        assert_eq!(
            tree.handed(),
            [
                (b"".to_vec(), false),
                (b"/lost+found".to_vec(), true),
                (b"/lost+found/17".to_vec(), false),
                (b"/z".to_vec(), false),
            ]
        );
        let mut empty = Marked::new(&[
            Hand(b"", dir),
            Reach,
            Meet,
            Hand(b"/lost+found", dir),
            Reach,
            Hand(b"/z", file),
        ]);
        assert_eq!(
            empty.handed(),
            [(b"".to_vec(), false), (b"/z".to_vec(), false)]
        );
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_source_that_ends_is_the_images_fault_and_one_that_fails_is_not() {
        use super::TreeError;
        use crate::finding::Family;
        use std::io::ErrorKind;

        let of = |kind| TreeError::source(Family::Ext, kind, "why".to_string());
        assert!(matches!(
            of(ErrorKind::UnexpectedEof),
            TreeError::Malformed { .. }
        ));
        assert!(matches!(
            of(ErrorKind::PermissionDenied),
            TreeError::Io {
                kind: ErrorKind::PermissionDenied,
                ..
            }
        ));
    }

    #[cfg(feature = "ext")]
    #[test]
    fn a_listing_holds_a_name_listed_twice_as_a_walk_holds_it() {
        use super::{TreeError, listed};
        use crate::finding::Family;
        use crate::policy::ReadPolicy;

        let entries = || {
            vec![
                (b"b".to_vec(), 1),
                (b"a".to_vec(), 2),
                (b".".to_vec(), 3),
                (b"b".to_vec(), 4),
            ]
        };
        // The entry listed first, as a lenient walk yields it.
        let lenient = listed(Family::Ext, ReadPolicy::Lenient, entries()).expect("lenient");
        assert_eq!(lenient, vec![(b"a".to_vec(), 2), (b"b".to_vec(), 1)]);
        let strict = listed(Family::Ext, ReadPolicy::Strict, entries());
        assert!(
            matches!(&strict, Err(TreeError::Malformed { detail, .. }) if detail == "a directory lists the name b twice"),
            "{strict:?}"
        );
    }

    #[test]
    fn an_entry_has_no_second_name_until_one_is_declared() {
        let entry = TreeEntry::new(b"/etc/hostname".to_vec(), NodeKind::File { size: 9 }, 12u32);
        assert_eq!(entry.shared, None);
        assert_eq!(entry.node, 12);
        // A node the family says has more than one name carries the identity the names
        // share, which is what lets a sink write the second as a link to the first.
        assert_eq!(entry.shared(12).shared, Some(12));
    }

    #[cfg(all(
        feature = "ext",
        any(
            feature = "tar",
            all(feature = "dir", any(target_os = "linux", target_os = "android"))
        )
    ))]
    #[test]
    fn lost_and_found_is_the_formats_own_on_ext_where_it_is_a_directory() {
        use super::made_by_the_format;
        use crate::finding::Family;
        let made = |path: &[u8], kind| made_by_the_format(path, kind, Family::Ext);
        assert!(made(b"/lost+found", NodeKind::Directory));
        // What it holds is the tree's, and so is anything else of its name.
        assert!(!made(b"/lost+found/17", NodeKind::Directory));
        assert!(!made(b"/lost+found", NodeKind::File { size: 0 }));
        assert!(!made(b"/lost+found", NodeKind::Symlink));
        // A name that merely begins the same way is a different directory.
        assert!(!made(b"/lost+found-old", NodeKind::Directory));
        assert!(!made(b"/etc/lost+found", NodeKind::Directory));
    }

    #[cfg(all(
        any(feature = "fat", feature = "exfat", feature = "btrfs"),
        any(
            feature = "tar",
            all(feature = "dir", any(target_os = "linux", target_os = "android"))
        )
    ))]
    #[test]
    fn lost_and_found_is_the_volumes_own_where_the_format_makes_none() {
        use super::made_by_the_format;
        use crate::finding::Family;
        let made = |family| made_by_the_format(b"/lost+found", NodeKind::Directory, family);
        #[cfg(feature = "fat")]
        assert!(!made(Family::Fat));
        #[cfg(feature = "exfat")]
        assert!(!made(Family::ExFat));
        #[cfg(feature = "btrfs")]
        assert!(!made(Family::Btrfs));
    }
}
