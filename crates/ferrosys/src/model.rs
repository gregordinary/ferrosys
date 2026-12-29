//! The inode model: a pure, geometry-independent transform from a source's entries
//! into the inode tree the materializer writes.
//!
//! This module decides everything about *what* inodes exist, independent of *where*
//! their blocks land: it assigns inode numbers deterministically in sorted path
//! order, coalesces hard links onto one inode with the right link count, builds each
//! directory's `.`/`..` entries and the parent link accounting they imply, and
//! chooses the fast (inline) or slow (in-block) form for each symlink by its target
//! length. It performs no I/O and never touches a [`Layout`](crate::geometry::Layout).
//!
//! The root directory (inode 2) and `/lost+found` (inode 11) always exist; user
//! entries take inode 11's successors. A source entry whose path names the root
//! supplies the root directory's own mode, ownership, times, and extended attributes;
//! without one the root keeps its `0755` root-owned defaults. An input this profile
//! cannot represent is a typed [`ModelError`], never a dropped or truncated entry.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use crate::feature::{FeatureSet, LARGE_FILE_MIN_SIZE};
use crate::fidelity::{AcceptedLoss, Direction, FidelityReport, Property};
use crate::mode;
use crate::ondisk::{
    FileType, Inode, has_empty_name, has_indexed_namespace, is_the_formats_own,
    longest_stored_name, split_for_storage, xattr_block_len,
};
use crate::path::canonical_parts;
use crate::source::{Darwin, EntryKind, FileContent, Metadata, Source, SourceEntry};
use crate::time::Timestamp;
use crate::xattr::Xattr;

/// The widest device major number the on-disk encoding represents (12 bits).
const MAX_DEVICE_MAJOR: u32 = (1 << 12) - 1;
/// The widest device minor number the on-disk encoding represents (20 bits).
const MAX_DEVICE_MINOR: u32 = (1 << 20) - 1;

/// The root directory's inode number.
pub const ROOT_INO: u32 = 2;
/// The `/lost+found` inode number, the first non-reserved inode.
pub const LOST_FOUND_INO: u32 = 11;
/// The lowest inode number a user entry can take: the first past `/lost+found`. A
/// feature that claims an inode of its own at format time — the orphan file does —
/// takes it from here, and [`ModelConfig::first_user_inode`] moves the entries up
/// accordingly.
pub const FIRST_USER_INO: u32 = 12;

/// The size of the inode's inline block area. A symlink target shorter than this is
/// stored inline (a fast symlink), so the longest inline target is one byte less; a
/// target of this length or more is written to a data block.
const FAST_SYMLINK_MAX: usize = 60;

/// The most links an inode's `i_links_count` records: ext4 allows an inode no more than
/// 65,000 hard links, so a directory no more than 64,998 subdirectories unless `dir_nlink`
/// lets it store `1` instead, meaning the count is not known (the ext4 documentation's Index
/// Nodes page, `i_links_count`).
pub(crate) const MAX_LINKS: u16 = 65000;

/// Account for the BSD flags an entry carries, which ext holds none of: refused, or left out
/// and recorded where the build accepts losing them.
fn account_for_darwin(
    path: &[u8],
    darwin: Option<&Darwin>,
    config: &ModelConfig,
    fidelity: &mut FidelityReport,
) -> Result<(), ModelError> {
    match darwin.map_or(0, Darwin::stated_flags) {
        0 => Ok(()),
        flags => config.lose(Property::BsdFlags, path, fidelity, || {
            ModelError::BsdFlagsNotHeld {
                path: path.to_vec(),
                flags,
            }
        }),
    }
}

/// Refuse a stated mode that carries file-type bits.
///
/// The entry's kind supplies them, and a mode arriving with its own — a raw `st_mode`
/// passed through whole is the natural way — would put a second type on the inode, which
/// the write would accept and every checker and driver would read as corruption. Every
/// other unrepresentable input here is a typed refusal, and so is this.
fn validate_mode(path: &[u8], mode: u16) -> Result<(), ModelError> {
    if mode & mode::TYPE_MASK != 0 {
        return Err(ModelError::ModeCarriesFileType {
            path: path.to_vec(),
            mode,
        });
    }
    Ok(())
}

/// An input the model cannot represent.
///
/// A path in a message is rendered rather than repeated: an ext4 path is a byte string,
/// which need not be UTF-8 and may hold anything a terminal acts on. A message naming the
/// offending path is worth far more than one that refuses to guess at a byte, so an
/// unrepresentable byte becomes U+FFFD and the path stays recognizable — and anything a
/// terminal would act on becomes a visible escape rather than an instruction.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// A file declared by its length alone, whose bytes the source does not hold.
    ///
    /// This family's writer reads every file's bytes itself as it places them, so a file with
    /// none to read is refused when the plan is made rather than part of the way through
    /// writing the image.
    #[error(
        "{}: its contents are declared by length alone, and this writer reads a file's bytes \
         itself",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    ContentsNotHeld {
        /// The file's path.
        path: Vec<u8>,
    },
    /// A path resolved to the root where a name was required — a hard link cannot
    /// target the root directory.
    #[error("path is empty or names the root, where a name is required")]
    EmptyPath,
    /// An entry carries a `system.posix_acl_*` attribute whose value is not a POSIX ACL.
    ///
    /// The value is refused rather than stored: written through as opaque bytes it would be
    /// an attribute the kernel reads as an ACL and cannot parse, which is a filesystem that
    /// grants access nobody described.
    #[error(
        "entry {} has an invalid ACL: {source}",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    Acl {
        /// The offending path.
        path: Vec<u8>,
        /// The underlying ACL error.
        #[source]
        source: crate::acl::AclError,
    },
    /// An entry naming the root is not a directory. The root is a directory, so an
    /// entry that would place anything else there is rejected rather than applying its
    /// metadata to a directory it does not describe.
    #[error("entry {} names the root but is not a directory", crate::escape::printable(.path))]
    #[non_exhaustive]
    RootNotDirectory {
        /// The offending path.
        path: Vec<u8>,
    },
    /// The configured first user inode names an inode the filesystem reserves, so the
    /// entries would overwrite the root, `/lost+found`, or another reserved inode.
    #[error("the first user inode {given} is below {floor}, the first non-reserved inode")]
    #[non_exhaustive]
    FirstUserInodeReserved {
        /// The configured value.
        given: u32,
        /// The lowest inode a user entry may take.
        floor: u32,
    },
    /// A path component was empty, `.`, `..`, or longer than 255 bytes.
    #[error(
        "path {} has an invalid component {}",
        crate::escape::printable(.path),
        crate::escape::printable(.component)
    )]
    #[non_exhaustive]
    InvalidComponent {
        /// The offending path.
        path: Vec<u8>,
        /// The offending component.
        component: Vec<u8>,
    },
    /// Two entries resolve to the same path. This is a hard error: an input naming one
    /// path twice is rejected rather than resolved by keeping the last entry, so the
    /// filesystem an ambiguous source would produce is never guessed at.
    #[error("path {} is used by more than one entry", crate::escape::printable(.path))]
    #[non_exhaustive]
    Duplicate {
        /// The duplicated path.
        path: Vec<u8>,
    },
    /// An entry's parent directory was not declared.
    #[error("path {} has no parent directory", crate::escape::printable(.path))]
    #[non_exhaustive]
    ParentMissing {
        /// The path whose parent is absent.
        path: Vec<u8>,
    },
    /// An entry's parent path exists but is not a directory.
    #[error("path {} has a parent that is not a directory", crate::escape::printable(.path))]
    #[non_exhaustive]
    ParentNotDir {
        /// The path whose parent is not a directory.
        path: Vec<u8>,
    },
    /// An entry at `/lost+found` is something other than a directory, which is what every ext
    /// filesystem holds there.
    #[error(
        "path {} is reserved: an ext filesystem holds a directory there",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    ReservedPath {
        /// The reserved path.
        path: Vec<u8>,
    },
    /// An entry's `mode` carries file-type bits, which the entry's kind supplies.
    ///
    /// [`Metadata::mode`](crate::Metadata::mode) holds the permission and
    /// set-user/group/sticky bits alone. A raw `st_mode` passed through whole would put a
    /// second file type on the inode — one the directory entry contradicts — and the write
    /// would succeed while every checker and driver reads the result as corrupt.
    #[error(
        "{}: mode {mode:#o} carries file-type bits, which the entry's kind supplies",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    ModeCarriesFileType {
        /// The offending path.
        path: Vec<u8>,
        /// The mode as given.
        mode: u16,
    },
    /// An entry carries BSD flags, which a Darwin filesystem records and this one does not.
    ///
    /// Refused unless the build accepts losing [`Property::BsdFlags`]. A caller who accepts
    /// the loss for one entry clears its [`darwin`](crate::SourceEntry::darwin) part; a
    /// compressed file's stored form is not a loss, since its content arrives decoded.
    #[error(
        "{}: BSD flags {flags:#x} are a Darwin filesystem's, and this one holds none",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    BsdFlagsNotHeld {
        /// The offending path.
        path: Vec<u8>,
        /// The flags it carries, but the one saying it is compressed.
        flags: u32,
    },
    /// An entry states a birth time and its inode has no field for one: a 128-byte inode
    /// ends before the creation time. Refused unless the build accepts losing
    /// [`Property::BirthTime`]. A caller who accepts the loss for one entry clears its
    /// [`btime`](Metadata::btime).
    #[error(
        "{}: a 128-byte inode has no field for the birth time the entry states",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    BirthTimeNotHeld {
        /// The offending path.
        path: Vec<u8>,
    },
    /// A hard link's target does not exist.
    #[error(
        "hard link {} targets {}, which does not exist",
        crate::escape::printable(.path),
        crate::escape::printable(.target)
    )]
    #[non_exhaustive]
    HardlinkTargetMissing {
        /// The link's path.
        path: Vec<u8>,
        /// The missing target.
        target: Vec<u8>,
    },
    /// A hard link states extended attributes other than its target's, which no filesystem
    /// holds: a link is a name for an inode, and attributes belong to the inode. A member
    /// that repeats the target's attributes exactly states nothing new and is accepted —
    /// some archive producers write hard-link members that way — and anything else is
    /// refused rather than half-applied. State changes on the target instead.
    #[error(
        "hard link {} states extended attributes other than its target's, and attributes \
         belong to the target",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    LinkCarriesXattrs {
        /// The link's path.
        path: Vec<u8>,
    },
    /// A hard link's target is a directory. Every other file type may carry more than
    /// one name; a directory may not, since a second name would make the tree a cycle.
    #[error(
        "hard link {} targets {}, which is a directory",
        crate::escape::printable(.path),
        crate::escape::printable(.target)
    )]
    #[non_exhaustive]
    HardlinkTargetIsDirectory {
        /// The link's path.
        path: Vec<u8>,
        /// The directory target.
        target: Vec<u8>,
    },
    /// A chain of hard links closes on itself, so it names no inode.
    #[error(
        "hard link {} targets {} through a cycle of links",
        crate::escape::printable(.path),
        crate::escape::printable(.target)
    )]
    #[non_exhaustive]
    HardlinkCycle {
        /// The link's path.
        path: Vec<u8>,
        /// The target the chain began with.
        target: Vec<u8>,
    },
    /// A hard link would push its target's link count past what ext4 records.
    #[error(
        "hard link {} targets {}, which already holds the maximum links",
        crate::escape::printable(.path),
        crate::escape::printable(.target)
    )]
    #[non_exhaustive]
    TooManyLinks {
        /// The link's path.
        path: Vec<u8>,
        /// The target at its link limit.
        target: Vec<u8>,
    },
    /// A symlink target is longer than a single block.
    #[error(
        "symlink {} has a target of {len} bytes, more than a block holds",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    SymlinkTargetTooLong {
        /// The symlink's path.
        path: Vec<u8>,
        /// The target length.
        len: usize,
    },
    /// A symlink has an empty target, which points nowhere.
    #[error("symlink {} has an empty target", crate::escape::printable(.path))]
    #[non_exhaustive]
    EmptySymlinkTarget {
        /// The symlink's path.
        path: Vec<u8>,
    },
    /// A symlink target contains an embedded NUL, which the kernel reads as its end.
    #[error(
        "symlink {} has a target containing an embedded NUL",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    SymlinkTargetHasNul {
        /// The symlink's path.
        path: Vec<u8>,
    },
    /// A directory holds more subdirectories than a link count can track without the
    /// `dir_nlink` feature, which the emitted feature set does not carry.
    #[error(
        "directory {} has {subdirs} subdirectories, past the {limit} a link count holds \
         without the dir_nlink feature",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    DirectoryLinkCountOverflow {
        /// The directory's path.
        path: Vec<u8>,
        /// The subdirectory count that overran the limit.
        subdirs: u64,
        /// The most subdirectories representable without `dir_nlink`.
        limit: u16,
    },
    /// A device node's major or minor number exceeds what the on-disk form holds.
    #[error(
        "device {} has out-of-range numbers {major}:{minor}",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    DeviceNumberTooLarge {
        /// The device node's path.
        path: Vec<u8>,
        /// The requested major number.
        major: u32,
        /// The requested minor number.
        minor: u32,
    },
    /// An extended attribute's stored name is longer than 255 bytes.
    #[error(
        "entry {} has an extended attribute name longer than 255 bytes",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    XattrNameTooLong {
        /// The entry's path.
        path: Vec<u8>,
    },
    /// An extended attribute name the on-disk format cannot store as a distinct,
    /// addressable entry: empty (which an index-0 entry turns into the end-of-list
    /// terminator, hiding every attribute after it), carrying an embedded NUL (which the
    /// syscall boundary reads as the name's end), or duplicated within one entry's set
    /// (a state `setxattr(2)` cannot produce: it replaces an attribute of the same name).
    /// A name stands for one attribute, so such a set describes no file, and it is refused.
    #[error(
        "entry {} has an invalid extended attribute name ({reason}): {}",
        crate::escape::printable(.path),
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    InvalidXattrName {
        /// The entry's path.
        path: Vec<u8>,
        /// The offending attribute name.
        name: Vec<u8>,
        /// Why it cannot be stored: `empty`, `embedded NUL`, or `duplicate`.
        reason: &'static str,
    },
    /// An extended attribute's name is in a namespace the format has no index for.
    ///
    /// An attribute entry stores its namespace as an index and the rest of its name, and the
    /// namespaces with an index are `user.`, `trusted.`, `security.` and `system.`. An
    /// archive made on another system can carry names in others. A set holding one is refused
    /// unless the build accepts losing extended attributes
    /// ([`ModelConfig::accepted_loss`]), in which case that attribute is dropped and the
    /// entry recorded in [`FsModel::fidelity`].
    #[error(
        "entry {} carries the extended attribute {}, which is outside the namespaces ext \
         stores (user., trusted., security., system.)",
        crate::escape::printable(.path),
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    XattrNamespaceNotHeld {
        /// The entry's path.
        path: Vec<u8>,
        /// The attribute's name.
        name: Vec<u8>,
    },
    /// An entry's extended attributes overflow the storage an inode commands: after
    /// filling the inode's inline region, the spilled remainder does not fit the one
    /// xattr block an inode can charge.
    #[error(
        "entry {} has extended attributes spilling {needed} bytes past the inode, more than a block holds",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    XattrsTooLarge {
        /// The entry's path.
        path: Vec<u8>,
        /// Bytes the spilled attributes need in the block.
        needed: usize,
    },
    /// An entry carries an extended attribute under a name the format keeps for itself:
    /// `system.data`, which is where an inode holding its content inline keeps the rest of
    /// it. Every reader takes an entry of that name for content and shows no attribute, so
    /// one written under it would not be read back. A set holding one is refused unless the
    /// build accepts losing [`Property::ExtendedAttributes`], which drops it.
    #[error(
        "entry {} carries the extended attribute {}, a name ext keeps for a file's inline content",
        crate::escape::printable(.path),
        crate::escape::printable(.name)
    )]
    #[non_exhaustive]
    XattrNameReserved {
        /// The offending path.
        path: Vec<u8>,
        /// The attribute's full name.
        name: Vec<u8>,
    },
    /// An entry carries extended attributes on a feature set without `ext_attr`, which is
    /// the feature that says a filesystem holds any. Writing them regardless would leave
    /// inodes pointing at an attribute block the feature words deny, which `e2fsck`
    /// faults; dropping them would lose data the source supplied. Neither is done unless the
    /// build accepts losing [`Property::ExtendedAttributes`], which drops them: the conflict
    /// between the attributes and the profile is stated instead.
    #[error(
        "entry {} carries extended attributes, which the feature set cannot hold without \
         ext_attr",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    XattrsWithoutFeature {
        /// The entry's path.
        path: Vec<u8>,
    },
    /// A regular file reaches [`LARGE_FILE_MIN_SIZE`] on a feature set without
    /// `large_file`, the feature that describes a file that large. The kernel sets the
    /// feature when it writes such a file and `e2fsck` faults an image carrying one
    /// without it, so the file is refused rather than written into a filesystem whose
    /// feature words deny it.
    #[error(
        "file {} is {size} bytes, past the {limit} a regular file may reach without the \
         large_file feature",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    FileTooLargeWithoutFeature {
        /// The file's path.
        path: Vec<u8>,
        /// The file's size in bytes.
        size: u64,
        /// The size a regular file must stay under without the feature.
        limit: u64,
    },
    /// An entry carries a timestamp its inode cannot represent: its seconds lie outside the
    /// range the inode holds, or its nanoseconds are not a fraction of a second. An inode
    /// larger than 128 bytes holds 1901 to 2446 to the nanosecond; a 128-byte inode holds a
    /// signed 32-bit second, 1901 to 2038, and no fraction, which is
    /// [`FractionNotHeld`](Self::FractionNotHeld). It is rejected rather than wrapped to a
    /// different instant or rounded.
    #[error(
        "entry {} has a timestamp of {secs}s + {nanos}ns outside the representable range",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    TimestampOutOfRange {
        /// The entry's path.
        path: Vec<u8>,
        /// The out-of-range seconds value.
        secs: i64,
        /// The nanosecond fraction.
        nanos: u32,
    },
    /// An entry carries a time with a fraction of a second, whose seconds a 128-byte inode
    /// holds and whose fraction it does not: such an inode ends before the words a fraction
    /// is stored in. It is rejected unless the build accepts losing
    /// [`Property::TimePrecision`], which keeps the whole second.
    #[error(
        "entry {} has a time of {secs}s + {nanos}ns, and a 128-byte inode holds whole seconds \
         alone",
        crate::escape::printable(.path)
    )]
    #[non_exhaustive]
    FractionNotHeld {
        /// The entry's path.
        path: Vec<u8>,
        /// The seconds, which the inode holds.
        secs: i64,
        /// The nanosecond fraction it does not.
        nanos: u32,
    },
}

/// One entry inside a directory: a name pointing at an inode.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct DirChild {
    /// Entry name.
    pub name: Vec<u8>,
    /// Inode the name points at.
    pub inode: u32,
    /// File type of the named inode.
    pub file_type: FileType,
}

/// What an inode holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Content {
    /// A directory's ordered entries, beginning with `.` and `..`.
    Directory(Vec<DirChild>),
    /// A regular file's contents, in memory or still on the host.
    File(FileContent),
    /// A symlink whose target is stored inline in the inode block area.
    FastSymlink(Vec<u8>),
    /// A symlink whose target is stored in a data block.
    SlowSymlink(Vec<u8>),
    /// A device node; whether it is character- or block-special is carried in the
    /// mode, and the major/minor pair is stored in the inode's block area.
    Device {
        /// Device major number.
        major: u32,
        /// Device minor number.
        minor: u32,
    },
    /// A FIFO or socket: no data and no device number, its type carried in the mode.
    Special,
}

/// A modeled inode: its metadata and its contents, ready for the materializer to
/// place and write.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ModelInode {
    /// Inode number.
    pub number: u32,
    /// Full mode, including the `S_IF*` type bits.
    pub mode: u16,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    /// Link count.
    pub links_count: u16,
    /// Access time.
    pub atime: Timestamp,
    /// Change (status) time.
    pub ctime: Timestamp,
    /// Modification time.
    pub mtime: Timestamp,
    /// Creation time: the entry's birth time, or its modification time where the source
    /// states none.
    pub crtime: Timestamp,
    /// Extended attributes attached to this inode.
    pub xattrs: Vec<Xattr>,
    /// The inode's contents.
    pub content: Content,
}

impl ModelInode {
    /// Whether this inode is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        matches!(self.content, Content::Directory(_))
    }

    /// The file type a directory entry naming this inode records. It follows from the
    /// content, with the mode's type bits distinguishing the two kinds of device node
    /// and a FIFO from a socket.
    fn file_type(&self) -> FileType {
        match self.content {
            Content::Directory(_) => FileType::Dir,
            Content::File(_) => FileType::RegFile,
            Content::FastSymlink(_) | Content::SlowSymlink(_) => FileType::Symlink,
            Content::Device { .. } => match self.mode & mode::TYPE_MASK {
                mode::CHR => FileType::CharDev,
                _ => FileType::BlockDev,
            },
            Content::Special => match self.mode & mode::TYPE_MASK {
                mode::SOCK => FileType::Socket,
                _ => FileType::Fifo,
            },
        }
    }
}

/// The complete inode tree: every inode the source implies, plus the always-present
/// root and `/lost+found`.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct FsModel {
    /// Inodes by number. Numbers are contiguous from [`ROOT_INO`] through
    /// `first_free_inode - 1` once the materializer's reserved inodes fill the gaps.
    pub inodes: BTreeMap<u32, ModelInode>,
    /// The next unused inode number; `first_free_inode - 1` inodes are in use.
    pub first_free_inode: u32,
    /// What the source stated that the model leaves out: an entry appears here for each
    /// property dropped under [`ModelConfig::accepted_loss`]. Empty where the model holds
    /// everything the source stated.
    pub fidelity: FidelityReport,
}

impl FsModel {
    /// A path that leads to inode `number`, the root's being `/`: one of them, for a node of
    /// more than one name. Empty for a number no entry names.
    ///
    /// The model holds its tree as directories naming inodes, so this is a search of them, and
    /// is for a refusal naming the one entry it is about.
    pub(crate) fn path_of(&self, number: u32) -> Vec<u8> {
        let mut path = Vec::new();
        let mut at = number;
        // As many steps as there are inodes is more than any path through them has.
        for _ in 0..=self.inodes.len() {
            if at == ROOT_INO {
                return if path.is_empty() { b"/".to_vec() } else { path };
            }
            let named = self.inodes.values().find_map(|inode| {
                let Content::Directory(children) = &inode.content else {
                    return None;
                };
                let child = children
                    .iter()
                    .find(|c| c.inode == at && c.name != b"." && c.name != b"..")?;
                Some((inode.number, &child.name))
            });
            let Some((parent, name)) = named else {
                break;
            };
            path = [b"/", &name[..], &path].concat();
            at = parent;
        }
        Vec::new()
    }

    /// This model with nothing in it but the directories every filesystem holds, each empty.
    pub(crate) fn without_entries(&self) -> Self {
        let inodes = [ROOT_INO, LOST_FOUND_INO]
            .into_iter()
            .filter_map(|number| {
                let mut inode = self.inodes.get(&number)?.clone();
                inode.xattrs.clear();
                if let Content::Directory(children) = &mut inode.content {
                    children.retain(|child| child.name == b"." || child.name == b"..");
                }
                Some((number, inode))
            })
            .collect();
        Self {
            inodes,
            first_free_inode: self.first_free_inode,
            fidelity: self.fidelity.clone(),
        }
    }

    /// Inodes in use: every number below [`first_free_inode`](Self::first_free_inode).
    #[must_use]
    pub fn used_inode_count(&self) -> u32 {
        self.first_free_inode - 1
    }

    /// The root directory inode.
    #[must_use]
    pub fn root(&self) -> &ModelInode {
        &self.inodes[&ROOT_INO]
    }
}

/// Inputs the model needs beyond the source: the block size (which bounds a slow
/// symlink target), the inode size (which fixes the inline extended-attribute
/// region), the default time for the always-present directories, the inode number the
/// source's entries start at, and the feature answers that decide which entries the
/// filesystem can hold at all.
///
/// Build one with [`new`](Self::new), which derives every feature-driven field from one
/// [`FeatureSet`] so they cannot disagree with the image the writer goes on to emit, then
/// set [`fixed_time`](Self::fixed_time) if the format clamps timestamps.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ModelConfig {
    /// Block size in bytes.
    pub block_size: u32,
    /// Inode size in bytes, which fixes the inline extended-attribute region an
    /// entry's attributes may occupy before spilling to a block.
    pub inode_size: u16,
    /// The inode number the first source entry takes. It is [`FIRST_USER_INO`] unless
    /// the feature set claims inodes of its own at format time — the orphan file takes
    /// inode 12 — in which case the entries begin above them. It may not name a
    /// reserved inode.
    pub first_user_inode: u32,
    /// Time recorded on the root and `/lost+found` directories, and the fallback for
    /// any entry when `fixed_time` is set.
    pub default_time: Timestamp,
    /// When set, every inode's four timestamps are forced to this value, overriding
    /// the per-entry times. Makes output byte-reproducible regardless of the
    /// source's timestamps.
    pub fixed_time: Option<Timestamp>,
    /// Whether the feature set permits a directory link count past 65 000
    /// (`dir_nlink`). When it does, an over-limit directory stores the sentinel `1`;
    /// when it does not, such a directory is rejected rather than given a sentinel no
    /// feature backs.
    pub dir_nlink: bool,
    /// Whether the feature set permits extended attributes (`ext_attr`). When it does not,
    /// an entry carrying any is rejected rather than written into a filesystem whose
    /// feature words say it holds none.
    pub ext_attr: bool,
    /// Whether the feature set permits a regular file of [`LARGE_FILE_MIN_SIZE`] or more
    /// (`large_file`). When it does not, a file that large is rejected rather than written
    /// into a filesystem whose feature words say it holds no such file.
    pub large_file: bool,
    /// Which properties of the source the model may leave out, each entry that lost one being
    /// recorded in [`FsModel::fidelity`]. Without a property here, an entry that would lose it
    /// is refused. Defaults to [`AcceptedLoss::NONE`].
    ///
    /// ext holds everything a source states but four things, and these are the members that
    /// change a model:
    ///
    /// - [`Property::ExtendedAttributes`]: an attribute whose name is outside the format's
    ///   namespaces or is the format's own, and every attribute where the feature set has no
    ///   `ext_attr`.
    /// - [`Property::BsdFlags`]: the flags a Darwin filesystem records, which no ext inode has
    ///   a field for.
    /// - [`Property::TimePrecision`] and [`Property::BirthTime`]: the fraction of a second and
    ///   the birth time a 128-byte inode ends before.
    ///
    /// What an inode holds of a property is not the property: a time outside the range its
    /// fields reach, and an attribute set longer than its storage, are refused whatever is
    /// accepted.
    pub accepted_loss: AcceptedLoss,
}

/// The four inode timestamps.
#[derive(Clone, Copy, Debug)]
struct Times {
    atime: Timestamp,
    ctime: Timestamp,
    mtime: Timestamp,
    crtime: Timestamp,
}

impl Times {
    /// Reject any of the times an inode of `inode_size` stores that it cannot represent,
    /// naming `path` in the error. Checked once per entry, before the times reach an inode.
    /// A 128-byte inode stores no creation time, so only the other three are asked of it.
    fn validate(&self, path: &[u8], inode_size: u16) -> Result<(), ModelError> {
        for t in self.stored(inode_size) {
            if crate::ondisk::time_is_representable(t, inode_size) {
                continue;
            }
            let whole = Timestamp::from_secs(t.secs);
            if t.nanos != 0 && crate::ondisk::time_is_representable(whole, inode_size) {
                return Err(ModelError::FractionNotHeld {
                    path: path.to_vec(),
                    secs: t.secs,
                    nanos: t.nanos,
                });
            }
            return Err(ModelError::TimestampOutOfRange {
                path: path.to_vec(),
                secs: t.secs,
                nanos: t.nanos,
            });
        }
        Ok(())
    }

    /// The times an inode of `inode_size` has fields for.
    fn stored(&self, inode_size: u16) -> impl Iterator<Item = Timestamp> {
        let created = has_crtime(inode_size).then_some(self.crtime);
        [self.atime, self.ctime, self.mtime]
            .into_iter()
            .chain(created)
    }

    /// These times with each held to its whole second.
    fn whole_seconds(&self) -> Self {
        let whole = |t: Timestamp| Timestamp::from_secs(t.secs);
        Self {
            atime: whole(self.atime),
            ctime: whole(self.ctime),
            mtime: whole(self.mtime),
            crtime: whole(self.crtime),
        }
    }
}

/// Whether an inode of `inode_size`, as this crate writes one, has a creation time.
fn has_crtime(inode_size: u16) -> bool {
    crate::ondisk::Inode::has_crtime(inode_size, crate::ondisk::extra_isize_for(inode_size))
}

impl ModelConfig {
    /// The configuration a `feature` set implies, for a source whose entries start at
    /// `first_user_inode` and whose always-present directories take `default_time`.
    ///
    /// Five of the fields — the block and inode sizes, and the three feature answers —
    /// are properties of the feature set alone, so they are read from it here rather than
    /// supplied one by one. Wiring them by hand is how a model comes to judge a source
    /// against a filesystem the writer is not about to emit: a `dir_nlink` answer that
    /// says yes to a set without the feature, or an `ext_attr` answer that says yes to one
    /// that cannot hold an attribute. There is one derivation, and this is it.
    ///
    /// [`fixed_time`](Self::fixed_time) starts unset — each entry keeps its own times —
    /// and is set afterward by a format that clamps them.
    #[must_use]
    pub fn new(feature: FeatureSet, first_user_inode: u32, default_time: Timestamp) -> Self {
        Self {
            block_size: feature.block_size,
            inode_size: feature.inode_size,
            first_user_inode,
            default_time,
            fixed_time: None,
            dir_nlink: feature.has_dir_nlink(),
            ext_attr: feature.has_ext_attr(),
            large_file: feature.has_large_file(),
            accepted_loss: AcceptedLoss::NONE,
        }
    }

    /// Lose `property` of the entry at `path`: record it as dropped where the build accepts
    /// that, and otherwise refuse the entry with `refusal`.
    fn lose(
        &self,
        property: Property,
        path: &[u8],
        fidelity: &mut FidelityReport,
        refusal: impl FnOnce() -> ModelError,
    ) -> Result<(), ModelError> {
        if !self.accepted_loss.contains(property) {
            return Err(refusal());
        }
        fidelity.record(Direction::Dropped, path, property);
        Ok(())
    }

    /// Whether the filesystem has a place for an attribute named `name`.
    ///
    /// `ext_attr` is what says a filesystem carries attributes: the inline region and the
    /// external block both belong to it, so a set on a profile without the feature is a conflict
    /// between the input and the words the image would advertise. An empty name is answered as
    /// held, for [`validate_xattrs`] to name as what it is.
    fn holds_attribute(&self, name: &[u8]) -> bool {
        self.ext_attr
            && (name.is_empty() || (has_indexed_namespace(name) && !is_the_formats_own(name)))
    }

    /// Resolve an entry's four timestamps, refusing any its inode cannot hold and naming
    /// `path`: the fixed time on every field when set, otherwise the entry's access, change
    /// and modification times, with its birth time as the creation time, or the modification
    /// time where it states none. A 128-byte inode has neither a creation field nor a
    /// fraction of a second, so a birth time or a fraction stated for one is a loss.
    fn times(
        &self,
        meta: &Metadata,
        path: &[u8],
        fidelity: &mut FidelityReport,
    ) -> Result<Times, ModelError> {
        let times = match self.fixed_time {
            Some(t) => Times {
                atime: t,
                ctime: t,
                mtime: t,
                crtime: t,
            },
            None => {
                if meta.btime.is_some() && !has_crtime(self.inode_size) {
                    self.lose(Property::BirthTime, path, fidelity, || {
                        ModelError::BirthTimeNotHeld {
                            path: path.to_vec(),
                        }
                    })?;
                }
                Times {
                    atime: meta.atime,
                    ctime: meta.ctime,
                    mtime: meta.mtime,
                    crtime: meta.btime.unwrap_or(meta.mtime),
                }
            }
        };
        match times.validate(path, self.inode_size) {
            Ok(()) => Ok(times),
            // Every time that held its fraction is cut to its second, and the cut times are
            // held to the inode's range as the stated ones were.
            Err(e @ ModelError::FractionNotHeld { .. }) => {
                self.lose(Property::TimePrecision, path, fidelity, || e)?;
                let whole = times.whole_seconds();
                whole.validate(path, self.inode_size)?;
                Ok(whole)
            }
            Err(e) => Err(e),
        }
    }

    /// The timestamp for the always-present directories: the fixed time when set,
    /// otherwise the default.
    fn base_time(&self) -> Times {
        let t = self.fixed_time.unwrap_or(self.default_time);
        Times {
            atime: t,
            ctime: t,
            mtime: t,
            crtime: t,
        }
    }
}

/// An entry's mode and attribute set as ext stores them: each POSIX ACL held to the rules
/// the kernel keeps ([`crate::acl::settle`]), which may set the mode's permission bits, and
/// narrowed from the form every boundary speaks into the compact one this format packs it
/// into.
///
/// This runs before [`validate_xattrs`] rather than after, because the compact form is
/// shorter than the one it came from: sizing the set that arrived would refuse attribute
/// sets that fit, and would size the spill block against bytes no inode ever holds.
///
/// The attributes settled are the ones [`held_names`] keeps.
fn stored_xattrs(
    path: &[u8],
    mode: u16,
    directory: bool,
    xattrs: &[Xattr],
    config: &ModelConfig,
    fidelity: &mut FidelityReport,
) -> Result<(u16, Vec<Xattr>), ModelError> {
    let held = held_names(path, xattrs, config, fidelity)?;
    let settled = crate::acl::settle(mode, directory, &held, crate::ondisk::encode_acl).map_err(
        |source| ModelError::Acl {
            path: path.to_vec(),
            source,
        },
    )?;
    Ok((settled.mode, settled.xattrs))
}

/// The attributes of `xattrs` the filesystem being written has a place for: those whose names
/// have a namespace index and are not the format's own, and none where the feature set holds
/// no attributes.
///
/// One it has no place for is refused, naming `path` and the attribute, unless the build
/// accepts losing extended attributes; then every such attribute is left out and the entry is
/// recorded once in `fidelity`. An empty name is passed through for [`validate_xattrs`] to name
/// as what it is.
fn held_names<'a>(
    path: &[u8],
    xattrs: &'a [Xattr],
    config: &ModelConfig,
    fidelity: &mut FidelityReport,
) -> Result<Cow<'a, [Xattr]>, ModelError> {
    let Some(outside) = xattrs.iter().find(|x| !config.holds_attribute(&x.name)) else {
        return Ok(Cow::Borrowed(xattrs));
    };
    config.lose(Property::ExtendedAttributes, path, fidelity, || {
        let (path, name) = (path.to_vec(), outside.name.clone());
        if !config.ext_attr {
            ModelError::XattrsWithoutFeature { path }
        } else if is_the_formats_own(&name) {
            ModelError::XattrNameReserved { path, name }
        } else {
            ModelError::XattrNamespaceNotHeld { path, name }
        }
    })?;
    let held = xattrs.iter().filter(|x| config.holds_attribute(&x.name));
    Ok(Cow::Owned(held.cloned().collect()))
}

/// The attributes of `xattrs` the filesystem being written has no place for.
fn attributes_not_held(xattrs: &[Xattr], config: &ModelConfig) -> Vec<Xattr> {
    let lost = xattrs.iter().filter(|x| !config.holds_attribute(&x.name));
    lost.cloned().collect()
}

/// Validate the extended attributes [`held_names`] kept of an entry's: each name must be
/// present, free of NUL, and unique within the set;
/// names must fit `e_name_len`; and the set must fit the storage an inode commands — its
/// inline region plus one xattr block, split exactly as the writer will split it. The name
/// rules mirror the non-empty/no-NUL/unique discipline the path components enforce, and
/// for the same reason — a name the on-disk format cannot represent as a distinct,
/// addressable entry is rejected rather than written into a set that would silently lose
/// attributes.
fn validate_xattrs(path: &[u8], xattrs: &[Xattr], config: &ModelConfig) -> Result<(), ModelError> {
    if xattrs.is_empty() {
        return Ok(());
    }
    for x in xattrs {
        let reason = if has_empty_name(&x.name) {
            // An empty name is the end-of-list terminator under index 0 and an
            // unaddressable entry under any other index.
            Some("empty")
        } else if x.name.contains(&0) {
            Some("embedded NUL")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(ModelError::InvalidXattrName {
                path: path.to_vec(),
                name: x.name.clone(),
                reason,
            });
        }
    }
    if let Some(name) = crate::xattr::repeated_name(xattrs) {
        return Err(ModelError::InvalidXattrName {
            path: path.to_vec(),
            name: name.to_vec(),
            reason: "duplicate",
        });
    }
    if longest_stored_name(xattrs) > 255 {
        return Err(ModelError::XattrNameTooLong {
            path: path.to_vec(),
        });
    }
    // The attributes that do not fit the inline region spill to the one block an
    // inode can charge; a spill the block cannot hold is the set's hard ceiling.
    let region_len = Inode::inline_xattr_capacity_for(config.inode_size);
    let (_, spilled) = split_for_storage(xattrs, region_len);
    let needed = xattr_block_len(&spilled);
    if !spilled.is_empty() && needed > config.block_size as usize {
        return Err(ModelError::XattrsTooLarge {
            path: path.to_vec(),
            needed,
        });
    }
    Ok(())
}

/// Reject a regular file the feature set cannot describe: one reaching
/// [`LARGE_FILE_MIN_SIZE`] without `large_file`. The bound is on regular files alone —
/// a directory of any size needs no such feature, which is also how `e2fsck` counts
/// them.
fn validate_file_size(path: &[u8], size: u64, config: &ModelConfig) -> Result<(), ModelError> {
    if size >= LARGE_FILE_MIN_SIZE && !config.large_file {
        return Err(ModelError::FileTooLargeWithoutFeature {
            path: path.to_vec(),
            size,
            limit: LARGE_FILE_MIN_SIZE,
        });
    }
    Ok(())
}

/// Whether a path names the filesystem root itself, having no component beyond
/// separators and no-op `.` elements — `/`, `.`, `./`, and the empty path all do. Such
/// an entry describes the root directory rather than something inside it.
fn names_the_root(path: &[u8]) -> bool {
    canonical_parts(path).is_empty()
}

/// Split a path into its meaningful components, and refuse the ones ext cannot hold.
///
/// Which components a path *has* is [`canonical_parts`], the rule every path in this crate
/// is normalized by — so `/etc/hostname`, `//etc//hostname`, and `etc/./hostname` are one
/// path here exactly as they are to a caller keying entries outside a model. Validation is
/// what this adds on top: `..` would traverse out of the tree, a component past 255 bytes
/// does not fit a directory entry's name field, and a NUL cannot appear in one at all.
///
/// Normalizing once and validating the result is what keeps the two from disagreeing: a
/// second normalization would not fail if it drifted, it would quietly key two entries apart
/// that the model considers one path.
fn components(path: &[u8]) -> Result<Vec<Vec<u8>>, ModelError> {
    let mut out = Vec::new();
    for part in canonical_parts(path) {
        if part == b".." || part.len() > 255 || part.contains(&0) {
            return Err(ModelError::InvalidComponent {
                path: path.to_vec(),
                component: part.to_vec(),
            });
        }
        out.push(part.to_vec());
    }
    if out.is_empty() {
        return Err(ModelError::EmptyPath);
    }
    Ok(out)
}

/// Join components back into a canonical key for the path map.
///
/// The same join [`canonical_key`](crate::path::canonical_key) makes, over the same
/// components — which is what the test below pins.
fn key(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.join(&b'/')
}

/// One entry, normalized: its components and its parent/name split.
struct Normalized {
    parts: Vec<Vec<u8>>,
    entry: SourceEntry,
}

/// A directory in progress: its collected children and the parent it links back to.
struct DirBuild {
    parent: u32,
    children: Vec<DirChild>,
    /// The directory's path, kept for naming it in a finalization-time error.
    path: Vec<u8>,
}

/// Build the inode model from `source`.
///
/// An entry whose path names the root describes the root directory itself: its mode,
/// ownership, times, and extended attributes are applied to inode 2 rather than
/// creating an inode. At most one entry may name the root, and it must be a directory.
///
/// # Errors
///
/// A [`ModelError`] naming the offending path when an entry cannot be represented:
/// an invalid or duplicate path, a missing or non-directory parent, a reserved
/// path, an unresolvable or directory hard-link target, or an over-long symlink.
pub fn build_model(source: impl Source, config: ModelConfig) -> Result<FsModel, ModelError> {
    let mut inodes: BTreeMap<u32, ModelInode> = BTreeMap::new();
    let mut path_ino: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut dirs: BTreeMap<u32, DirBuild> = BTreeMap::new();
    let mut fidelity = FidelityReport::new();
    // The attributes each inode's own entry stated and the filesystem has no place for, for the
    // few that stated any.
    let mut not_held: HashMap<u32, Vec<Xattr>> = HashMap::new();

    if config.first_user_inode < FIRST_USER_INO {
        return Err(ModelError::FirstUserInodeReserved {
            given: config.first_user_inode,
            floor: FIRST_USER_INO,
        });
    }

    // The format-wide default and fixed times reach the always-present directories, so
    // an unrepresentable one is caught once here rather than per inode.
    config.base_time().validate(b"/", config.inode_size)?;

    // Split the source: an entry naming the root describes inode 2, which already
    // exists, while every other entry creates one. The rest are processed in sorted
    // path order, so inode numbering is deterministic and parents precede their
    // children.
    let mut root_entry: Option<SourceEntry> = None;
    let mut normalized: Vec<Normalized> = Vec::new();
    for entry in source.into_entries() {
        if names_the_root(&entry.path) {
            if root_entry.is_some() {
                return Err(ModelError::Duplicate { path: entry.path });
            }
            if !matches!(entry.kind, EntryKind::Directory) {
                return Err(ModelError::RootNotDirectory { path: entry.path });
            }
            root_entry = Some(entry);
            continue;
        }
        let parts = components(&entry.path)?;
        normalized.push(Normalized { parts, entry });
    }
    normalized.sort_by_cached_key(|a| key(&a.parts));

    // Root and lost+found always exist. The root takes the source's root entry when it
    // has one, and the standard 0755 root-owned directory otherwise.
    let root = match &root_entry {
        Some(entry) => {
            let times = config.times(&entry.meta, &entry.path, &mut fidelity)?;
            validate_mode(&entry.path, entry.meta.mode)?;
            account_for_darwin(&entry.path, entry.darwin.as_ref(), &config, &mut fidelity)?;
            let (mode, xattrs) = stored_xattrs(
                &entry.path,
                entry.meta.mode,
                true,
                &entry.xattrs,
                &config,
                &mut fidelity,
            )?;
            validate_xattrs(&entry.path, &xattrs, &config)?;
            let mut root = dir_inode(ROOT_INO, mode::DIR | mode, times, xattrs);
            root.uid = entry.meta.uid;
            root.gid = entry.meta.gid;
            root
        }
        None => dir_inode(ROOT_INO, 0o040755, config.base_time(), Vec::new()),
    };
    inodes.insert(ROOT_INO, root);
    dirs.insert(
        ROOT_INO,
        DirBuild {
            parent: ROOT_INO,
            children: Vec::new(),
            path: b"/".to_vec(),
        },
    );
    path_ino.insert(Vec::new(), ROOT_INO);

    inodes.insert(
        LOST_FOUND_INO,
        dir_inode(LOST_FOUND_INO, 0o040700, config.base_time(), Vec::new()),
    );
    dirs.insert(
        LOST_FOUND_INO,
        DirBuild {
            parent: ROOT_INO,
            children: Vec::new(),
            path: b"/lost+found".to_vec(),
        },
    );
    path_ino.insert(b"lost+found".to_vec(), LOST_FOUND_INO);
    dirs.get_mut(&ROOT_INO)
        .expect("root was just inserted")
        .children
        .push(DirChild {
            name: b"lost+found".to_vec(),
            inode: LOST_FOUND_INO,
            file_type: FileType::Dir,
        });

    // Non-hard-link entries first: they create the inodes hard links later reference. Each
    // gives its content and its attributes up to the inode it creates, so a source holding
    // its files in memory is held once.
    let mut hard_links: Vec<Normalized> = Vec::new();
    let mut next_ino = config.first_user_inode;
    let mut lost_found_stated = false;
    for n in normalized {
        // `/lost+found` is there whatever the source says, and a source naming it says what its
        // own was: its metadata, as the root's entry gives the root's. Observed: the pinned
        // `mke2fs -d` gives inode 11 the mode, owner, times and attributes of the source's.
        let lost_found = matches!(&n.parts[..], [name] if name == b"lost+found");
        if lost_found && !matches!(n.entry.kind, EntryKind::Directory) {
            return Err(ModelError::ReservedPath {
                path: n.entry.path.clone(),
            });
        }
        if matches!(n.entry.kind, EntryKind::HardLink { .. }) {
            hard_links.push(n);
            continue;
        }
        let path_key = key(&n.parts);
        if path_ino.contains_key(&path_key) && (!lost_found || lost_found_stated) {
            return Err(ModelError::Duplicate {
                path: n.entry.path.clone(),
            });
        }
        let (parent_ino, name) = resolve_parent(&n.parts, &path_ino, &dirs, &n.entry.path)?;
        let ino = if lost_found {
            lost_found_stated = true;
            LOST_FOUND_INO
        } else {
            let ino = next_ino;
            next_ino += 1;
            ino
        };
        let meta = &n.entry.meta;
        let times = config.times(meta, &n.entry.path, &mut fidelity)?;
        validate_mode(&n.entry.path, meta.mode)?;
        account_for_darwin(
            &n.entry.path,
            n.entry.darwin.as_ref(),
            &config,
            &mut fidelity,
        )?;
        let directory = matches!(n.entry.kind, EntryKind::Directory);
        let (mode, xattrs) = stored_xattrs(
            &n.entry.path,
            meta.mode,
            directory,
            &n.entry.xattrs,
            &config,
            &mut fidelity,
        )?;
        validate_xattrs(&n.entry.path, &xattrs, &config)?;
        let lost = attributes_not_held(&n.entry.xattrs, &config);
        if !lost.is_empty() {
            not_held.insert(ino, lost);
        }
        // The file type the entry's kind gives, the mode and link count beside it, and what
        // the inode holds. A directory's content and link count are filled in during
        // finalization.
        let (mode, links_count, content) = match n.entry.kind {
            EntryKind::Directory => {
                dirs.insert(
                    ino,
                    DirBuild {
                        parent: parent_ino,
                        children: Vec::new(),
                        path: n.entry.path.clone(),
                    },
                );
                (mode::DIR | mode, 2, Content::Directory(Vec::new()))
            }
            EntryKind::File(content) => {
                if matches!(content, FileContent::Declared { .. }) {
                    return Err(ModelError::ContentsNotHeld { path: n.entry.path });
                }
                // The length is known without reading, so a file the feature set cannot
                // describe is refused here — naming its path — whether its bytes are in
                // memory or still on the host.
                validate_file_size(&n.entry.path, content.len(), &config)?;
                (mode::REG | mode, 1, Content::File(content))
            }
            EntryKind::Symlink(target) => {
                if target.is_empty() {
                    return Err(ModelError::EmptySymlinkTarget { path: n.entry.path });
                }
                // The kernel reads a symlink target as a C string, stopping at the first
                // NUL. A target with an embedded NUL is rejected rather than stored to be
                // silently truncated on read — the same guard a directory component gets.
                if target.contains(&0) {
                    return Err(ModelError::SymlinkTargetHasNul { path: n.entry.path });
                }
                // A slow symlink stores its target in a data block that must hold a
                // terminating NUL within the block, so the longest representable target
                // is one byte short of a block. A target of exactly `block_size` bytes
                // would fill the block with no room for the NUL and e2fsck faults it.
                if target.len() >= config.block_size as usize {
                    return Err(ModelError::SymlinkTargetTooLong {
                        path: n.entry.path,
                        len: target.len(),
                    });
                }
                let content = if target.len() < FAST_SYMLINK_MAX {
                    Content::FastSymlink(target)
                } else {
                    Content::SlowSymlink(target)
                };
                (0o120777, 1, content)
            }
            EntryKind::CharDevice { major, minor } => {
                check_device(&n.entry.path, major, minor)?;
                (mode::CHR | mode, 1, Content::Device { major, minor })
            }
            EntryKind::BlockDevice { major, minor } => {
                check_device(&n.entry.path, major, minor)?;
                (mode::BLK | mode, 1, Content::Device { major, minor })
            }
            EntryKind::Fifo => (mode::FIFO | mode, 1, Content::Special),
            EntryKind::Socket => (mode::SOCK | mode, 1, Content::Special),
            EntryKind::HardLink { .. } => unreachable!("hard links handled in the second pass"),
        };
        let inode = ModelInode {
            number: ino,
            mode,
            uid: meta.uid,
            gid: meta.gid,
            links_count,
            atime: times.atime,
            ctime: times.ctime,
            mtime: times.mtime,
            crtime: times.crtime,
            xattrs,
            content,
        };
        let file_type = inode.file_type();
        inodes.insert(ino, inode);
        if lost_found {
            // It has its name in the root already.
            continue;
        }
        path_ino.insert(path_key, ino);
        dirs.get_mut(&parent_ino)
            .expect("parent verified to be a directory")
            .children
            .push(DirChild {
                name,
                inode: ino,
                file_type,
            });
    }

    // Hard links: each is another name for an inode the first pass created. Collect
    // them all before resolving any, so a link that targets another link resolves
    // whichever order the two names sort in.
    let mut links: BTreeMap<Vec<u8>, &Normalized> = BTreeMap::new();
    for n in &hard_links {
        let path_key = key(&n.parts);
        if path_ino.contains_key(&path_key) || links.contains_key(&path_key) {
            return Err(ModelError::Duplicate {
                path: n.entry.path.clone(),
            });
        }
        links.insert(path_key, n);
    }
    let mut resolved: HashMap<Vec<u8>, u32> = HashMap::new();
    for (path_key, n) in &links {
        let EntryKind::HardLink { target } = &n.entry.kind else {
            unreachable!("only hard links were collected");
        };
        let target_ino = resolve_link(&n.entry.path, target, &path_ino, &links, &mut resolved)?;
        // Every file type but a directory may carry more than one name. A second name
        // for a directory would turn the tree into a cycle, which no kernel permits.
        if inodes[&target_ino].is_dir() {
            return Err(ModelError::HardlinkTargetIsDirectory {
                path: n.entry.path.clone(),
                target: target.clone(),
            });
        }
        // Attributes belong to the inode, which is the target's: no filesystem holds an
        // attribute of a name. A member repeating the target's attributes exactly states
        // nothing new — archive producers exist that write hard-link members that way —
        // and anything else is refused rather than half-applied. Compared in stored form,
        // so the same list stated two ways is the same list.
        if !n.entry.xattrs.is_empty() {
            // A member losing what its inode's own entry lost states nothing new there
            // either, and the loss is recorded under that entry. One losing anything else is
            // the only place it was stated, so it is recorded under the member.
            let lost = attributes_not_held(&n.entry.xattrs, &config);
            let repeated = not_held
                .get(&target_ino)
                .is_some_and(|entry| crate::xattr::same_xattrs(&lost, entry));
            let mut discarded = FidelityReport::new();
            let account = if repeated {
                &mut discarded
            } else {
                &mut fidelity
            };
            let (_, stated) = stored_xattrs(
                &n.entry.path,
                n.entry.meta.mode,
                false,
                &n.entry.xattrs,
                &config,
                account,
            )?;
            if !crate::xattr::same_xattrs(&stated, &inodes[&target_ino].xattrs) {
                return Err(ModelError::LinkCarriesXattrs {
                    path: n.entry.path.clone(),
                });
            }
        }
        let (parent_ino, name) = resolve_parent(&n.parts, &path_ino, &dirs, &n.entry.path)?;
        let target_inode = inodes
            .get_mut(&target_ino)
            .expect("hard-link target verified to exist");
        // An inode's link count is the number of names pointing at it, so it cannot be
        // capped without contradicting the directory entries. Past ext4's limit the
        // link is refused rather than overflowing the 16-bit field.
        if target_inode.links_count >= MAX_LINKS {
            return Err(ModelError::TooManyLinks {
                path: n.entry.path.clone(),
                target: target.clone(),
            });
        }
        target_inode.links_count += 1;
        let file_type = target_inode.file_type();
        path_ino.insert(path_key.clone(), target_ino);
        dirs.get_mut(&parent_ino)
            .expect("parent verified to be a directory")
            .children
            .push(DirChild {
                name,
                inode: target_ino,
                file_type,
            });
    }

    // Finalize directories: link counts (2 + subdirectories) and the entry list with
    // `.` and `..` ahead of the name-sorted children.
    for (ino, build) in dirs {
        let subdirs = build
            .children
            .iter()
            .filter(|c| c.file_type == FileType::Dir)
            .count();
        let mut children = build.children;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        let mut entries = Vec::with_capacity(children.len() + 2);
        entries.push(DirChild {
            name: b".".to_vec(),
            inode: ino,
            file_type: FileType::Dir,
        });
        entries.push(DirChild {
            name: b"..".to_vec(),
            inode: build.parent,
            file_type: FileType::Dir,
        });
        entries.extend(children);
        // A directory links `.`, its own name in its parent, and each subdirectory's
        // `..`. Past ext4's link limit the count is not tracked and stored as the
        // `dir_nlink` sentinel `1`, exactly as the kernel does, without wrapping the
        // 16-bit field. That sentinel means nothing without the `dir_nlink` feature to
        // back it, and without the feature the kernel cannot even reach this many
        // subdirectories, so an over-limit directory is rejected rather than given a
        // sentinel `e2fsck` would flag as inconsistent.
        let links = 2 + subdirs as u64;
        let links_count = if links > u64::from(MAX_LINKS) {
            if !config.dir_nlink {
                return Err(ModelError::DirectoryLinkCountOverflow {
                    path: build.path.clone(),
                    subdirs: subdirs as u64,
                    // Two of a directory's links are its own: `.` and its name.
                    limit: MAX_LINKS - 2,
                });
            }
            1
        } else {
            links as u16
        };
        let inode = inodes
            .get_mut(&ino)
            .expect("inode inserted for this directory");
        inode.links_count = links_count;
        inode.content = Content::Directory(entries);
    }

    Ok(FsModel {
        inodes,
        first_free_inode: next_ino,
        fidelity,
    })
}

/// A directory inode with an empty entry list, filled in during finalization.
fn dir_inode(number: u32, mode: u16, times: Times, xattrs: Vec<Xattr>) -> ModelInode {
    ModelInode {
        number,
        mode,
        uid: 0,
        gid: 0,
        links_count: 2,
        atime: times.atime,
        ctime: times.ctime,
        mtime: times.mtime,
        crtime: times.crtime,
        xattrs,
        content: Content::Directory(Vec::new()),
    }
}

/// Reject a device node whose major or minor number the on-disk form cannot hold.
fn check_device(path: &[u8], major: u32, minor: u32) -> Result<(), ModelError> {
    if major > MAX_DEVICE_MAJOR || minor > MAX_DEVICE_MINOR {
        return Err(ModelError::DeviceNumberTooLarge {
            path: path.to_vec(),
            major,
            minor,
        });
    }
    Ok(())
}

/// Resolve the inode a hard link ultimately names, following any chain of links along
/// the way: a link may target another link, whose target may itself be a link, and the
/// chain ends at the one entry that created an inode.
///
/// `links` holds every hard link in the source, so resolution does not depend on the
/// order the names sort in. A chain that closes on itself names no inode and is
/// rejected; the hop count bounds the walk at the number of links, past which a
/// revisit — and so a cycle — is certain.
///
/// `resolved` carries every answer across calls, and every hop of a walk deposits its
/// own: the caller resolves each link of the source in turn, and without the memo a
/// source declaring one long chain would walk its tail once per member — quadratic in
/// the links for the same set of answers.
fn resolve_link(
    path: &[u8],
    target: &[u8],
    path_ino: &BTreeMap<Vec<u8>, u32>,
    links: &BTreeMap<Vec<u8>, &Normalized>,
    resolved: &mut HashMap<Vec<u8>, u32>,
) -> Result<u32, ModelError> {
    let mut trail: Vec<Vec<u8>> = Vec::new();
    let mut hop = key(&components(target)?);
    for _ in 0..=links.len() {
        if let Some(&ino) = resolved.get(&hop).or_else(|| path_ino.get(&hop)) {
            for walked in trail {
                resolved.insert(walked, ino);
            }
            return Ok(ino);
        }
        let next = links
            .get(&hop)
            .ok_or_else(|| ModelError::HardlinkTargetMissing {
                path: path.to_vec(),
                target: target.to_vec(),
            })?;
        let EntryKind::HardLink { target: onward } = &next.entry.kind else {
            unreachable!("only hard links were collected");
        };
        let onward = key(&components(onward)?);
        trail.push(std::mem::replace(&mut hop, onward));
    }
    Err(ModelError::HardlinkCycle {
        path: path.to_vec(),
        target: target.to_vec(),
    })
}

/// Resolve an entry's parent inode and its own name, checking the parent exists and
/// is a directory.
fn resolve_parent(
    parts: &[Vec<u8>],
    path_ino: &BTreeMap<Vec<u8>, u32>,
    dirs: &BTreeMap<u32, DirBuild>,
    path: &[u8],
) -> Result<(u32, Vec<u8>), ModelError> {
    let (name, parent_parts) = parts
        .split_last()
        .expect("components() rejects empty paths");
    let parent_ino =
        *path_ino
            .get(&key(parent_parts))
            .ok_or_else(|| ModelError::ParentMissing {
                path: path.to_vec(),
            })?;
    if !dirs.contains_key(&parent_ino) {
        return Err(ModelError::ParentNotDir {
            path: path.to_vec(),
        });
    }
    Ok((parent_ino, name.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Acl;
    use crate::source::{Metadata, TreeBuilder};

    fn config() -> ModelConfig {
        // The default feature set carries `dir_nlink`, `ext_attr`, and `large_file`, so
        // the derived configuration says yes to all three; a test that needs one of them
        // off overrides that field.
        let cfg = ModelConfig::new(
            FeatureSet::DEFAULT,
            FIRST_USER_INO,
            Timestamp::from_secs(1_700_000_000),
        );
        assert!(cfg.dir_nlink && cfg.ext_attr && cfg.large_file);
        assert_eq!((cfg.block_size, cfg.inode_size), (4096, 256));
        cfg
    }

    fn meta(mode: u16) -> Metadata {
        Metadata::new(mode, Timestamp::from_secs(1_700_000_000))
    }

    /// The smallest well-formed ACL, in the boundary form a source states one in.
    fn minimal_acl() -> Vec<u8> {
        use crate::acl::{AclEntry, AclQualifier};
        Acl::new(vec![
            AclEntry {
                who: AclQualifier::UserObj,
                perm: Acl::READ | Acl::WRITE,
            },
            AclEntry {
                who: AclQualifier::GroupObj,
                perm: Acl::READ,
            },
            AclEntry {
                who: AclQualifier::Other,
                perm: Acl::READ,
            },
        ])
        .expect("a well-formed ACL")
        .encode()
    }

    /// `u::rw-,u:1000:r--,g::r--,m::rw-,o::r--`: a list naming a user, which a file
    /// stores, in the boundary form.
    fn named_acl() -> Vec<u8> {
        use crate::acl::{AclEntry, AclQualifier};
        let entry = |who, perm| AclEntry { who, perm };
        Acl::new(vec![
            entry(AclQualifier::UserObj, Acl::READ | Acl::WRITE),
            entry(AclQualifier::User(1000), Acl::READ),
            entry(AclQualifier::GroupObj, Acl::READ),
            entry(AclQualifier::Mask, Acl::READ | Acl::WRITE),
            entry(AclQualifier::Other, Acl::READ),
        ])
        .expect("a well-formed ACL")
        .encode()
    }

    fn model(src: TreeBuilder) -> FsModel {
        build_model(src, config()).expect("model")
    }

    #[test]
    fn the_canonical_key_is_the_key_the_model_itself_uses() {
        // `canonical_key` exists so a caller keying entries by path outside the model —
        // `LayeredSource` — decides "same path" the way the model does. They normalize
        // through one function, so what is left to disagree is the *join*, and this is
        // what pins it: for every path the model accepts, the shared key is the one the
        // model derives for itself. The samples still range over each way a path can be
        // written, because a joining rule that dropped or doubled a separator would only
        // show on some of them.
        for path in [
            &b"/etc/hostname"[..],
            b"//etc//hostname",
            b"etc/./hostname",
            b"etc/hostname/",
            b"/a",
            b"a/b/c/d/e",
            b"/var/log/./messages",
        ] {
            let theirs = key(&components(path).expect("the model accepts this path"));
            assert_eq!(
                crate::path::canonical_key(path),
                theirs,
                "{}: the shared key must be the model's",
                String::from_utf8_lossy(path)
            );
        }
        // The root is the one path `components` refuses while still naming something real,
        // and it keys as empty — which is what puts it before every other key and makes its
        // subtree the whole tree.
        for root in [&b"/"[..], b"", b".", b"./", b"///"] {
            assert!(names_the_root(root));
            assert!(crate::path::canonical_key(root).is_empty());
        }
    }

    #[test]
    fn empty_source_has_root_and_lost_found() {
        let m = model(TreeBuilder::new());
        assert_eq!(m.inodes.len(), 2);
        assert_eq!(m.first_free_inode, FIRST_USER_INO);
        // Root: mode 040755, links 3 (., its entry, and lost+found's ..).
        let root = m.root();
        assert_eq!(root.mode, 0o040755);
        assert_eq!(root.links_count, 3);
        // lost+found: mode 040700, links 2.
        let lf = &m.inodes[&LOST_FOUND_INO];
        assert_eq!(lf.mode, 0o040700);
        assert_eq!(lf.links_count, 2);
    }

    #[test]
    fn a_files_content_moves_into_the_model() {
        // Contents and attribute values a source holds in memory are the model's afterwards,
        // where they were: a copy would hold every file of the source twice at once.
        let content = vec![7u8; 1 << 16];
        let held = content.as_ptr();
        let src = TreeBuilder::new()
            .file(b"/f".to_vec(), content, meta(0o644))
            .symlink(b"/s".to_vec(), vec![b't'; 200], meta(0o777));
        let m = model(src);
        let file = m
            .inodes
            .values()
            .find_map(|inode| match &inode.content {
                Content::File(FileContent::Owned(bytes)) => Some(bytes),
                _ => None,
            })
            .expect("the file's inode");
        assert_eq!(file.len(), 1 << 16);
        assert!(std::ptr::eq(file.as_ptr(), held));
    }

    #[test]
    fn a_hard_link_stating_attributes_other_than_its_targets_is_refused() {
        // Attributes belong to the inode and a link is a name for one, so an attribute
        // stated on the link alone is one no image can carry: applying it to the target
        // would be guessing, and dropping it would lose what the source stated.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new()
            .file(
                b"/target".to_vec(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            )
            .hardlink(
                b"/link".to_vec(),
                b"/target".to_vec(),
                Metadata::new(0o644, time),
            )
            .xattr(b"user.note".to_vec(), b"v".to_vec());
        let err = build_model(src, config()).unwrap_err();
        assert!(
            matches!(err, ModelError::LinkCarriesXattrs { .. }),
            "{err:?}"
        );

        // A member that repeats the target's attributes exactly states nothing new —
        // archive producers exist that write hard-link members that way — and builds the
        // image the target alone describes.
        let src = TreeBuilder::new()
            .file(
                b"/target".to_vec(),
                b"x".to_vec(),
                Metadata::new(0o644, time),
            )
            .xattr(b"user.note".to_vec(), b"v".to_vec())
            .hardlink(
                b"/link".to_vec(),
                b"/target".to_vec(),
                Metadata::new(0o644, time),
            )
            .xattr(b"user.note".to_vec(), b"v".to_vec());
        let m = build_model(src, config()).expect("a repeated set states nothing new");
        let target = m
            .inodes
            .values()
            .find(|inode| inode.links_count == 2 && !inode.is_dir())
            .expect("the target has two names");
        assert_eq!(target.xattrs.len(), 1, "the one attribute, held once");
    }

    #[test]
    fn a_mode_carrying_file_type_bits_is_rejected() {
        // The natural mistake: a raw `st_mode` passed through whole. Accepted, it would
        // write an inode whose mode says one file type while its directory entry says
        // another — a filesystem `e2fsck` faults and a kernel misreads — so it is the
        // typed refusal every other unrepresentable input here gets.
        let time = Timestamp::from_secs(1_700_000_000);
        let src = TreeBuilder::new().file(
            b"/f".to_vec(),
            b"x".to_vec(),
            Metadata::new(0o100_644, time),
        );
        let err = build_model(src, config()).unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::ModeCarriesFileType {
                    mode: 0o100_644,
                    ..
                }
            ),
            "expected ModeCarriesFileType, got {err:?}"
        );
        // The root entry passes through its own arm of the build, and must be held to
        // the same rule.
        let src = TreeBuilder::new().directory(b"/".to_vec(), Metadata::new(0o040_755, time));
        let err = build_model(src, config()).unwrap_err();
        assert!(
            matches!(err, ModelError::ModeCarriesFileType { .. }),
            "expected ModeCarriesFileType for the root entry, got {err:?}"
        );
    }

    #[test]
    fn an_unrepresentable_entry_timestamp_is_rejected() {
        // A file mtime the on-disk format cannot hold is a typed error, not a silent
        // wrap to a different instant.
        let mut m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
        m.mtime = Timestamp::from_secs(crate::ondisk::TIME_SECS_MAX + 1);
        let src = TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), m);
        let err = build_model(src, config()).unwrap_err();
        assert!(
            matches!(err, ModelError::TimestampOutOfRange { secs, .. } if secs == crate::ondisk::TIME_SECS_MAX + 1),
            "expected TimestampOutOfRange, got {err:?}"
        );
    }

    #[test]
    fn a_birth_time_a_small_inode_has_no_field_for_is_refused() {
        let born = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000))
            .with_birth_time(Timestamp::from_secs(1_600_000_000));
        let file = || TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), born);
        let small = ModelConfig {
            inode_size: 128,
            ..config()
        };
        assert!(matches!(
            build_model(file(), small),
            Err(ModelError::BirthTimeNotHeld { path }) if path == b"/f"
        ));
        // The fixed time states every time of every inode, the creation time among them, so
        // nothing the source stated is lost by its having no field.
        let fixed = ModelConfig {
            fixed_time: Some(Timestamp::from_secs(1_500_000_000)),
            ..small
        };
        build_model(file(), fixed).expect("the fixed time over it");
        // A larger inode holds it, as the creation time.
        let m = build_model(file(), config()).expect("held");
        let crtime = m
            .inodes
            .values()
            .find(|i| matches!(i.content, Content::File(_)))
            .expect("the file")
            .crtime;
        assert_eq!(crtime, Timestamp::from_secs(1_600_000_000));
    }

    #[test]
    fn a_time_a_small_inode_holds_no_field_for_is_rejected() {
        // A 128-byte inode ends before each time's extra word: a second past 2038, or a
        // fraction of one, has nowhere to go and would be written as another instant.
        let small = ModelConfig {
            inode_size: 128,
            ..config()
        };
        let at = |mtime: Timestamp| {
            let m = Metadata::new(0o644, Timestamp::from_secs(1_700_000_000));
            let m = m.with_times(m.atime, m.ctime, mtime);
            build_model(
                TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), m),
                small,
            )
        };
        let past = Timestamp::from_secs(i64::from(i32::MAX) + 1);
        assert!(matches!(
            at(past),
            Err(ModelError::TimestampOutOfRange { secs, .. }) if secs == past.secs
        ));
        let fraction = Timestamp {
            secs: 1_700_000_000,
            nanos: 1,
        };
        assert!(matches!(
            at(fraction),
            Err(ModelError::FractionNotHeld {
                secs: 1_700_000_000,
                nanos: 1,
                ..
            })
        ));
        at(Timestamp::from_secs(i64::from(i32::MAX))).expect("the field's last second");
        // A larger inode holds both.
        let large = ModelConfig {
            inode_size: 256,
            ..config()
        };
        let m = Metadata::new(0o644, past).with_times(fraction, fraction, past);
        build_model(
            TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), m),
            large,
        )
        .expect("held");
        // The format's own instant reaches the root, and is held to the same rule.
        let cfg = ModelConfig {
            default_time: fraction,
            ..small
        };
        assert!(matches!(
            build_model(TreeBuilder::new(), cfg),
            Err(ModelError::FractionNotHeld { path, .. }) if path == b"/"
        ));
    }

    #[test]
    fn an_unrepresentable_default_time_is_rejected() {
        // The format-wide default time reaches the always-present directories, so an
        // unrepresentable one fails the build up front.
        let cfg = ModelConfig {
            default_time: Timestamp::from_secs(crate::ondisk::TIME_SECS_MIN - 1),
            ..config()
        };
        let err = build_model(TreeBuilder::new(), cfg).unwrap_err();
        assert!(matches!(err, ModelError::TimestampOutOfRange { .. }));
    }

    #[test]
    fn root_entries_begin_with_dot_and_dotdot() {
        let m = model(TreeBuilder::new());
        let Content::Directory(children) = &m.root().content else {
            panic!("root is a directory");
        };
        assert_eq!(children[0].name, b".");
        assert_eq!(children[0].inode, ROOT_INO);
        assert_eq!(children[1].name, b"..");
        assert_eq!(children[1].inode, ROOT_INO, "root's .. points at itself");
        assert_eq!(children[2].name, b"lost+found");
    }

    #[test]
    fn inode_numbers_are_deterministic_in_sorted_path_order() {
        // Added out of order; numbering follows sorted paths, not addition order.
        let m = model(
            TreeBuilder::new()
                .directory(b"/b".to_vec(), meta(0o755))
                .directory(b"/a".to_vec(), meta(0o755))
                .file(b"/a/z".to_vec(), b"z".to_vec(), meta(0o644))
                .file(b"/a/y".to_vec(), b"y".to_vec(), meta(0o644)),
        );
        // Sorted: /a (12), /a/y (13), /a/z (14), /b (15).
        assert_eq!(*m.inodes.keys().max().unwrap(), 15);
        let a = m.inodes.values().find(|i| i.number == 12).unwrap();
        assert!(a.is_dir());
    }

    #[test]
    fn subdirectories_raise_the_parent_link_count() {
        let m = model(
            TreeBuilder::new()
                .directory(b"/a".to_vec(), meta(0o755))
                .directory(b"/a/sub1".to_vec(), meta(0o755))
                .directory(b"/a/sub2".to_vec(), meta(0o755)),
        );
        let a = m.inodes.values().find(|i| matches!(&i.content, Content::Directory(c) if c.iter().any(|e| e.name == b"sub1"))).unwrap();
        // /a: 2 + two subdirectories = 4.
        assert_eq!(a.links_count, 4);
        // Root gained /a as a subdirectory: 2 + lost+found + a = 4.
        assert_eq!(m.root().links_count, 4);
    }

    #[test]
    fn hardlinks_coalesce_onto_one_inode() {
        let m = model(
            TreeBuilder::new()
                .file(b"/a".to_vec(), b"data".to_vec(), meta(0o644))
                .hardlink(b"/b".to_vec(), b"/a".to_vec(), meta(0o644)),
        );
        // Only one file inode exists; it has link count 2.
        let files: Vec<_> = m
            .inodes
            .values()
            .filter(|i| matches!(i.content, Content::File(_)))
            .collect();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].links_count, 2);
        // Both names point at the same inode.
        let Content::Directory(root) = &m.root().content else {
            unreachable!()
        };
        let a = root.iter().find(|e| e.name == b"a").unwrap().inode;
        let b = root.iter().find(|e| e.name == b"b").unwrap().inode;
        assert_eq!(a, b);
    }

    #[test]
    fn symlink_form_follows_target_length() {
        let short = vec![b'x'; 59];
        let long = vec![b'x'; 60];
        let m = model(
            TreeBuilder::new()
                .symlink(b"/short".to_vec(), short.clone(), meta(0o777))
                .symlink(b"/long".to_vec(), long.clone(), meta(0o777)),
        );
        let s = m
            .inodes
            .values()
            .find(|i| matches!(&i.content, Content::FastSymlink(t) if *t == short));
        let l = m
            .inodes
            .values()
            .find(|i| matches!(&i.content, Content::SlowSymlink(t) if *t == long));
        assert!(s.is_some(), "59-byte target is a fast symlink");
        assert!(l.is_some(), "60-byte target is a slow symlink");
        assert_eq!(s.unwrap().mode, 0o120777);
    }

    #[test]
    fn a_symlink_target_with_an_embedded_nul_is_rejected() {
        // The kernel reads a symlink target as a C string and stops at the first NUL, so
        // an interior NUL would silently truncate the target on read. It is a typed error
        // at model time, the same guard a directory-entry name gets.
        let err = build_model(
            TreeBuilder::new().symlink(b"/link".to_vec(), b"a\0b".to_vec(), meta(0o777)),
            config(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ModelError::SymlinkTargetHasNul { .. }),
            "an embedded NUL must be a typed error, got {err:?}"
        );
    }

    #[test]
    fn a_directory_past_the_link_limit_requires_dir_nlink() {
        // A directory's link count is 2 (`.` and its name in the parent) plus one per
        // subdirectory (its `..`). 64_999 subdirectories reach 65_001, one past
        // MAX_LINKS, where ext4 stores the `dir_nlink` sentinel `1` — but that sentinel
        // means nothing without the feature, and the kernel could not have created this
        // many subdirectories without it either.
        let build = || {
            let mut b = TreeBuilder::new().directory(b"/d".to_vec(), meta(0o755));
            for i in 0..64_999u32 {
                b = b.directory(format!("/d/{i:05}").into_bytes(), meta(0o755));
            }
            b
        };

        // Without dir_nlink the over-limit directory is refused rather than given a
        // sentinel `e2fsck` would flag as inconsistent.
        let cfg_off = ModelConfig {
            dir_nlink: false,
            ..config()
        };
        let err = build_model(build(), cfg_off).unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::DirectoryLinkCountOverflow { subdirs, limit, .. }
                    if subdirs == 64_999 && limit == 64_998
            ),
            "without dir_nlink the overflow must be a typed error, got {err:?}"
        );

        // With dir_nlink it stores the sentinel `1`, as the kernel does.
        let m = build_model(build(), config()).expect("dir_nlink permits the overflow");
        let d = m
            .inodes
            .values()
            .find(|i| matches!(&i.content, Content::Directory(e) if e.len() > 65_000))
            .expect("the large directory is present");
        assert_eq!(d.links_count, 1, "the dir_nlink sentinel");
    }

    #[test]
    fn ownership_and_mode_are_preserved() {
        let m = model(TreeBuilder::new().file(
            b"/f".to_vec(),
            b"x".to_vec(),
            meta(0o4755).owned_by(1000, 2000),
        ));
        let f = m
            .inodes
            .values()
            .find(|i| matches!(i.content, Content::File(_)))
            .unwrap();
        assert_eq!(f.mode, 0o104755, "setuid bit and perms preserved");
        assert_eq!(f.uid, 1000);
        assert_eq!(f.gid, 2000);
    }

    #[test]
    fn missing_parent_is_rejected() {
        let err = build_model(
            TreeBuilder::new().file(b"/nodir/f".to_vec(), b"x".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::ParentMissing { .. }));
    }

    #[test]
    fn parent_that_is_a_file_is_rejected() {
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"x".to_vec(), meta(0o644))
                .file(b"/f/child".to_vec(), b"y".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::ParentNotDir { .. }));
    }

    #[test]
    fn a_source_describes_lost_and_found_and_fills_it() {
        // Stated, it is inode 11 with the source's metadata; unstated, inode 11 as the format
        // makes it. What is under it goes into it either way, a second name among the rest, and
        // it takes no inode of its own from the source's.
        let filled = |source: TreeBuilder| {
            source
                .file(b"/lost+found/#14".to_vec(), b"1".to_vec(), meta(0o644))
                .directory(b"/lost+found/#15".to_vec(), meta(0o755))
                .hardlink(b"/z".to_vec(), b"/lost+found/#14".to_vec(), meta(0o644))
        };
        let stated = TreeBuilder::new()
            .directory(b"/lost+found".to_vec(), meta(0o711).owned_by(5, 6))
            .xattr(b"user.note".to_vec(), b"kept".to_vec());
        for (source, mode, owner, xattrs) in [
            (filled(stated), 0o040711, (5, 6), 1),
            (filled(TreeBuilder::new()), 0o040700, (0, 0), 0),
        ] {
            let m = build_model(source, config()).expect("a source holding a lost+found");
            let lf = &m.inodes[&LOST_FOUND_INO];
            assert_eq!((lf.mode, (lf.uid, lf.gid)), (mode, owner));
            assert_eq!(lf.xattrs.len(), xattrs);
            assert_eq!(
                lf.links_count, 3,
                "its own, its name, and one subdirectory's"
            );
            let Content::Directory(children) = &lf.content else {
                panic!("a directory");
            };
            let names: Vec<&[u8]> = children.iter().map(|c| c.name.as_slice()).collect();
            assert_eq!(names, [&b"."[..], b"..", b"#14", b"#15"]);
            assert_eq!(children[1].inode, ROOT_INO);
            let Content::Directory(root) = &m.inodes[&ROOT_INO].content else {
                panic!("a directory");
            };
            let named = root.iter().filter(|c| c.name == b"lost+found").count();
            assert_eq!(named, 1, "it is in the root once");
            assert_eq!(m.first_free_inode, config().first_user_inode + 2);
        }
    }

    #[test]
    fn reserved_and_duplicate_and_dotdot_paths_are_rejected() {
        assert!(matches!(
            build_model(
                TreeBuilder::new().file(b"/lost+found".to_vec(), b"1".to_vec(), meta(0o600)),
                config()
            ),
            Err(ModelError::ReservedPath { .. })
        ));
        // A hard link's name is a name the source supplies like any other.
        assert!(matches!(
            build_model(
                TreeBuilder::new()
                    .file(b"/a".to_vec(), b"1".to_vec(), meta(0o644))
                    .hardlink(b"/lost+found".to_vec(), b"/a".to_vec(), meta(0o644)),
                config()
            ),
            Err(ModelError::ReservedPath { .. })
        ));
        // A directory there is the filesystem's own, described once.
        assert!(matches!(
            build_model(
                TreeBuilder::new()
                    .directory(b"/lost+found".to_vec(), meta(0o700))
                    .directory(b"lost+found/".to_vec(), meta(0o755)),
                config()
            ),
            Err(ModelError::Duplicate { .. })
        ));
        assert!(matches!(
            build_model(
                TreeBuilder::new()
                    .file(b"/a".to_vec(), b"1".to_vec(), meta(0o644))
                    .file(b"/a".to_vec(), b"2".to_vec(), meta(0o644)),
                config()
            ),
            Err(ModelError::Duplicate { .. })
        ));
        assert!(matches!(
            build_model(
                TreeBuilder::new().file(b"/a/../b".to_vec(), b"x".to_vec(), meta(0o644)),
                config()
            ),
            Err(ModelError::InvalidComponent { .. })
        ));
    }

    #[test]
    fn hardlink_to_a_directory_is_rejected() {
        let err = build_model(
            TreeBuilder::new()
                .directory(b"/d".to_vec(), meta(0o755))
                .hardlink(b"/l".to_vec(), b"/d".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::HardlinkTargetIsDirectory { .. }));
    }

    #[test]
    fn hardlink_resolves_regardless_of_order() {
        // The link sorts before its target; the two-pass build still resolves it.
        let m = model(
            TreeBuilder::new()
                .hardlink(b"/aaa".to_vec(), b"/zzz".to_vec(), meta(0o644))
                .file(b"/zzz".to_vec(), b"data".to_vec(), meta(0o644)),
        );
        let files: Vec<_> = m
            .inodes
            .values()
            .filter(|i| matches!(i.content, Content::File(_)))
            .collect();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].links_count, 2);
    }

    #[test]
    fn a_hardlink_names_any_kind_but_a_directory() {
        // Every file type but a directory may carry a second name, and the directory
        // entry records the type of the inode it points at, not a regular file.
        let m = model(
            TreeBuilder::new()
                .symlink(b"/sym".to_vec(), b"/target".to_vec(), meta(0o777))
                .hardlink(b"/sym-link".to_vec(), b"/sym".to_vec(), meta(0o777))
                .char_device(b"/null".to_vec(), 1, 3, meta(0o666))
                .hardlink(b"/null-link".to_vec(), b"/null".to_vec(), meta(0o666))
                .fifo(b"/pipe".to_vec(), meta(0o644))
                .hardlink(b"/pipe-link".to_vec(), b"/pipe".to_vec(), meta(0o644)),
        );
        let Content::Directory(root) = &m.root().content else {
            unreachable!()
        };
        let child = |name: &[u8]| root.iter().find(|e| e.name == name).expect("entry");
        for (link, target, file_type) in [
            (&b"/sym-link"[..], &b"/sym"[..], FileType::Symlink),
            (b"/null-link", b"/null", FileType::CharDev),
            (b"/pipe-link", b"/pipe", FileType::Fifo),
        ] {
            let link = child(&link[1..]);
            let target = child(&target[1..]);
            assert_eq!(link.inode, target.inode, "the link shares the inode");
            assert_eq!(link.file_type, file_type);
            assert_eq!(m.inodes[&link.inode].links_count, 2);
        }
    }

    #[test]
    fn a_hardlink_to_a_hardlink_resolves_to_the_inode_beneath_both() {
        // The chain runs backwards through the sort order — /a targets /b, which targets
        // /c — so resolving one link at a time in name order would leave /a unresolved.
        let m = model(
            TreeBuilder::new()
                .hardlink(b"/a".to_vec(), b"/b".to_vec(), meta(0o644))
                .hardlink(b"/b".to_vec(), b"/c".to_vec(), meta(0o644))
                .file(b"/c".to_vec(), b"data".to_vec(), meta(0o644)),
        );
        let files: Vec<_> = m
            .inodes
            .values()
            .filter(|i| matches!(i.content, Content::File(_)))
            .collect();
        assert_eq!(files.len(), 1, "all three names share one inode");
        assert_eq!(files[0].links_count, 3);
    }

    #[test]
    fn a_cycle_of_hardlinks_is_rejected() {
        // Two links naming each other reach no inode; the walk must report the cycle
        // rather than loop.
        let err = build_model(
            TreeBuilder::new()
                .hardlink(b"/a".to_vec(), b"/b".to_vec(), meta(0o644))
                .hardlink(b"/b".to_vec(), b"/a".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ModelError::HardlinkCycle { .. }),
            "expected HardlinkCycle, got {err:?}"
        );
    }

    #[test]
    fn an_empty_nul_or_duplicate_xattr_name_is_rejected() {
        // An empty name serializes to the end-of-list terminator and would hide every
        // attribute after it; a bare namespace prefix has no name past it; a NUL is a
        // false C-string end. Each is refused rather than written into a set that
        // silently drops attributes.
        for (name, reason) in [
            (&b""[..], "empty"),
            (b"user.", "empty"),
            (b"user.a\0b", "embedded NUL"),
        ] {
            let err = build_model(
                TreeBuilder::new()
                    .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                    .xattr(name.to_vec(), b"v".to_vec()),
                config(),
            )
            .unwrap_err();
            assert!(
                matches!(&err, ModelError::InvalidXattrName { reason: r, .. } if *r == reason),
                "name {:?} should be rejected as {reason}, got {err:?}",
                String::from_utf8_lossy(name)
            );
        }

        // A name written twice is a state the kernel cannot produce; the second occurrence
        // is the offending one.
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"user.a".to_vec(), b"1".to_vec())
                .xattr(b"user.a".to_vec(), b"2".to_vec()),
            config(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::InvalidXattrName {
                    reason: "duplicate",
                    ..
                }
            ),
            "a duplicate xattr name should be rejected, got {err:?}"
        );
    }

    #[test]
    fn a_link_members_lost_attribute_is_recorded_under_the_name_that_stated_it() {
        // `/f` states what the filesystem holds and its second name states one thing more, so
        // the member is the only place the loss shows. One that repeats what its file lost
        // repeats it, and the file's entry is where it is recorded.
        let foreign = || (b"com.apple.quarantine".to_vec(), b"0081;x".to_vec());
        let kept = || (b"user.kept".to_vec(), b"1".to_vec());
        let build = |on_the_file: bool| {
            let mut src = TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(kept().0, kept().1);
            if on_the_file {
                src = src.xattr(foreign().0, foreign().1);
            }
            let src = src
                .hardlink(b"/g".to_vec(), b"/f".to_vec(), meta(0o644))
                .xattr(kept().0, kept().1)
                .xattr(foreign().0, foreign().1);
            let mut accepting = config();
            accepting.accepted_loss = AcceptedLoss::NONE.and(Property::ExtendedAttributes);
            let model = build_model(src, accepting).expect("the loss is accepted");
            let (dropped, what) = (Direction::Dropped, Property::ExtendedAttributes);
            assert_eq!(model.fidelity.count(dropped, what), 1);
            let records = model.fidelity.records();
            records.iter().map(|r| r.path.clone()).collect::<Vec<_>>()
        };
        assert_eq!(build(false), [b"/g"]);
        assert_eq!(build(true), [b"/f"]);
    }

    #[test]
    fn each_property_an_inode_has_no_field_for_is_refused_or_lost_by_name() {
        // Four things a source states and an ext filesystem may have nowhere to put. Each is
        // refused, under every acceptance but its own, and dropped and recorded under that.
        let time = Timestamp::from_secs(1_700_000_000);
        let fine = Timestamp {
            nanos: 500_000_000,
            ..time
        };
        let file = |m: Metadata| {
            SourceEntry::new(b"/f".to_vec(), EntryKind::File(b"x".to_vec().into()), m)
        };
        let m = Metadata::new(0o644, time);
        let small = ModelConfig {
            inode_size: 128,
            ..config()
        };
        let mut bare = config();
        bare.ext_attr = false;
        let note = |name: &[u8]| {
            vec![Xattr {
                name: name.to_vec(),
                value: b"1".to_vec(),
            }]
        };
        let cases: [(&str, ModelConfig, SourceEntry, Property); 5] = [
            (
                "BSD flags",
                config(),
                file(m).with_darwin(Darwin::new(0x8000)),
                Property::BsdFlags,
            ),
            (
                "whole seconds",
                small,
                file(Metadata::new(0o644, fine)),
                Property::TimePrecision,
            ),
            (
                "birth time",
                small,
                file(m.with_birth_time(time)),
                Property::BirthTime,
            ),
            (
                "ext_attr",
                bare,
                file(m).with_xattrs(note(b"user.note")),
                Property::ExtendedAttributes,
            ),
            (
                "inline content",
                config(),
                file(m).with_xattrs(note(b"system.data")),
                Property::ExtendedAttributes,
            ),
        ];
        for (says, config, entry, property) in cases {
            for accepted in [AcceptedLoss::NONE, AcceptedLoss::ALL.without(property)] {
                let mut refusing = config;
                refusing.accepted_loss = accepted;
                let err = build_model(vec![entry.clone()], refusing).expect_err(says);
                assert!(err.to_string().contains(says), "{says}: {err}");
            }
            let mut accepting = config;
            accepting.accepted_loss = AcceptedLoss::NONE.and(property);
            let model = build_model(vec![entry], accepting).expect(says);
            assert_eq!(
                model.fidelity.count(Direction::Dropped, property),
                1,
                "{says}"
            );
            let inode = &model.inodes[&FIRST_USER_INO];
            assert!(inode.xattrs.is_empty(), "{says}");
            assert_eq!(inode.mtime, time, "{says}: cut to its second");
        }
        // Accepting the loss of a fraction is not accepting a second the inode cannot hold.
        let mut accepting = ModelConfig {
            inode_size: 128,
            ..config()
        };
        accepting.accepted_loss = AcceptedLoss::ALL;
        let late = Timestamp {
            secs: 1 << 40,
            nanos: 1,
        };
        assert!(matches!(
            build_model(vec![file(Metadata::new(0o644, late))], accepting),
            Err(ModelError::TimestampOutOfRange { .. })
        ));
    }

    #[test]
    fn an_attribute_name_outside_the_indexed_namespaces_is_refused_or_dropped_by_name() {
        // The format stores a namespace as an index, and these names have none: stored
        // whole under index 0 they are what the pinned e2fsck faults an attribute block
        // for. Every other name of the set is one the format holds.
        let src = || {
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"user.kept".to_vec(), b"1".to_vec())
                .xattr(b"com.apple.quarantine".to_vec(), b"0081;x".to_vec())
                .xattr(b"nodot".to_vec(), b"2".to_vec())
                // A second name repeating the inode's whole set, as some archives state it.
                .hardlink(b"/g".to_vec(), b"/f".to_vec(), meta(0o644))
                .xattr(b"user.kept".to_vec(), b"1".to_vec())
                .xattr(b"com.apple.quarantine".to_vec(), b"0081;x".to_vec())
                .xattr(b"nodot".to_vec(), b"2".to_vec())
                .file(b"/h".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"security.selinux".to_vec(), b"ctx".to_vec())
        };

        let err = build_model(src(), config()).unwrap_err();
        assert!(
            matches!(
                &err,
                ModelError::XattrNamespaceNotHeld { path, name }
                    if path == b"/f" && name == b"com.apple.quarantine"
            ),
            "the first such name is refused with its entry, got {err:?}"
        );

        // Accepting the loss of another property changes nothing.
        let mut other = config();
        other.accepted_loss = AcceptedLoss::ALL.without(Property::ExtendedAttributes);
        assert!(matches!(
            build_model(src(), other).unwrap_err(),
            ModelError::XattrNamespaceNotHeld { .. }
        ));

        let mut accepting = config();
        accepting.accepted_loss = AcceptedLoss::NONE.and(Property::ExtendedAttributes);
        let m = build_model(src(), accepting).unwrap();
        let named = |path: &[u8]| -> Vec<Vec<u8>> {
            let name = &path[1..];
            let Content::Directory(children) = &m.root().content else {
                panic!("the root is a directory");
            };
            let child = children
                .iter()
                .find(|c| c.name == name)
                .expect("the entry is in the root");
            m.inodes[&child.inode]
                .xattrs
                .iter()
                .map(|x| x.name.clone())
                .collect()
        };
        assert_eq!(named(b"/f"), vec![b"user.kept".to_vec()]);
        assert_eq!(named(b"/h"), vec![b"security.selinux".to_vec()]);
        // One record for the entry that lost attributes, however many it lost, and none
        // for the entry that kept all of its own.
        assert_eq!(
            m.fidelity
                .count(Direction::Dropped, Property::ExtendedAttributes),
            1
        );
        assert_eq!(m.fidelity.records().len(), 1);
        assert_eq!(m.fidelity.records()[0].path, b"/f");

        // A source holding none of them loses nothing, accepted or not.
        let plain = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"trusted.t".to_vec(), b"1".to_vec())
                .xattr(b"system.other".to_vec(), b"2".to_vec()),
            accepting,
        )
        .unwrap();
        assert!(plain.fidelity.is_faithful());
    }

    #[test]
    fn a_xattr_set_larger_than_one_block_is_accepted_when_it_splits() {
        // At a 4096-byte block, `user.huge` alone needs the whole block (32-byte
        // header + 20-byte entry + 4040-byte value + 4-byte terminator = 4096), and
        // `user.tiny` fits the 256-byte inode's 88 free inline bytes. Together they
        // exceed one block, and only the split makes the set representable — the
        // same storage a kernel-written inode holds it in.
        let m = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"user.huge".to_vec(), vec![0xAA; 4040])
                .xattr(b"user.tiny".to_vec(), vec![0xBB; 60]),
            config(),
        )
        .expect("a set that fits split across the inode and one block");
        let f = m
            .inodes
            .values()
            .find(|i| matches!(i.content, Content::File(_)))
            .unwrap();
        assert_eq!(f.xattrs.len(), 2, "both attributes reach the inode");
    }

    #[test]
    fn a_xattr_spill_no_block_holds_is_rejected() {
        // One more word in the huge value pushes the spilled side past the block:
        // 32 + 20 + align4(4041) + 4 = 4100. The inline attribute is not part of
        // that count — the error names only what the block must hold.
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"user.huge".to_vec(), vec![0xAA; 4041])
                .xattr(b"user.tiny".to_vec(), vec![0xBB; 60]),
            config(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ModelError::XattrsTooLarge { needed: 4100, .. }),
            "the spill alone overflows a block, got {err:?}"
        );
    }

    #[test]
    fn attributes_on_a_profile_without_ext_attr_are_refused() {
        // `ext_attr` is the feature that says a filesystem holds attributes at all. A
        // source carrying one on a profile without it is a conflict between the input and
        // the words the image would advertise: writing the attribute anyway leaves an
        // inode pointing at a block the feature word denies (which `e2fsck` faults), and
        // dropping it silently loses what the source supplied. The conflict is named.
        let cfg = ModelConfig {
            ext_attr: false,
            ..config()
        };
        let src = || {
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"user.a".to_vec(), b"1".to_vec())
        };
        let err = build_model(src(), cfg).unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::XattrsWithoutFeature { ref path } if path == b"/f"
            ),
            "expected XattrsWithoutFeature naming the entry, got {err:?}"
        );

        // With the feature the same source builds, and a profile without it accepts every
        // entry that carries no attribute.
        build_model(src(), config()).expect("ext_attr holds the same set");
        build_model(
            TreeBuilder::new().file(b"/f".to_vec(), b"data".to_vec(), meta(0o644)),
            cfg,
        )
        .expect("an entry with no attributes needs no feature");
    }

    #[test]
    fn a_regular_file_past_the_large_file_bound_requires_the_feature() {
        // The rule is checked against a size rather than against bytes, so it is exercised
        // here without materializing two gigabytes. The bound is the documentation's
        // RO_COMPAT_LARGE_FILE, and inclusive: without the feature the pinned `e2fsck`
        // accepts a regular file of 2^31 - 1 bytes and faults one of 2^31 (observed).
        let with = config();
        let without = ModelConfig {
            large_file: false,
            ..config()
        };
        let at = LARGE_FILE_MIN_SIZE;

        assert!(validate_file_size(b"/f", at - 1, &without).is_ok());
        let err = validate_file_size(b"/f", at, &without).unwrap_err();
        assert!(
            matches!(
                err,
                ModelError::FileTooLargeWithoutFeature { size, limit, ref path }
                    if size == LARGE_FILE_MIN_SIZE && limit == LARGE_FILE_MIN_SIZE && path == b"/f"
            ),
            "expected FileTooLargeWithoutFeature naming the file, got {err:?}"
        );
        // The feature is what lifts the bound.
        assert!(validate_file_size(b"/f", at, &with).is_ok());
    }

    #[test]
    fn an_acl_xattr_name_with_an_empty_stored_name_is_accepted() {
        // `system.posix_acl_access` is a whole-name index: its stored name is empty by
        // design and must not be taken for an empty attribute name.
        build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(b"system.posix_acl_access".to_vec(), named_acl()),
            config(),
        )
        .expect("a whole-name ACL attribute is a valid, non-empty name");
    }

    #[test]
    fn an_acl_attribute_is_narrowed_to_the_form_ext_stores() {
        // The value a source states is the boundary form; what the inode carries is this
        // format's packing of it. Storing the stated bytes would be an attribute the kernel
        // reads as an ACL and cannot parse.
        let m = model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(Acl::ACCESS_NAME.to_vec(), named_acl()),
        );
        let inode = m
            .inodes
            .values()
            .find(|i| i.xattrs.iter().any(|x| x.name == Acl::ACCESS_NAME))
            .expect("the file carries the ACL");
        let stored = &inode.xattrs[0];
        let stated = Acl::decode(&named_acl())
            .expect("the stated ACL")
            .expect("a list");
        assert_eq!(stored.value, crate::ondisk::encode_acl(&stated));
        assert!(
            stored.value.len() < named_acl().len(),
            "the stored form is the narrower one"
        );
        // The mode's group bits are the mask's, as `setxattr` leaves them.
        assert_eq!(inode.mode, 0o100664);
    }

    #[test]
    fn a_minimal_access_list_is_the_mode_and_is_not_stored() {
        // `setxattr` stores nothing for a minimal list and gives the file its bits
        // (observed), so the image carries what a running system would.
        let m = model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o4600))
                .xattr(Acl::ACCESS_NAME.to_vec(), minimal_acl()),
        );
        let file = m
            .inodes
            .values()
            .find(|i| i.mode & 0o170000 == 0o100000)
            .expect("the file");
        assert_eq!(file.mode, 0o104644, "the list's bits, set-user-ID kept");
        assert!(file.xattrs.is_empty(), "{:?}", file.xattrs);
    }

    #[test]
    fn a_default_list_on_a_file_is_refused() {
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(Acl::DEFAULT_NAME.to_vec(), minimal_acl()),
            config(),
        )
        .expect_err("only a directory carries a default list");
        assert!(
            matches!(
                err,
                ModelError::Acl {
                    source: crate::acl::AclError::DefaultOnNonDirectory,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn an_acl_attribute_already_in_the_stored_form_is_refused_rather_than_narrowed_twice() {
        // The two forms are told apart by their version header, so the narrowing is not
        // idempotent and must not pretend to be: a value that is already what the inode
        // carries is a caller stating the wrong form, and narrowing it again would pack a
        // header and entries that were never a boundary ACL. It is the one confusion
        // available between the two, so it is refused by name rather than misread.
        let compact =
            crate::ondisk::encode_acl(&Acl::decode(&named_acl()).expect("an ACL").expect("a list"));
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(Acl::ACCESS_NAME.to_vec(), compact),
            config(),
        )
        .expect_err("the stored form is not a value a source may state");
        assert!(matches!(err, ModelError::Acl { .. }), "{err:?}");
    }

    #[test]
    fn an_acl_attribute_that_is_not_an_acl_is_refused() {
        // Written through as opaque bytes this would be an attribute the kernel reads as an
        // ACL and cannot parse, which is access nobody described.
        let err = build_model(
            TreeBuilder::new()
                .file(b"/f".to_vec(), b"data".to_vec(), meta(0o644))
                .xattr(Acl::ACCESS_NAME.to_vec(), b"not an ACL".to_vec()),
            config(),
        )
        .expect_err("a value that is not an ACL is refused");
        assert!(matches!(err, ModelError::Acl { .. }), "{err:?}");
    }

    #[test]
    fn a_root_entry_supplies_the_root_directorys_metadata() {
        // The root already exists, so an entry naming it describes inode 2 rather than
        // adding one: its mode, ownership, and extended attributes are the root's, and
        // the inode numbering is untouched.
        let m = model(
            TreeBuilder::new()
                .root(meta(0o700).owned_by(1000, 2000))
                .xattr(b"user.label".to_vec(), b"rootfs".to_vec())
                .file(b"/f".to_vec(), b"x".to_vec(), meta(0o644)),
        );
        let root = m.root();
        assert_eq!(root.mode, 0o040700);
        assert_eq!((root.uid, root.gid), (1000, 2000));
        assert_eq!(root.xattrs[0].name, b"user.label");
        assert_eq!(root.links_count, 3, "., lost+found's .., and its own");
        assert_eq!(
            m.first_free_inode, 13,
            "the root entry consumed no inode number"
        );
    }

    #[test]
    fn entries_begin_at_the_configured_first_user_inode() {
        // A feature that claims an inode at format time — the orphan file takes 12 —
        // moves the entries up, and the used count still spans every inode below them.
        let cfg = ModelConfig {
            first_user_inode: FIRST_USER_INO + 1,
            ..config()
        };
        let src = TreeBuilder::new().file(b"/f".to_vec(), b"x".to_vec(), meta(0o644));
        let m = build_model(src, cfg).expect("model");
        let f = m
            .inodes
            .values()
            .find(|i| matches!(i.content, Content::File(_)))
            .unwrap();
        assert_eq!(f.number, 13, "the entry sits above the claimed inode");
        assert_eq!(m.first_free_inode, 14);
        assert_eq!(
            m.used_inode_count(),
            13,
            "the claimed inode is counted as in use, though the model never holds it"
        );
    }

    #[test]
    fn a_first_user_inode_inside_the_reserved_range_is_rejected() {
        let cfg = ModelConfig {
            first_user_inode: LOST_FOUND_INO,
            ..config()
        };
        let err = build_model(TreeBuilder::new(), cfg).unwrap_err();
        assert!(matches!(
            err,
            ModelError::FirstUserInodeReserved { given, floor }
                if given == LOST_FOUND_INO && floor == FIRST_USER_INO
        ));
    }

    #[test]
    fn a_root_entry_that_is_not_a_directory_is_rejected() {
        let err = build_model(
            TreeBuilder::new().file(b"/".to_vec(), b"x".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::RootNotDirectory { .. }));
    }

    #[test]
    fn a_second_root_entry_is_a_duplicate() {
        // `.` and `/` name the same directory, so the second is a duplicate — the same
        // rule every other path follows.
        let err = build_model(
            TreeBuilder::new()
                .root(meta(0o755))
                .directory(b".".to_vec(), meta(0o700)),
            config(),
        )
        .unwrap_err();
        assert!(matches!(err, ModelError::Duplicate { .. }));
    }

    #[test]
    fn an_error_message_names_the_path_as_text() {
        // A path is a byte string, and the message must read as one: the point of naming
        // the offending path is that the caller can find it.
        let err = build_model(
            TreeBuilder::new().file(b"/etc/hostname".to_vec(), b"x".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "path /etc/hostname has no parent directory"
        );

        // A path that is not UTF-8 still names itself, each byte that is not text as its
        // escape, rather than the whole path withheld.
        let err = build_model(
            TreeBuilder::new().file(b"/\xff\xfe/x".to_vec(), b"x".to_vec(), meta(0o644)),
            config(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "path /\\xff\\xfe/x has no parent directory"
        );
    }
}
