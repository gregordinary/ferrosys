//! Writing a filesystem's contents back out as a directory tree: the [`DirectorySink`].
//!
//! This is [`DirectorySource`](crate::host::DirectorySource) in the other direction, and the
//! two are a pair — what this writes, that reads, and a tree that makes the round trip
//! describes the same filesystem at both ends.
//!
//! # The image is untrusted
//!
//! A filesystem being read back was written by someone else, and every name in it is an
//! input. Nothing this module writes is reached by resolving a path through the destination
//! tree: each directory is created and then *opened*, and every file, link, and node beneath
//! it is created through that open handle by its single-component name, checked to be one a
//! directory can hold. A name that is not — one holding a separator, a `..`, or a NUL — is
//! refused rather than resolved. So an entry cannot name a place outside the destination.
//!
//! What is made is then changed through a handle to it. A file and a directory are opened as
//! they are made. A symbolic link, a device node, a FIFO and a socket cannot be, so each is
//! held by an `O_PATH` handle taken without following a link, and checked to be the kind of
//! node that was made, with the one name it was made under. Its owner, mode, attributes and
//! times are set through that handle, so a name another process swaps in afterwards is not
//! what changes, and a name already swapped is [`HostError::Replaced`].
//!
//! Two calls reach such a node through `/proc/self/fd/<n>`, where `<n>` is the handle: setting
//! the mode of a special node, and setting an extended attribute on it or on a symbolic link.
//! Before Linux 5.8 a third does, setting the times of either. The kernel resolves that name to
//! the node the handle refers to and to nothing else. They are the module's one dependency on
//! `/proc` being mounted, and where it is absent they fail as an ordinary I/O error against the
//! entry, naming `ENOENT`. Every other operation goes through a handle and needs nothing
//! mounted.
//!
//! The destination itself is closed to every other user while it is written, as each directory
//! beneath it is until its children are in place: its mode keeps its owner's permissions alone
//! and takes the image's once the walk is done. A run that fails leaves it closed. A
//! destination whose mode this process may not set, or that holds no mode of its own, is
//! written as it stands. That leaves two to keep out of it, which no mode does: a process
//! running as the same user, and where the extraction runs as root, the directory's owner. Both
//! can put a tree of their own where this one is written, so a destination is a directory only
//! the extraction's user controls.
//!
//! Symbolic links are a separate matter, and they are written exactly as the image records
//! them: a link pointing at `/etc/passwd` or at `../../..` is that link, and reproducing it
//! is what an extraction is for. It is safe because nothing here ever follows one — every
//! handle is opened `O_NOFOLLOW` and every attribute is set on the link itself.
//!
//! # What a process may not do
//!
//! Four parts of a tree take privileges: a device node needs `CAP_MKNOD`, setting a file's
//! recorded owner needs `CAP_CHOWN` (and, in a user namespace, an id the namespace maps), an
//! extended attribute in the `security` or `trusted` namespace is the host's to write rather
//! than an ordinary process's, and in a user namespace a POSIX ACL naming a user or a group,
//! or a file capability naming the root it is held to, needs the namespace to map that id
//! as an owner does. By default a host that refuses any of them is an error
//! naming the entry, so an extraction that cannot reproduce the tree says so instead of
//! quietly producing a different one.
//! [`skip_privileged`](DirectorySink::skip_privileged) is the opt-in for an unprivileged
//! extraction that wants what it can have: what was left out comes back in the
//! [`ExtractReport`], never in silence.
//!
//! The reserved attributes are not an edge case. A Debian root filesystem carries
//! `security.capability` on the binaries that hold one, and a tree built under SELinux carries
//! `security.selinux` on nearly every inode, so an unprivileged extraction of a real root
//! filesystem meets this before it meets anything else.
//!
//! # What a destination cannot hold
//!
//! Some of what an image records has no place on the destination whatever privilege the
//! process has. A name can be longer than the destination takes: a format storing up to 255
//! UTF-16 units holds names of as many as 765 bytes of UTF-8, and a Linux filesystem takes 255
//! bytes. An extended attribute can be one the destination will not hold: a name in no
//! namespace this host knows, which is how another operating system names its attributes; any
//! attribute, on a destination that holds none; a `user` attribute on a symbolic link or a
//! device node; and a value larger than the destination holds — past the kernel's 64 KiB for
//! one value, or past the room the destination keeps for a node's attributes. And a device
//! node can record a number wider than this host's: the node is read back once made, and one
//! the host made as another device is taken out again rather than left naming it. Each limit
//! is the destination's own, and the refusal is the one the destination gave. A Darwin
//! filesystem's BSD flags, `UF_HIDDEN` and the rest, no destination holds. By default each is
//! an error naming the entry.
//! [`skip_unsupported`](DirectorySink::skip_unsupported) is the opt-in that writes the rest:
//! an entry whose name is refused is left out, a directory with everything under it, and what
//! was left out comes back in the [`ExtractReport`].
//!
//! # What no extraction can carry
//!
//! An inode's change time is the kernel's to set, so a tree written here carries the time it
//! was written rather than the one recorded. Access and modification times are set exactly,
//! to the nanosecond, and read back: a destination keeps a time to a range and a fraction of
//! its own, and one it holds as another time is an error naming the entry, or under
//! [`skip_unsupported`](DirectorySink::skip_unsupported) is kept as the destination holds it
//! and named in the [`ExtractReport`]. An ext filesystem's `/lost+found` is not written where
//! it is an empty directory, since every ext filesystem makes one for itself. One that holds
//! anything is written with what it holds, and so is a directory of that name on any other
//! family.
//!
//! # Memory
//!
//! A file's bytes are streamed from the filesystem into the destination a window at a time,
//! so extracting a tree far larger than memory costs the working set of one read. What
//! accumulates over the walk is one open handle per directory on the current path — depth,
//! not size — one path per inode that has more than one name, and one held handle for each
//! directory the image records without owner-search permission, whose own metadata is applied
//! after the walk rather than as the walk leaves it. Those handles are files this process
//! has open, so a tree's depth is held to how many it may have open at once, its
//! `RLIMIT_NOFILE`: one nested deeper than that limit allows is the host's `EMFILE`, an I/O
//! error naming the directory it was met at.

use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, Timespec, Timestamps, Uid};

use crate::bad_ranges::RangesMet;
use crate::fidelity::{Direction, FidelityReport, Property, Synthesis};
use crate::host::{Attrs, HostError, fd_path, io_at, list_xattrs};
use crate::path::{canonical_parts, is_hostile_component};
use crate::source::Metadata;
use crate::time::Timestamp;
use crate::tree::{
    Attributes, BODY_WINDOW, Budget, FirstNames, FsTree, NodeKind, Part, TreeEntry, TreeError,
    attribute_bytes, flags_not_carried, read_part, walk_contents,
};
use crate::xattr::Xattr;

/// What [`HostError::NameTooLong`] names as refused, for every entry but a symbolic link.
const NAME: &str = "a name this long";

/// The same for a symbolic link, whose target the destination holds to a limit of its own.
const NAME_OR_TARGET: &str = "a name or a link target this long";

/// The mode a directory is created with, before its children are written.
///
/// A directory whose recorded mode denies its owner write or search permission still has to
/// receive its contents, so it is made writable and made itself once its children are in
/// place. Nothing else may enter it in between: the mode is narrower than most trees record,
/// not wider.
const BUILDING: Mode = Mode::from_bits_retain(0o700);

/// The mode a file, a device node, a FIFO or a socket is created with, before its owner is set.
///
/// The mode the image records is for the owner it records. Until that owner is set, and where
/// a failure in between leaves the node as it was made, it is this process's, and only this
/// process's, to use.
const BUILDING_NODE: Mode = Mode::from_bits_retain(0o600);

/// What an extraction wrote, and what it left out.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ExtractReport {
    /// Names written into the destination, not counting the destination directory itself.
    pub written: u64,
    /// The paths not written because the host refused to create them, in the image's own
    /// spelling: a node this process may not make, under
    /// [`skip_privileged`](DirectorySink::skip_privileged), and a name longer than the
    /// destination takes or a device number wider than this host's, under
    /// [`skip_unsupported`](DirectorySink::skip_unsupported).
    /// Without the matching opt-in, the first such entry is an error instead. A directory's
    /// path stands for everything under it.
    ///
    /// Named rather than counted, because a device node left out is a specific gap in a
    /// specific tree and a caller acts on which. The list stops at
    /// [`MAX_SKIPPED`](Self::MAX_SKIPPED) names and
    /// [`more_skipped`](Self::more_skipped) says the rest are not there: how many entries a
    /// tree produces is the tree's own claim, and a report's memory is a property of this
    /// crate rather than of what it was pointed at.
    pub skipped: Vec<Vec<u8>>,
    /// Whether more entries were skipped than [`skipped`](Self::skipped) names.
    pub more_skipped: bool,
    /// Whether any entry's recorded ownership could not be applied, so the tree is owned by
    /// the process that wrote it. Only ever true under
    /// [`skip_privileged`](DirectorySink::skip_privileged).
    pub ownership_dropped: bool,
    /// The extended attributes left out of the tree, by name, each named once.
    ///
    /// An attribute is left out when the host refuses to set it and the matching opt-in was
    /// given: one in the `security` or `trusted` namespace, or one naming an id this process's
    /// user namespace does not map, under
    /// [`skip_privileged`](DirectorySink::skip_privileged), and one the destination will not
    /// hold under [`skip_unsupported`](DirectorySink::skip_unsupported). Without it, the first
    /// refusal is an error instead. `security.capability` on a setuid-free binary and
    /// `security.selinux` on a labelled tree are the ones a root filesystem carries;
    /// `com.apple.quarantine` is the one a volume a Mac wrote carries.
    ///
    /// An entry whose access ACL was left out has the group bits of `setfacl -b`: what the list
    /// gave the owning group, within its mask. A user or a group the list named has what the
    /// mode gives it.
    ///
    /// Names rather than paths: an SELinux-labelled tree carries a reserved attribute on
    /// nearly every inode, and naming each entry would make what an extraction holds grow
    /// with the size of the tree. A name is the same however many entries carry it. The list
    /// stops at [`MAX_DROPPED_XATTRS`](Self::MAX_DROPPED_XATTRS) names and
    /// [`more_dropped_xattrs`](Self::more_dropped_xattrs) says the rest are not there.
    pub dropped_xattrs: Vec<Vec<u8>>,
    /// Whether more attribute names were left out than
    /// [`dropped_xattrs`](Self::dropped_xattrs) names.
    pub more_dropped_xattrs: bool,
    /// The entries whose access or modification time the destination holds as another time
    /// than the image records, under [`skip_unsupported`](DirectorySink::skip_unsupported):
    /// a time before the earliest the destination keeps, past the latest, or finer than the
    /// fraction it keeps. Each entry keeps the time the destination holds. Without the opt-in
    /// the first such entry is an error instead. The list stops at
    /// [`MAX_SKIPPED`](Self::MAX_SKIPPED) names and
    /// [`more_times_not_held`](Self::more_times_not_held) says the rest are not there.
    pub times_not_held: Vec<Vec<u8>>,
    /// Whether more entries' times were not held than
    /// [`times_not_held`](Self::times_not_held) names.
    pub more_times_not_held: bool,
    /// What the source filesystem had no field for, so the tree carries an invented value of.
    ///
    /// A filesystem that records ownership, permission bits, and times reports nothing here,
    /// and [`FidelityReport::is_faithful`] is that claim. One that does not — a format with
    /// no notion of an owner — has those values filled from the [`Synthesis`] the sink was
    /// given, and every entry it happened to is named.
    ///
    /// This is separate from [`skipped`](Self::skipped) and the fields above, which are about
    /// what *this host* refused. A property the image never held is not something the
    /// host declined to write. Two properties are recorded here as dropped. One is an entry's
    /// BSD flags, which a Darwin filesystem records and no destination holds, under
    /// [`skip_unsupported`](DirectorySink::skip_unsupported). The other is the set-user-ID and
    /// set-group-ID bits of a file, which are written by the superuser, root inside a user
    /// namespace among them, where the recorded owner was set, and by no other process, as
    /// [`Property::SpecialBits`].
    pub fidelity: FidelityReport,
}

/// Writes a filesystem's contents out as a directory tree on this host.
///
/// The counterpart to [`DirectorySource`](crate::host::DirectorySource): one walks a tree
/// into a filesystem, this writes a filesystem back out as a tree.
///
/// The destination is an existing empty directory, and it becomes the filesystem's root: its
/// mode, ownership, times, and extended attributes are set to the root directory's, and
/// everything the filesystem holds appears beneath it at the path it holds inside the image.
/// POSIX ACLs and `user` attributes the directory already had are removed. An attribute of its
/// own in another namespace, a security label among them, is the host's and stays.
///
/// ```no_run
/// # use ferrosys::DirectorySink;
/// # use ferrosys::ext::Reader;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut reader = Reader::open(std::fs::File::open("rootfs.img")?)?;
/// std::fs::create_dir("unpacked")?;
/// let report = DirectorySink::new("unpacked")?.write_tree(&mut reader)?;
/// println!("{} names written", report.written);
/// # Ok(())
/// # }
/// ```
pub struct DirectorySink {
    /// The destination, held open so every write is relative to it and never to a path.
    root: OwnedFd,
    /// What the destination is called, for the failures that name it.
    root_path: PathBuf,
    skip_privileged: bool,
    skip_unsupported: bool,
    synthesis: Synthesis,
    /// The most content and attribute values one extraction writes, summed over its entries.
    budget: u64,
}

impl DirectorySink {
    /// A sink that writes into the directory at `root`, which must exist and be empty.
    ///
    /// Empty, because an extraction states what the filesystem holds: a name already in the
    /// destination would be an entry that cannot be created, discovered part-way through
    /// with the tree half written. Refusing at the start is the failure a caller can act on.
    ///
    /// The name is resolved once. The handle is taken first and both questions — that it is a
    /// directory, and that it is empty — are asked of the handle, so the object this sink
    /// writes into is the same object it accepted. Asking the name twice would leave a window
    /// in which what answered is not what receives the tree.
    ///
    /// # Errors
    ///
    /// [`HostError::NotADirectory`] if `root` is not one, [`HostError::NotEmpty`] if it holds
    /// anything, and [`HostError::Io`] if it cannot be opened or listed.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, HostError> {
        let root_path = root.as_ref().to_path_buf();
        // `O_DIRECTORY` is the "it is a directory" test as well as the open: the kernel
        // answers `ENOTDIR` rather than handing back a descriptor to something else.
        let fd = rustix::fs::open(
            &root_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            rustix::io::Errno::NOTDIR => HostError::NotADirectory {
                path: root_path.clone(),
            },
            other => io_at(&root_path)(other.into()),
        })?;
        if !is_empty_dir(&fd).map_err(|e| io_at(&root_path)(e.into()))? {
            return Err(HostError::NotEmpty { path: root_path });
        }
        Ok(Self {
            root: fd,
            root_path,
            skip_privileged: false,
            skip_unsupported: false,
            synthesis: Synthesis::new(),
            budget: u64::MAX,
        })
    }

    /// Name what to record for a property the source filesystem has no field for.
    ///
    /// Defaults to [`Synthesis::new`] — owned by root, `0644` for a file and `0755` for a
    /// directory. Ignored entirely by a filesystem that records the property itself, so an
    /// ext image extracts with the ownership and modes it holds whatever is set here.
    ///
    /// The defaults are the conservative ones deliberately: a tree extracted from a format
    /// with no permission bits must not land world-writable because nothing was named.
    #[must_use]
    pub fn synthesis(mut self, synthesis: Synthesis) -> Self {
        self.synthesis = synthesis;
        self
    }

    /// Write what this process may, rather than failing on what it may not.
    ///
    /// A device node needs `CAP_MKNOD`, a recorded owner needs `CAP_CHOWN` and, in a user
    /// namespace, an id the namespace maps, as an ACL naming a user or a group needs one, and
    /// an extended attribute in the `security` or `trusted` namespace needs a privilege of its
    /// own, so an extraction running as an ordinary user cannot reproduce a root filesystem
    /// exactly.
    /// Without this it says so and stops, which is right when the tree is meant to be
    /// faithful. With it, a node the host refuses to make is left out, the tree is owned by
    /// the process that wrote it, and an attribute the host reserves is not set — and the
    /// [`ExtractReport`] names every path that was skipped and flags each of the other two,
    /// so what the tree is missing is reported rather than assumed.
    #[must_use]
    pub fn skip_privileged(mut self) -> Self {
        self.skip_privileged = true;
        self
    }

    /// Hold the file content and the attribute values this extraction writes to `bytes`,
    /// summed over its entries.
    ///
    /// Each file's length is one the filesystem declares, and
    /// [`Limits::max_file_bytes`](crate::Limits::max_file_bytes) holds each alone. Many files
    /// that each declare a length within that cap, and store none of it, make a tree of their
    /// sum from an image of any size, and so do many nodes whose attributes the image stores as
    /// one value between them. An entry that takes the sum past `bytes` is refused before its
    /// name is created, as [`TreeError::LimitExceeded`] naming
    /// [`Bound::TotalBytes`](crate::Bound::TotalBytes). A second name for a file is a link in
    /// the tree and counts nothing.
    ///
    /// Defaults to no budget, as every cap in [`Limits`](crate::Limits) does.
    #[must_use]
    pub fn budget(mut self, bytes: u64) -> Self {
        self.budget = bytes;
        self
    }

    /// Write what the destination will hold, rather than failing on what it will not.
    ///
    /// Some of what an image records has no place on the destination whatever privilege the
    /// process has: a name longer than the destination takes, and an extended attribute it
    /// will not hold — one in no namespace this host knows, any attribute on a destination
    /// that holds none, a `user` attribute on a symbolic link or a device node, a value larger
    /// than the destination holds — a device number wider than this host's, a time the
    /// destination keeps as another time, and the BSD flags a Darwin filesystem records.
    /// Without this the extraction says so and stops. With it, an entry whose name the
    /// destination refuses is left out, a directory with everything under it, an attribute the
    /// destination refuses is not set, and BSD flags are not set — and the [`ExtractReport`]
    /// names every path skipped and every attribute left out, and its fidelity every entry
    /// whose flags were.
    ///
    /// Each limit but the flags is the destination's own: an entry or an attribute is left out
    /// only after the destination has refused it, so a destination that holds more leaves out
    /// less.
    #[must_use]
    pub fn skip_unsupported(mut self) -> Self {
        self.skip_unsupported = true;
        self
    }

    /// Write the filesystem's whole tree into the destination.
    ///
    /// The destination directory takes the filesystem root's own mode, ownership, times, and
    /// extended attributes; an ext filesystem's `/lost+found` is omitted where it is an empty
    /// directory, since the format makes it for itself. Every other name the filesystem holds
    /// is written exactly once, with the second and later names for one node created as hard
    /// links to the first.
    ///
    /// A directory's mode, ownership, and times are applied once its children are in place,
    /// so a directory the image records as read-only is still one its contents could be
    /// written into. One the image records without owner-search permission waits longer
    /// still — until the whole walk is done — because a second name for a hard-linked node
    /// inside it is created by reaching the first, and a directory that cannot be searched
    /// cannot be reached through.
    ///
    /// The source is any [`FsTree`], so the same sink drains whatever `open` hands back.
    /// What a filesystem has no field for is filled from [`synthesis`](Self::synthesis) and
    /// named in the report's [`fidelity`](ExtractReport::fidelity).
    ///
    /// # Errors
    ///
    /// [`HostError::Read`] if the filesystem cannot be read; [`HostError::Io`] if the
    /// destination cannot be written; [`HostError::HostileName`] if the image holds a name a
    /// directory cannot; [`HostError::Unprivileged`] if the tree needs a privilege this
    /// process does not have and [`skip_privileged`](Self::skip_privileged) was not set;
    /// [`HostError::NameTooLong`], [`HostError::UnsupportedAttribute`] and
    /// [`HostError::FlagsNotHeld`] if the tree holds a name, an attribute or BSD flags the
    /// destination will not hold and [`skip_unsupported`](Self::skip_unsupported) was not set;
    /// and [`HostError::Acl`] if the destination refuses a stored POSIX ACL that does not
    /// decode.
    pub fn write_tree<T: FsTree>(self, tree: &mut T) -> Result<ExtractReport, HostError> {
        let mut state = Extraction {
            sink: &self,
            superuser: rustix::process::geteuid().is_root(),
            report: ExtractReport::default(),
            bad: RangesMet::new(),
            named: FirstNames::new(),
            open: Vec::new(),
            held: Vec::new(),
            left_out: None,
            window: Vec::new(),
            budget: Budget::new(self.budget),
        };
        let synthesis = self.synthesis;

        // Walked entry by entry rather than gathered, so what an extraction holds does not
        // grow with the number of names in the tree. The walk is depth-first with a parent
        // before its children, which is what lets the open handles be a stack — and it opens
        // with the root, under the empty path, which is what every top-level entry's parent
        // is.
        walk_contents(tree, |tree, entry, reached| -> Result<(), HostError> {
            let before = tree.passed_deviations().met();
            if entry.path.is_empty() {
                // The root has no name of its own, so the destination directory is what
                // carries its mode, ownership, times, and attributes across. Its own metadata
                // waits, like every directory's, until its children are written.
                let attrs = tree.stat(&entry.node, &synthesis)?;
                state
                    .budget
                    .declare(|| tree.family(), b"/", attribute_bytes(&attrs))?;
                state.note_synthesis(&attrs, b"/");
                state.note_flags(tree, &entry.node, b"/")?;
                state.settle_root()?;
                state.open.push(OpenDir {
                    path: Vec::new(),
                    fd: rustix::fs::openat(
                        &self.root,
                        c".",
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| state.io(b"/", e.into()))?,
                    meta: attrs.meta,
                    xattrs: attrs.xattrs,
                });
                state.note_read_past(tree, reached, before, b"/");
                return Ok(());
            }
            let path = entry.path.clone();
            state.write_entry(tree, entry, &synthesis)?;
            state.note_read_past(tree, reached, before, &path);
            Ok(())
        })?;
        state.report.fidelity.note_reader(tree.passed_deviations());

        // Everything still open is a directory whose children are all written.
        while let Some(dir) = state.open.pop() {
            state.finish_directory(dir)?;
        }
        // And every directory held back because applying its mode would have closed the tree
        // to the walk that was still going on. Nothing more is written into the destination
        // from here, so there is no name left for a mode to put out of reach.
        for dir in std::mem::take(&mut state.held) {
            state.apply_directory(&dir)?;
        }
        Ok(state.report)
    }
}

/// The most directories one extraction defers to the end of the walk.
///
/// Each one costs an open handle for the rest of the run, and which directories they are is
/// the image's to decide — so this is what stands between a crafted tree and this process's
/// descriptor limit. Two hundred and fifty-six is far past any real root filesystem: a
/// directory reaches the list only by denying its own owner search permission, which is a
/// mode a handful of directories in a tree carry and no ordinary one does.
const MAX_DEFERRED_DIRECTORIES: usize = 256;

/// A directory that has been created and is still being filled.
struct OpenDir {
    /// Its path inside the image: `/etc`, and empty for the destination itself.
    path: Vec<u8>,
    /// The handle every child of it is created through.
    fd: OwnedFd,
    /// What the image says it is, applied once its children are written.
    meta: Metadata,
    /// The extended attributes the image records for it, applied with the rest of its
    /// metadata and in the same order every other node takes.
    xattrs: Vec<Xattr>,
}

impl ExtractReport {
    /// The most skipped paths one report names.
    ///
    /// Past it the names stop and [`more_skipped`](Self::more_skipped) says so. A tree with
    /// more than this many entries a process may not create is one where the *pattern* is
    /// the answer — no privilege at all — rather than a list to work through.
    pub const MAX_SKIPPED: usize = 1024;

    /// The most attribute names one report lists as left out.
    ///
    /// Past it the names stop and [`more_dropped_xattrs`](Self::more_dropped_xattrs) says so.
    /// A tree carries a handful of distinct attribute names; how many it carries is the
    /// image's own claim, and what a report holds is a property of this crate.
    pub const MAX_DROPPED_XATTRS: usize = 256;
}

/// One run of [`DirectorySink::write_tree`]: what has been written, and where it is being
/// written to.
struct Extraction<'a> {
    sink: &'a DirectorySink,
    /// Whether this process runs as the superuser, which decides whether a file keeps its
    /// set-user-ID and set-group-ID bits.
    superuser: bool,
    report: ExtractReport,
    /// The parts of the file being written that came from the reader's listed ranges.
    bad: RangesMet,
    /// The first name to reach each node the walk says has more than one. A later name for
    /// one is a hard link to it.
    named: FirstNames<()>,
    /// The directories on the path currently being written, outermost first. The last is the
    /// one the next entry goes into.
    open: Vec<OpenDir>,
    /// The directories whose children are written and whose own metadata is still to apply,
    /// because the mode the image records for them denies their owner search permission.
    /// Drained once the walk is over.
    held: Vec<OpenDir>,
    /// The directory most recently left out because the destination refused its name. The
    /// walk reaches everything under it next, and there is no directory to create it in.
    left_out: Option<Vec<u8>>,
    /// The window file contents are copied through, kept from one file to the next and grown
    /// to the largest any has needed, so an allocation is made for the tree's largest file
    /// rather than for each of its files.
    window: Vec<u8>,
    /// What the sink's budget leaves of the content and the attributes this run may write.
    budget: Budget,
}

impl Extraction<'_> {
    /// Write one name.
    fn write_entry<T: FsTree>(
        &mut self,
        tree: &mut T,
        entry: TreeEntry<T::Node>,
        synthesis: &Synthesis,
    ) -> Result<(), HostError> {
        // Everything under a directory the destination refused is left out with it, and the
        // directory's own path in the report stands for all of it. The walk is depth-first,
        // so the first entry outside that directory is the end of what it holds.
        if let Some(dir) = &self.left_out {
            if entry.path.starts_with(dir) && entry.path.get(dir.len()) == Some(&b'/') {
                return Ok(());
            }
            self.left_out = None;
        }
        let (parent, name) = split(&entry.path)?;
        // Every directory deeper than this entry's parent is finished: the walk is
        // depth-first, so nothing will be added to one again.
        while self.open.len() > 1 && self.open[self.open.len() - 1].path != parent {
            let dir = self.open.pop().expect("the loop checked the length");
            self.finish_directory(dir)?;
        }
        if self.open.last().map(|d| d.path.as_slice()) != Some(parent) {
            // The walk emits a parent before its children, so this is unreachable for a tree
            // the walk produced. It is checked rather than assumed because what follows
            // writes into whatever handle is on top of the stack.
            return Err(HostError::OutOfOrder {
                path: entry.path.clone(),
            });
        }

        // A node the walk says is reachable by more than one name is the file the first time
        // it is seen and a hard link every time after.
        if let Some(id) = entry.shared
            && let Some((first, ())) = self.named.get(id)
        {
            if self.link(&first, name, &entry.path)? {
                self.report.written += 1;
            }
            return Ok(());
        }

        let attrs = tree.stat(&entry.node, synthesis)?;
        // Counted with the file's own length below, before a name is made for either.
        self.budget
            .declare(|| tree.family(), &entry.path, attribute_bytes(&attrs))?;
        self.note_synthesis(&attrs, &entry.path);
        self.note_flags(tree, &entry.node, &entry.path)?;

        // Each kind leaves behind the handle its attributes and metadata go through, but for a
        // directory, whose own is on the stack until its children are written. Nothing is left
        // behind for an entry the destination refused.
        let made = match entry.kind {
            NodeKind::Directory => {
                if !self.make_directory(name, &entry.path, &attrs)? {
                    self.left_out = Some(entry.path.clone());
                    return Ok(());
                }
                Some(Made::Directory)
            }
            NodeKind::File { size } => self.write_file(tree, name, &entry, size)?.map(Made::File),
            NodeKind::Symlink => {
                let target = tree.link_target(&entry.node)?;
                self.make_symlink(&target, name, &entry.path)?
                    .map(Made::Symlink)
            }
            NodeKind::CharDevice { major, minor } | NodeKind::BlockDevice { major, minor } => {
                let file_type = if matches!(entry.kind, NodeKind::CharDevice { .. }) {
                    FileType::CharacterDevice
                } else {
                    FileType::BlockDevice
                };
                let dev = rustix::fs::makedev(major, minor);
                self.make_node(file_type, dev, name, &entry.path)?
                    .map(Made::Node)
            }
            NodeKind::Fifo => self
                .make_node(FileType::Fifo, 0, name, &entry.path)?
                .map(Made::Node),
            // Matched exhaustively on purpose: a `NodeKind` a later family adds is a
            // compile error here, which forces a decision about how to write it rather
            // than letting it fall into a wildcard that creates something else.
            NodeKind::Socket => self
                .make_node(FileType::Socket, 0, name, &entry.path)?
                .map(Made::Node),
        };
        let Some(made) = made else {
            return Ok(());
        };

        // Now that the name exists, it is the one a later name for this node links from.
        // Recorded here rather than before the entry was made, because a node the host
        // refused was skipped: linking to it would fail for want of a name rather than
        // report the privilege that was actually missing.
        if let Some(id) = entry.shared {
            self.named.insert(id, &entry.path, ());
        }

        // A directory's own metadata waits until its children are written; everything else
        // is finished the moment it exists.
        let Attributes { meta, xattrs, .. } = &attrs;
        match made {
            Made::Directory => {}
            Made::File(fd) => self.finish_fd(&fd, meta, xattrs, &entry.path, false)?,
            Made::Symlink(pin) => self.finish_pinned(&pin, meta, xattrs, &entry.path, true)?,
            Made::Node(pin) => self.finish_pinned(&pin, meta, xattrs, &entry.path, false)?,
        }
        self.report.written += 1;
        Ok(())
    }

    /// Name `path` as an entry read past a deviation, where the walk went past one `reached` it
    /// or a read of `tree` has gone past one since it had gone past `before`.
    fn note_read_past<T: FsTree>(&mut self, tree: &T, reached: bool, before: u64, path: &[u8]) {
        if reached || tree.passed_deviations().met() != before {
            self.report.fidelity.note_read_past(path);
        }
        let bad = std::mem::take(&mut self.bad);
        self.report.fidelity.note_bad_ranges(path, &bad);
    }

    /// Record every property the family invented rather than read, so an extraction says
    /// what in the tree was policy rather than the image's, and every time whose instant is in
    /// doubt.
    fn note_synthesis(&mut self, attrs: &Attributes, path: &[u8]) {
        for property in &attrs.synthesized {
            self.report
                .fidelity
                .record(Direction::Synthesized, path, *property);
        }
        self.report
            .fidelity
            .note_doubtful_times(path, attrs.doubtful_times.clone());
    }

    /// Hold the BSD flags a node records to the destination, which holds none: an error naming
    /// the entry, or under [`DirectorySink::skip_unsupported`] the flags left out and recorded
    /// in the report's fidelity as dropped.
    fn note_flags<T: FsTree>(
        &mut self,
        tree: &mut T,
        node: &T::Node,
        path: &[u8],
    ) -> Result<(), HostError> {
        let flags = flags_not_carried(tree, node)?;
        if flags == 0 {
            return Ok(());
        }
        if !self.sink.skip_unsupported {
            return Err(HostError::FlagsNotHeld {
                path: path.to_vec(),
                flags,
            });
        }
        self.report
            .fidelity
            .record(Direction::Dropped, path, Property::BsdFlags);
        Ok(())
    }

    /// Make the destination the directory an extraction fills: closed to every other user, as
    /// each directory beneath it is made, and without what it had that the image's root states
    /// for itself.
    ///
    /// It is the one directory here this run did not make, so it can hold what a new one would
    /// not. An access ACL is not what a mode replaces: its named entries stay behind the mode
    /// that is set over them. A default ACL is inherited by everything created beneath it, and
    /// by everything beneath that. And a `user` attribute the image does not record would be
    /// one the next image built from the tree does. What the image's root records is set once
    /// its children are written, with the rest of its metadata, so all of them come off here.
    /// The namespaces left are the host's own: a security label is its policy for the
    /// directory, whatever is written into it.
    ///
    /// Closed first. Taking an access ACL off leaves the owning group what the ACL's mask gave
    /// the entries it named. The owner's permissions and the special bits stay as they are
    /// until the mode the image records is set. A destination that refuses the mode, as one
    /// whose modes are its mount's does, is left as it stands: closing it keeps others out of
    /// what is written, and what this run changes it changes through handles whoever is there.
    fn settle_root(&mut self) -> Result<(), HostError> {
        let root = &self.sink.root;
        let held = rustix::fs::fstat(root).map_err(|e| self.io(b"/", e.into()))?;
        let mode = Mode::from_raw_mode(held.st_mode).difference(Mode::RWXG | Mode::RWXO);
        match rustix::fs::fchmod(root, mode) {
            Err(e) if !forbidden(e) && e != rustix::io::Errno::OPNOTSUPP => {
                return Err(self.io(b"/", e.into()));
            }
            _ => {}
        }
        for name in list_xattrs(&Attrs::Open(root.as_fd()), &self.sink.root_path)? {
            if !is_acl(&name) && !name.starts_with(b"user.") {
                continue;
            }
            match rustix::fs::fremovexattr(root, &name[..]) {
                Ok(()) | Err(rustix::io::Errno::NODATA) => {}
                Err(e) => return Err(self.io(b"/", e.into())),
            }
        }
        Ok(())
    }

    /// A handle to the node this run has just made under `name`, through which it is changed
    /// from here on whatever the name comes to hold.
    ///
    /// The name is resolved once more to take the handle, and without following a link, so
    /// what it finds is held to what was made: the kind of node, and the one name a new node
    /// has. Anything else is a name another process replaced in between.
    fn pin(&self, name: &[u8], made: FileType, path: &[u8]) -> Result<Pin, HostError> {
        let fd = rustix::fs::openat(
            self.dir(),
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| self.io(path, e.into()))?;
        let stat = rustix::fs::fstat(&fd).map_err(|e| self.io(path, e.into()))?;
        if FileType::from_raw_mode(stat.st_mode) != made || stat.st_nlink > 1 {
            return Err(HostError::Replaced {
                path: under_root(&self.sink.root_path, path),
            });
        }
        Ok(Pin { fd, stat })
    }

    /// The handle the entry being written goes into.
    fn dir(&self) -> &OwnedFd {
        &self
            .open
            .last()
            .expect("the destination itself is never popped")
            .fd
    }

    /// Create a directory and open it, so its children are written through a handle rather
    /// than through its name. Reports whether it was created: a name the destination refuses
    /// is left out rather than made under [`DirectorySink::skip_unsupported`].
    fn make_directory(
        &mut self,
        name: &[u8],
        path: &[u8],
        attrs: &Attributes,
    ) -> Result<bool, HostError> {
        if let Err(e) = rustix::fs::mkdirat(self.dir(), name, BUILDING) {
            self.refused_name(e, path, NAME)?;
            return Ok(false);
        }
        let fd = rustix::fs::openat(
            self.dir(),
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| self.io(path, e.into()))?;
        self.open.push(OpenDir {
            path: path.to_vec(),
            fd,
            meta: attrs.meta,
            xattrs: attrs.xattrs.clone(),
        });
        Ok(true)
    }

    /// A directory whose children are all written: finish it, or hold it back until the walk
    /// is over.
    ///
    /// Applying the recorded mode is what closes a directory, and a mode that denies its
    /// owner search permission closes it to this run as well. That matters once the walk has
    /// left the directory, because a second name for a hard-linked node inside it is created
    /// by traversing to the first — so such a directory keeps [`BUILDING`] and its handle
    /// until the walk is over, by which time there is no name left to reach. It is held by
    /// handle rather than by path, so what finishes it is the object this run created and not
    /// whatever its name resolves to by then.
    ///
    /// One bit decides, and it is the one that matters: every directory a mode leaves
    /// searchable is finished where the walk leaves it, which is what keeps the handles a
    /// walk holds down to the depth of the tree in the trees that have no such directory —
    /// which is nearly all of them.
    fn finish_directory(&mut self, dir: OpenDir) -> Result<(), HostError> {
        if mode_of(&dir.meta).contains(Mode::XUSR) {
            return self.apply_directory(&dir);
        }
        // Which directories wait is the image's choice, so the number of them is too. Past
        // the ceiling the extraction stops as itself rather than running the process out of
        // descriptors — where the drain below would never run, and every deferred directory
        // would be left at `BUILDING` and owned by this process instead of at the mode and
        // owner the image recorded.
        if self.held.len() >= MAX_DEFERRED_DIRECTORIES {
            return Err(HostError::TooManyDeferredDirectories {
                limit: MAX_DEFERRED_DIRECTORIES,
            });
        }
        self.held.push(dir);
        Ok(())
    }

    /// Set a directory's ownership, mode, attributes, and times, now that everything inside
    /// it is written — which is what the wait is for: a directory whose recorded mode denies
    /// its owner write or search permission still had to receive its contents.
    fn apply_directory(&mut self, dir: &OpenDir) -> Result<(), HostError> {
        // The path a failure names: the image path this directory holds, or the destination
        // itself for the root, whose path inside the image is empty.
        let path: &[u8] = if dir.path.is_empty() { b"/" } else { &dir.path };
        self.finish_fd(&dir.fd, &dir.meta, &dir.xattrs, path, true)
    }

    /// Create a regular file and stream its contents into it, returning the handle its
    /// attributes and metadata are then set through — or nothing, for a name the destination
    /// refuses under [`DirectorySink::skip_unsupported`].
    ///
    /// The file reads back as the filesystem reports its contents, and a window of them that
    /// is all zeros is left unwritten: the destination holds a hole there, which reads as the
    /// same zeros and takes no room. So a sparse file, and the unwritten tail of one, cost the
    /// host what they store rather than what they declare, to the grain of the window.
    fn write_file<T: FsTree>(
        &mut self,
        tree: &mut T,
        name: &[u8],
        entry: &TreeEntry<T::Node>,
        size: u64,
    ) -> Result<Option<OwnedFd>, HostError> {
        // What a tree *writes* is driven entirely by the length the filesystem declares, and
        // a hole reads back as zeros — so an inode claiming terabytes and mapping nothing
        // fills the destination until it runs out of room, from an image of a few kilobytes.
        // The cap a caller set on what a read will return governs that too, checked before
        // the name is created so a refused file leaves nothing behind.
        tree.check_file_size(&entry.path, size)?;
        self.budget.declare(|| tree.family(), &entry.path, size)?;
        // `EXCL` is what makes this a file this run created: nothing already at the name is
        // opened, written through, or followed.
        let fd = match rustix::fs::openat(
            self.dir(),
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            BUILDING_NODE,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                self.refused_name(e, &entry.path, NAME)?;
                return Ok(None);
            }
        };

        let mut out = std::fs::File::from(fd);
        // The window is a ceiling, not the size: most entries in a root filesystem are a few
        // hundred bytes, and a mebibyte zeroed for a tree of them is the cost of the tree
        // rather than of the largest file in it.
        let window = usize::try_from(size).unwrap_or(usize::MAX).min(BODY_WINDOW);
        let mut buf = std::mem::take(&mut self.window);
        if buf.len() < window {
            buf.resize(window, 0);
        }
        let mut offset = 0u64;
        // Where the destination's own position is: behind `offset` after a window of zeros.
        let mut at = 0u64;
        // Bounded by the length the walk reported as well as by what the reads yield, so a
        // filesystem that keeps answering cannot write more than it said the file holds.
        while offset < size {
            let want = usize::try_from(size - offset)
                .unwrap_or(usize::MAX)
                .min(window);
            let filled = read_part(
                tree,
                &entry.node,
                Part::Content,
                offset,
                &mut buf[..want],
                &mut self.bad,
            )?;
            if filled == 0 {
                // Storage ran out with bytes still owed. Stopping quietly here would
                // leave a host file shorter than the tree records, looking whole —
                // exactly the tree-that-looks-complete-and-is-not this sink exists to
                // prevent.
                return Err(HostError::ShortRead {
                    path: entry.path.clone(),
                    size,
                    got: offset,
                });
            }
            // A window of zeros is passed over, and the file's length set once at the end
            // puts the hole there: what the destination spends is what the file stores.
            if buf[..filled].iter().any(|&byte| byte != 0) {
                if at != offset {
                    out.seek(SeekFrom::Start(offset))
                        .map_err(|e| self.io(&entry.path, e))?;
                }
                out.write_all(&buf[..filled])
                    .map_err(|e| self.io(&entry.path, e))?;
                at = offset + filled as u64;
            }
            offset += filled as u64;
        }
        if at != size {
            out.set_len(size).map_err(|e| self.io(&entry.path, e))?;
        }
        self.window = buf;
        Ok(Some(OwnedFd::from(out)))
    }

    /// Create a symbolic link holding exactly the target the image records, and hold it — or
    /// nothing, for a name the destination refuses, as for [`write_file`](Self::write_file).
    ///
    /// The target is written as it stands, absolute or `..`-relative or neither: reproducing
    /// the link is the whole point, and nothing here ever resolves one.
    fn make_symlink(
        &mut self,
        target: &[u8],
        name: &[u8],
        path: &[u8],
    ) -> Result<Option<Pin>, HostError> {
        match rustix::fs::symlinkat(target, self.dir(), name) {
            Ok(()) => self.pin(name, FileType::Symlink, path).map(Some),
            Err(e) => {
                self.refused_name(e, path, NAME_OR_TARGET)?;
                Ok(None)
            }
        }
    }

    /// Create a device node, FIFO, or socket, and hold it — or nothing: a node this process
    /// may not make is skipped rather than made under [`DirectorySink::skip_privileged`], and
    /// a name the destination refuses under [`DirectorySink::skip_unsupported`].
    ///
    /// A device node is the one of the three that ordinarily needs a privilege, but all
    /// three answer a refusal the same way — a caller that asked for what it could have gets
    /// a report of what it did not, whichever kind of node the host declined.
    fn make_node(
        &mut self,
        file_type: FileType,
        dev: rustix::fs::Dev,
        name: &[u8],
        path: &[u8],
    ) -> Result<Option<Pin>, HostError> {
        match rustix::fs::mknodat(self.dir(), name, file_type, BUILDING_NODE, dev) {
            Ok(()) => {
                let pin = self.pin(name, file_type, path)?;
                let device = matches!(file_type, FileType::CharacterDevice | FileType::BlockDevice);
                if device && !self.held_device(&pin, name, path, dev)? {
                    return Ok(None);
                }
                Ok(Some(pin))
            }
            Err(e) if forbidden(e) => {
                if !self.sink.skip_privileged {
                    return Err(HostError::Unprivileged {
                        path: path.to_vec(),
                        what: match file_type {
                            FileType::CharacterDevice | FileType::BlockDevice => {
                                "a device node needs CAP_MKNOD to create"
                            }
                            _ => "this host refuses to create a node of this kind",
                        },
                    });
                }
                self.note_skipped(path);
                Ok(None)
            }
            Err(e) => {
                self.refused_name(e, path, NAME)?;
                Ok(None)
            }
        }
    }

    /// Read back the number a device node was made with, and take the node out again where
    /// the host made it as another device. Reports whether the node stays.
    ///
    /// A device number is the image's, and another operating system's can be wider than this
    /// host holds: a node made from it is then a node for whatever device the host's own
    /// numbers came out as, made with no error. Reading the node back is what tells the two
    /// apart, so it is the host's own answer that decides rather than a limit written here.
    /// Under [`DirectorySink::skip_unsupported`] the node is left out and named; otherwise it
    /// is an error naming the entry.
    fn held_device(
        &mut self,
        pin: &Pin,
        name: &[u8],
        path: &[u8],
        dev: rustix::fs::Dev,
    ) -> Result<bool, HostError> {
        let made = pin.stat.st_rdev;
        let wanted = (rustix::fs::major(dev), rustix::fs::minor(dev));
        if (rustix::fs::major(made), rustix::fs::minor(made)) == wanted {
            return Ok(true);
        }
        // The node was made by this run a moment ago, through the handle to its directory, so
        // the name removed is the one this run created.
        rustix::fs::unlinkat(self.dir(), name, AtFlags::empty())
            .map_err(|e| self.io(path, e.into()))?;
        if !self.sink.skip_unsupported {
            return Err(HostError::UnrepresentableDevice {
                path: path.to_vec(),
                major: wanted.0,
                minor: wanted.1,
            });
        }
        self.note_skipped(path);
        Ok(false)
    }

    /// Create another name for a file already written, from the path that first named it.
    /// Reports whether it was created: a link this host refuses is skipped rather than made
    /// under [`DirectorySink::skip_privileged`], and a name the destination refuses under
    /// [`DirectorySink::skip_unsupported`].
    ///
    /// The first name's directory is re-opened one component at a time from the destination,
    /// since the walk has usually left it behind by the time a second name for it appears.
    /// Opening it that way rather than joining the path keeps the rule the whole module holds
    /// to: every write goes through a handle to a directory this run created. Every directory
    /// along the way is one that can be searched — a mode that would deny it is held back
    /// until the walk is over, which is what [`finish_directory`](Self::finish_directory)
    /// is for.
    ///
    /// A destination filesystem is free to refuse the link itself: one with no notion of a
    /// second name for a node answers `EPERM` however the traversal went, and that is the
    /// host declining what the image asks for exactly as a device node is.
    fn link(&mut self, first: &[u8], name: &[u8], path: &[u8]) -> Result<bool, HostError> {
        let (first_parent, first_name) = split(first)?;
        let parent = self.open_dir(first_parent, path)?;
        match rustix::fs::linkat(&parent, first_name, self.dir(), name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(e) if forbidden(e) => {
                if !self.sink.skip_privileged {
                    return Err(HostError::Unprivileged {
                        path: path.to_vec(),
                        what: "a second name for a node needs a host that permits a hard link \
                               to it",
                    });
                }
                self.note_skipped(path);
                Ok(false)
            }
            Err(e) => {
                self.refused_name(e, path, NAME)?;
                Ok(false)
            }
        }
    }

    /// Open the directory at `path` inside the destination, descending one component at a
    /// time and following nothing. `blame` is the entry a failure is reported against.
    ///
    /// `O_PATH`, because this asks for a handle to traverse from and nothing more. Opening a
    /// directory for reading needs the read bit, and by the time a second name for an inode
    /// appears the first name's directory has usually been finished and carries the mode the
    /// image records — which a real tree is free to write without read permission. `O_PATH`
    /// needs no permission on the directory it names, so a mode without the read bit is no
    /// obstacle to holding a handle to it.
    ///
    /// It is no help with the *search* bit, though, which is a separate question: resolving a
    /// name through a directory asks for search on it at the moment of the lookup, whatever
    /// the handle it started from was opened with, and `linkat` asks the same of the
    /// directory holding the name it links from. That is why a directory a mode would leave
    /// unsearchable keeps [`BUILDING`] until the walk is over — see
    /// [`finish_directory`](Self::finish_directory) — so that every directory this descends
    /// through, and the one it links out of, is one it can search.
    fn open_dir(&self, path: &[u8], blame: &[u8]) -> Result<OwnedFd, HostError> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut fd = rustix::fs::openat(&self.sink.root, c".", flags, Mode::empty())
            .map_err(|e| self.io(blame, e.into()))?;
        // Split here rather than through `canonical_parts`, and this is the one place in the
        // crate where that is the right thing. A normalization *drops* a `.` element, because
        // to a path it means nothing; this walk must **refuse** one, because `check_name` is
        // the gate that decides what may become a name in the destination and a component
        // silently dropped is a component never checked. Empty pieces are skipped because a
        // path opens and may close with a separator, which is the split's artefact rather
        // than anything the image said.
        for component in path.split(|&b| b == b'/') {
            if component.is_empty() {
                continue;
            }
            check_name(component, blame)?;
            fd = rustix::fs::openat(&fd, component, flags, Mode::empty())
                .map_err(|e| self.io(blame, e.into()))?;
        }
        Ok(fd)
    }

    /// Apply ownership, mode, extended attributes, and times to something already open.
    ///
    /// The order is forced from both ends, and every one of the four calls has to sit where
    /// it does.
    ///
    /// *Ownership first.* Setting an owner clears the set-user and set-group bits, so a mode
    /// applied before it would not survive.
    ///
    /// *Attributes after the mode, not before ownership.* Changing an owner also strips
    /// `security.capability`: the kernel sets `ATTR_KILL_PRIV` on every `chown` of a
    /// non-directory, whether or not the ids actually change, and that is what removes the
    /// attribute. So an attribute written before the `chown` is written and then destroyed,
    /// and this sink would report the extraction faithful. Changing a mode does not do this —
    /// only the mode and change time are touched — but it does rewrite the group entry of a
    /// POSIX access ACL, which is itself an extended attribute, so the attributes must follow
    /// the mode as well. Between the two is the only place both hold.
    ///
    /// *The mode as it is without an access ACL*, which is [`without_list`]'s, since a host may
    /// refuse the list. One it takes sets the mode's permission bits from its own entries.
    ///
    /// *Times last*, because every call above them changes one.
    fn finish_fd(
        &mut self,
        fd: &OwnedFd,
        meta: &Metadata,
        xattrs: &[Xattr],
        path: &[u8],
        directory: bool,
    ) -> Result<(), HostError> {
        let owned = self.chown_fd(fd, meta, path)?;
        let (acls, others) = split_acls(xattrs);
        let holder = if directory {
            Holder::Directory
        } else {
            Holder::File
        };
        self.set_xattrs_on_fd(fd, &others, path, holder)?;
        let mode = without_list(self.applied_mode(meta, owned, directory, path), &acls);
        rustix::fs::fchmod(fd, mode).map_err(|e| self.io(path, e.into()))?;
        self.set_xattrs_on_fd(fd, &acls, path, holder)?;
        rustix::fs::futimens(fd, &times_of(meta)).map_err(|e| self.io(path, e.into()))?;
        let held = rustix::fs::fstat(fd).map_err(|e| self.io(path, e.into()))?;
        self.took_times(meta, held_times(&held), path)
    }

    /// The same for what cannot be opened: a symbolic link, a device node, a FIFO, a socket.
    /// Every change is made through the handle that holds it, so none follows a link and none
    /// reaches a node that has taken its name since.
    ///
    /// A symbolic link has no mode of its own, and its times and owner are set on the link
    /// rather than on what it points at.
    fn finish_pinned(
        &mut self,
        pin: &Pin,
        meta: &Metadata,
        xattrs: &[Xattr],
        path: &[u8],
        symlink: bool,
    ) -> Result<(), HostError> {
        let owned = self.chown_pinned(pin, meta, path)?;
        let (acls, others) = split_acls(xattrs);
        self.set_xattrs_on_pin(pin, &others, path)?;
        if !symlink {
            // The node's own name in `/proc`, since no call sets the mode of what an `O_PATH`
            // handle holds before Linux 6.6. It resolves to the node the handle refers to,
            // which is not a symbolic link, so there is nothing for it to follow.
            let mode = without_list(self.applied_mode(meta, owned, false, path), &acls);
            rustix::fs::chmodat(rustix::fs::CWD, fd_path(&pin.fd), mode, AtFlags::empty())
                .map_err(|e| self.io(path, e.into()))?;
        }
        self.set_xattrs_on_pin(pin, &acls, path)?;
        let times = times_of(meta);
        match rustix::fs::utimensat(&pin.fd, c"", &times, AtFlags::EMPTY_PATH) {
            // Linux takes the handle alone from 5.8.
            Err(rustix::io::Errno::INVAL) => {
                rustix::fs::utimensat(rustix::fs::CWD, fd_path(&pin.fd), &times, AtFlags::empty())
            }
            answer => answer,
        }
        .map_err(|e| self.io(path, e.into()))?;
        let held = rustix::fs::fstat(&pin.fd).map_err(|e| self.io(path, e.into()))?;
        self.took_times(meta, held_times(&held), path)
    }

    /// Judge the times a node holds once set, against the ones the image records: the same,
    /// or an error naming the entry — or, under [`DirectorySink::skip_unsupported`], the time
    /// the destination holds kept and the entry named.
    ///
    /// A destination keeps a time to a range and a fraction of its own. One written before the
    /// earliest it keeps or past the latest is held as that bound, and a fraction finer than
    /// it keeps is cut, and the call that set it reports no error either way. Reading the node
    /// back is what tells the two apart, so it is the destination's own answer that decides
    /// rather than a limit written here.
    fn took_times(
        &mut self,
        meta: &Metadata,
        held: [(i64, u32); 2],
        path: &[u8],
    ) -> Result<(), HostError> {
        let recorded = [("access", meta.atime), ("modification", meta.mtime)];
        for ((which, recorded), held) in recorded.into_iter().zip(held) {
            if instant(recorded) == held {
                continue;
            }
            if !self.sink.skip_unsupported {
                return Err(HostError::TimeNotHeld {
                    path: path.to_vec(),
                    which,
                    recorded,
                    held: Timestamp {
                        secs: held.0,
                        nanos: held.1,
                    },
                });
            }
            self.note_time_not_held(path);
            return Ok(());
        }
        Ok(())
    }

    /// Record an entry whose times the destination holds as other times, up to the ceiling the
    /// report holds itself to.
    fn note_time_not_held(&mut self, path: &[u8]) {
        if self.report.times_not_held.len() < ExtractReport::MAX_SKIPPED {
            self.report.times_not_held.push(path.to_vec());
        } else {
            self.report.more_times_not_held = true;
        }
    }

    /// Set the recorded owner of what cannot be opened, honouring the skip policy. Answers
    /// whether it was set.
    fn chown_pinned(&mut self, pin: &Pin, meta: &Metadata, path: &[u8]) -> Result<bool, HostError> {
        let (uid, gid) = owner_of(meta, path)?;
        let flags = AtFlags::EMPTY_PATH;
        let result = rustix::fs::chownat(&pin.fd, c"", Some(uid), Some(gid), flags);
        self.took_ownership(result, path)
    }

    /// The same for something already open, which is every regular file and directory.
    fn chown_fd(&mut self, fd: &OwnedFd, meta: &Metadata, path: &[u8]) -> Result<bool, HostError> {
        let (uid, gid) = owner_of(meta, path)?;
        let result = rustix::fs::fchown(fd, Some(uid), Some(gid));
        self.took_ownership(result, path)
    }

    /// The mode a node takes: the recorded one, less the set-user-ID and set-group-ID bits
    /// unless this process is the superuser and applied the recorded owner.
    ///
    /// Those bits make a program run as its owner and its group. A node whose recorded owner
    /// was not set is owned by this process instead, so with them kept, a set-user-ID-root
    /// program would run as whoever extracted it. And an image may record this process's own
    /// user as an owner, which any process may set: kept there, the bits make a program from a
    /// crafted image run as whoever extracted it, for whoever can reach the tree. So an
    /// ordinary user's extraction writes neither bit, as GNU tar's does (observed, 1.35), on
    /// anything but a directory, where set-group-ID says new entries take its group and runs
    /// nothing. The drop is recorded as [`Property::SpecialBits`] in the report's fidelity.
    ///
    /// The superuser is what this process's user namespace calls one. Root inside a namespace
    /// an ordinary user made sets every owner the namespace maps and keeps both bits, as GNU
    /// tar does there (observed, 1.35), which is what unpacking a root filesystem in one
    /// needs. Outside it such a program runs as the user the namespace maps its owner to, the
    /// extracting user among them.
    fn applied_mode(&mut self, meta: &Metadata, owned: bool, directory: bool, path: &[u8]) -> Mode {
        let mode = mode_of(meta);
        let set_id = Mode::SUID | Mode::SGID;
        if (owned && self.superuser) || directory || !mode.intersects(set_id) {
            return mode;
        }
        self.report
            .fidelity
            .record(Direction::Dropped, path, Property::SpecialBits);
        mode.difference(set_id)
    }

    /// Judge one ownership call: a refusal is the whole extraction's failure, or a recorded
    /// omission under [`DirectorySink::skip_privileged`]. Answers whether the owner was set.
    fn took_ownership(
        &mut self,
        result: rustix::io::Result<()>,
        path: &[u8],
    ) -> Result<bool, HostError> {
        // Root in a user namespace holds CAP_CHOWN and still cannot give a node an owner the
        // namespace maps to no id, which the kernel answers with EINVAL.
        let what = match result {
            Ok(()) => return Ok(true),
            Err(e) if forbidden(e) => "an owner other than this process's needs CAP_CHOWN to set",
            Err(rustix::io::Errno::INVAL) => {
                "an owner this user namespace maps to no id cannot be set"
            }
            Err(e) => return Err(self.io(path, e.into())),
        };
        if !self.sink.skip_privileged {
            return Err(HostError::Unprivileged {
                path: path.to_vec(),
                what,
            });
        }
        self.report.ownership_dropped = true;
        Ok(false)
    }

    /// Set the extended attributes of what cannot be opened.
    ///
    /// It is the call here that takes a path rather than a handle: an `O_PATH` handle is not
    /// one `fsetxattr` takes, and Linux has no `setxattr` that takes one before 6.13. The path
    /// is the handle's own name in `/proc`, which the kernel resolves to the node the handle
    /// refers to, a symbolic link itself rather than what it points at.
    fn set_xattrs_on_pin(
        &mut self,
        pin: &Pin,
        xattrs: &[&Xattr],
        path: &[u8],
    ) -> Result<(), HostError> {
        if xattrs.is_empty() {
            return Ok(());
        }
        let node = fd_path(&pin.fd);
        for xattr in xattrs {
            let result = rustix::fs::setxattr(
                &node,
                &xattr.name[..],
                &xattr.value,
                rustix::fs::XattrFlags::empty(),
            );
            self.took_xattr(result, path, xattr, Holder::Other)?;
        }
        Ok(())
    }

    /// The same through an open handle, which is what a regular file and a directory take.
    fn set_xattrs_on_fd(
        &mut self,
        fd: &OwnedFd,
        xattrs: &[&Xattr],
        path: &[u8],
        holder: Holder,
    ) -> Result<(), HostError> {
        for xattr in xattrs {
            let result = rustix::fs::fsetxattr(
                fd,
                &xattr.name[..],
                &xattr.value,
                rustix::fs::XattrFlags::empty(),
            );
            self.took_xattr(result, path, xattr, holder)?;
        }
        Ok(())
    }

    /// Judge one extended-attribute call, exactly as [`took_ownership`](Self::took_ownership)
    /// judges one ownership call.
    ///
    /// The `security` and `trusted` namespaces are the host's to write, not an ordinary
    /// process's: a root filesystem carries `security.capability` on the binaries that hold
    /// one and `security.selinux` throughout when it is labelled, so an unprivileged
    /// extraction meets a refusal here on trees that are otherwise entirely reproducible.
    ///
    /// Two refusals arrive as the same errno and are not that. The kernel restricts a
    /// `user.*` attribute to a regular file or a directory, and a default POSIX ACL to a
    /// directory, by the *type* of what they are set on rather than by who is setting it —
    /// so on a symbolic link or a device node, and for the ACL on a regular file, they fail
    /// identically for root. Reported as a missing privilege they would name a namespace the
    /// attribute is not in and prescribe a privilege that would not help, so they are told
    /// apart here, by the attribute and by the kind of node `holder` is. They are the
    /// destination's rule rather than the process's, and go with
    /// [`DirectorySink::skip_unsupported`].
    ///
    /// So does `EOPNOTSUPP`, the answer to a name in no namespace this host knows and to any
    /// name on a destination that holds no attributes, and so do `E2BIG`, `ENOSPC` and
    /// `ERANGE`, the answers to a value larger than the kernel takes for one attribute, than
    /// the room the destination keeps for a node's attributes, or than a limit of its own:
    /// no privilege changes any of them.
    ///
    /// A POSIX ACL the host refuses is first asked whether it is one. A value that does not
    /// decode is the image's, whatever errno the host answered it with (`EINVAL` for a list
    /// that breaks a rule, `EOPNOTSUPP` for a version it does not know; observed, Linux 7.2
    /// on ext4), and is [`HostError::Acl`].
    ///
    /// `EINVAL` for a value that names an id is the answer of a user namespace that does not
    /// map it, as it is for an owner, and goes with [`DirectorySink::skip_privileged`] as an
    /// owner does.
    fn took_xattr(
        &mut self,
        result: rustix::io::Result<()>,
        path: &[u8],
        xattr: &Xattr,
        holder: Holder,
    ) -> Result<(), HostError> {
        let name = &xattr.name[..];
        if result.is_err()
            && is_acl(name)
            && let Err(source) = crate::acl::Acl::decode(&xattr.value)
        {
            return Err(HostError::Acl {
                path: under_root(&self.sink.root_path, path),
                source,
            });
        }
        let unprivileged = match result {
            Err(e) if forbidden(e) && !holder.refuses(name) => Some(
                "an extended attribute in the security or trusted namespace needs privilege to set",
            ),
            Err(rustix::io::Errno::INVAL) => unmappable(xattr),
            _ => None,
        };
        if let Some(what) = unprivileged {
            if !self.sink.skip_privileged {
                return Err(HostError::Unprivileged {
                    path: path.to_vec(),
                    what,
                });
            }
            self.note_dropped_xattr(name);
            return Ok(());
        }
        let why = match result {
            Ok(()) => return Ok(()),
            Err(e) if forbidden(e) => "it holds this attribute only on other kinds of node",
            Err(rustix::io::Errno::OPNOTSUPP) => {
                "the destination holds no attribute in this namespace"
            }
            // Past the kernel's ceiling for one value, past the room the destination keeps
            // for a node's attributes, or past a limit of the destination's own.
            Err(
                rustix::io::Errno::TOOBIG | rustix::io::Errno::NOSPC | rustix::io::Errno::RANGE,
            ) => "the destination holds no attribute this large",
            Err(e) => return Err(self.io(path, e.into())),
        };
        if !self.sink.skip_unsupported {
            return Err(HostError::UnsupportedAttribute {
                path: path.to_vec(),
                name: name.to_vec(),
                why,
            });
        }
        self.note_dropped_xattr(name);
        Ok(())
    }

    /// Record an attribute name this run left out, once, up to the ceiling the report holds
    /// itself to.
    fn note_dropped_xattr(&mut self, name: &[u8]) {
        let dropped = &mut self.report.dropped_xattrs;
        if dropped.iter().any(|seen| seen == name) {
            return;
        }
        if dropped.len() < ExtractReport::MAX_DROPPED_XATTRS {
            dropped.push(name.to_vec());
        } else {
            self.report.more_dropped_xattrs = true;
        }
    }

    /// Judge a create call the destination refused: an error naming the entry, or — for a
    /// name longer than the destination takes, under [`DirectorySink::skip_unsupported`] —
    /// the entry recorded as skipped, after which the caller writes nothing for it.
    ///
    /// `ENAMETOOLONG` is the destination's own limit and no privilege changes it, so it is the
    /// one refusal here an opt-in can step past. `what` names what was too long: a symbolic
    /// link's target is held to a limit of the destination's as well, and the host answers
    /// both alike.
    fn refused_name(
        &mut self,
        e: rustix::io::Errno,
        path: &[u8],
        what: &'static str,
    ) -> Result<(), HostError> {
        if e != rustix::io::Errno::NAMETOOLONG {
            return Err(self.io(path, e.into()));
        }
        if !self.sink.skip_unsupported {
            return Err(HostError::NameTooLong {
                path: path.to_vec(),
                what,
            });
        }
        self.note_skipped(path);
        Ok(())
    }

    /// Record a path this run left out, up to the ceiling the report holds itself to.
    fn note_skipped(&mut self, path: &[u8]) {
        if self.report.skipped.len() < ExtractReport::MAX_SKIPPED {
            self.report.skipped.push(path.to_vec());
        } else {
            self.report.more_skipped = true;
        }
    }

    /// An I/O failure against the destination, named by the host path it was writing.
    fn io(&self, path: &[u8], source: std::io::Error) -> HostError {
        HostError::Io {
            path: under_root(&self.sink.root_path, path),
            source,
        }
    }
}

/// What one entry left behind to set its metadata through.
enum Made {
    /// Nothing: the directory's handle is on the stack, and its metadata waits for its
    /// children.
    Directory,
    /// A regular file, through the handle that wrote it.
    File(OwnedFd),
    /// A symbolic link.
    Symlink(Pin),
    /// A device node, a FIFO, or a socket.
    Node(Pin),
}

/// A node that cannot be opened, held by an `O_PATH` handle, and what it was found to be.
struct Pin {
    fd: OwnedFd,
    stat: rustix::fs::Stat,
}

/// The kinds of node the kernel's rules about attributes tell apart.
#[derive(Clone, Copy)]
enum Holder {
    Directory,
    /// A regular file.
    File,
    /// A symbolic link, a device node, a FIFO or a socket.
    Other,
}

impl Holder {
    /// Whether no node of this kind holds the attribute `name`, whoever sets it: a default
    /// POSIX ACL on anything but a directory, and a `user.*` attribute on anything but a
    /// directory or a regular file.
    fn refuses(self, name: &[u8]) -> bool {
        match self {
            Holder::Directory => false,
            Holder::File => name == crate::acl::Acl::DEFAULT_NAME,
            Holder::Other => name == crate::acl::Acl::DEFAULT_NAME || name.starts_with(b"user."),
        }
    }
}

/// Whether a failure is the host declining for want of a privilege.
fn forbidden(e: rustix::io::Errno) -> bool {
    e == rustix::io::Errno::PERM || e == rustix::io::Errno::ACCESS
}

/// Whether the directory `fd` refers to holds nothing.
///
/// Listed through the handle rather than through the name it was opened by, so the directory
/// found empty is the one the sink goes on to write into. Every directory holds `.` and `..`
/// and neither is something in it.
///
/// Reading a directory stream from a handle asks for search permission on the directory,
/// which is what every write through that handle asks for as well — so this requires nothing
/// of a destination that the extraction does not already require.
fn is_empty_dir(fd: &OwnedFd) -> rustix::io::Result<bool> {
    for entry in rustix::fs::Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A path's parent and its final component, with the component checked to be one a directory
/// can hold.
///
/// `/etc/hostname` is `/etc` and `hostname`; a top-level `/etc` is the empty parent — which
/// is the destination itself — and `etc`.
fn split(path: &[u8]) -> Result<(&[u8], &[u8]), HostError> {
    let cut = path
        .iter()
        .rposition(|&b| b == b'/')
        .ok_or_else(|| HostError::HostileName {
            path: path.to_vec(),
        })?;
    let (parent, name) = (&path[..cut], &path[cut + 1..]);
    check_name(name, path)?;
    Ok((parent, name))
}

/// Refuse a name a directory could not hold, so nothing the image says can reach a place the
/// destination does not contain.
///
/// The rule is [`is_hostile_component`], the same one a FAT volume's reader resolves names
/// under: a separator would traverse, `..` would ascend, `.` would name the directory itself,
/// a NUL would truncate the name a syscall receives, and an empty name is not a name. It is
/// asked here as well as where the image was read because a destination must not depend on
/// which reader filled the tree it is writing.
fn check_name(name: &[u8], path: &[u8]) -> Result<(), HostError> {
    if !is_hostile_component(name) {
        return Ok(());
    }
    Err(HostError::HostileName {
        path: path.to_vec(),
    })
}

/// An image path or name as an [`OsStr`](std::ffi::OsStr): the bytes themselves, since a path
/// on this host is bytes too.
fn display(bytes: &[u8]) -> &Path {
    use std::os::unix::ffi::OsStrExt;
    Path::new(std::ffi::OsStr::from_bytes(bytes))
}

/// The host path an image path names inside the destination.
///
/// An image path is absolute in the filesystem it came from, and joining an absolute path onto
/// a base discards the base — so the components are pushed one at a time and the destination
/// stays what every path this produces is under. A message naming `/etc/hostname` would say an
/// extraction touched the host's own file; the one that names `<destination>/etc/hostname` says
/// where it actually wrote.
fn under_root(root: &Path, path: &[u8]) -> PathBuf {
    let mut out = root.to_path_buf();
    for component in canonical_parts(path) {
        out.push(display(component));
    }
    out
}

/// A node's attributes split into its POSIX ACLs and the rest, in the order each keeps.
///
/// A node takes its other attributes before its mode and its ACLs after. The kernel requires
/// write permission on a node to set a `user.*` attribute, which a node created writable has
/// and a recorded mode of `0444` takes away. A `chmod` rewrites an access ACL's mask entry,
/// so an ACL set before the mode would not be the one the image records. And
/// `security.capability` is set after the owner, since a change of owner clears it.
fn split_acls(xattrs: &[Xattr]) -> (Vec<&Xattr>, Vec<&Xattr>) {
    xattrs.iter().partition(|x| is_acl(&x.name))
}

/// The mode a node takes ahead of `acls`, its POSIX ACLs: `mode`, with the group bits no more
/// than the owning group has under the access ACL, where there is one.
///
/// Under an access ACL a mode's group bits are the list's mask, which bounds every user and
/// group it names, and what the owning group has is an entry of the list. A node left with the
/// mask and no list would give its group what the list gave the ones it named. A host that takes
/// the list makes the group bits the mask again as it does.
fn without_list(mode: Mode, acls: &[&Xattr]) -> Mode {
    use crate::acl::Acl;
    let list = acls
        .iter()
        .find(|x| x.name == Acl::ACCESS_NAME)
        .and_then(|x| Acl::decode(&x.value).ok().flatten());
    match list {
        Some(list) => {
            let group = Mode::from_bits_retain(u32::from(list.owning_group() << 3));
            mode.difference(Mode::RWXG.difference(group))
        }
        None => mode,
    }
}

/// Whether the attribute `name` is a POSIX ACL, as this host spells one.
fn is_acl(name: &[u8]) -> bool {
    name == crate::acl::Acl::ACCESS_NAME || name == crate::acl::Acl::DEFAULT_NAME
}

/// The permission and set-user/group/sticky bits of a recorded mode.
fn mode_of(meta: &Metadata) -> Mode {
    Mode::from_bits_retain(u32::from(meta.mode & 0o7777))
}

/// The owner a recorded inode names, or `None` for one no host id can be set to.
///
/// A `chown` takes `-1` to mean "leave this one alone", so an id of all ones is not an id at
/// all — there is no call that sets it. An image recording one is refused rather than given
/// an owner it does not name.
fn owner_of(meta: &Metadata, path: &[u8]) -> Result<(Uid, Gid), HostError> {
    if meta.uid == u32::MAX || meta.gid == u32::MAX {
        return Err(HostError::UnrepresentableOwner {
            path: path.to_vec(),
            uid: meta.uid,
            gid: meta.gid,
        });
    }
    Ok((Uid::from_raw(meta.uid), Gid::from_raw(meta.gid)))
}

/// The two times a host lets a caller set. An inode's change time is the kernel's own, and no
/// extraction can carry it.
fn times_of(meta: &Metadata) -> Timestamps {
    Timestamps {
        last_access: timespec(meta.atime),
        last_modification: timespec(meta.mtime),
    }
}

/// One recorded time as the instant it names: whole seconds, and a fraction below one.
///
/// A filesystem's stored fraction need not divide a second — ext4's is a thirty-bit field —
/// so an image this crate did not write can name more nanoseconds than a second holds, which
/// `utimensat` refuses outright. The excess is carried into the seconds, so the time set is
/// the instant the two fields describe, and the time read back is compared with that instant.
fn instant(t: Timestamp) -> (i64, u32) {
    let carry = i64::from(t.nanos / Timestamp::NANOS_PER_SEC);
    (
        t.secs.saturating_add(carry),
        t.nanos % Timestamp::NANOS_PER_SEC,
    )
}

/// One recorded time as the host takes it.
fn timespec(t: Timestamp) -> Timespec {
    let (tv_sec, nanos) = instant(t);
    Timespec {
        tv_sec,
        // Below a second, so it is exact at every width the host spells this field in.
        tv_nsec: nanos as _,
    }
}

/// The access and modification times a node holds, as the host reports them.
///
/// Each field's width is the platform's own, and each is read into the one pair of widths the
/// recorded times are compared in: the seconds are signed on every platform, and the fraction
/// is below a second.
fn held_times(stat: &rustix::fs::Stat) -> [(i64, u32); 2] {
    [
        (stat.st_atime as _, stat.st_atime_nsec as _),
        (stat.st_mtime as _, stat.st_mtime_nsec as _),
    ]
}

impl From<TreeError> for HostError {
    fn from(source: TreeError) -> Self {
        Self::Read { source }
    }
}

/// What `xattr` names that a user namespace may map to no id, or [`None`] for one that names no
/// id: a POSIX ACL with an entry for a user or a group, or a file capability naming the user
/// who is root where it holds.
///
/// The kernel answers either with `EINVAL` where the namespace does not map the id (observed,
/// Linux 7.2). The capability is the third revision of the value capabilities(7) describes,
/// 24 bytes with the revision in the top byte of the first word and the user in the last word.
fn unmappable(xattr: &Xattr) -> Option<&'static str> {
    use crate::acl::{Acl, AclQualifier};
    let value = &xattr.value[..];
    if is_acl(&xattr.name) {
        let list = Acl::decode(value).ok()??;
        return list
            .entries()
            .iter()
            .any(|entry| matches!(entry.who, AclQualifier::User(_) | AclQualifier::Group(_)))
            .then_some(
                "an ACL naming a user or a group this user namespace maps to no id cannot be set",
            );
    }
    (xattr.name == b"security.capability" && value.len() == 24 && value[3] == 3).then_some(
        "a file capability held to a user this user namespace maps to no id cannot be set",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One run of a sink, for the tests that judge a single answer the host gave.
    fn extraction(sink: &DirectorySink) -> Extraction<'_> {
        Extraction {
            sink,
            superuser: false,
            report: ExtractReport::default(),
            bad: RangesMet::new(),
            named: FirstNames::new(),
            open: Vec::new(),
            held: Vec::new(),
            left_out: None,
            window: Vec::new(),
            budget: Budget::new(sink.budget),
        }
    }

    /// An attribute of `name` holding nothing.
    fn named(name: &[u8]) -> Xattr {
        Xattr {
            name: name.to_vec(),
            value: Vec::new(),
        }
    }

    #[test]
    fn an_acl_the_host_refuses_that_is_no_acl_is_the_images_fault_by_name() {
        use crate::acl::{Acl, AclError};
        use rustix::io::Errno;
        let host = tempfile::tempdir().expect("temp dir");
        let sink = DirectorySink::new(host.path()).expect("an empty destination");
        // A list of an owner and nothing else, and one of a version no host knows: what the
        // kernel answers `EINVAL` and `EOPNOTSUPP` to.
        let lone_owner = [&[2u8, 0, 0, 0][..], &[1, 0, 7, 0, 0xFF, 0xFF, 0xFF, 0xFF]].concat();
        let unknown_version = vec![3u8, 0, 0, 0];
        for (value, errno) in [
            (lone_owner, Errno::INVAL),
            (unknown_version, Errno::OPNOTSUPP),
        ] {
            assert!(Acl::decode(&value).is_err(), "the fixture is no list");
            for name in [Acl::ACCESS_NAME, Acl::DEFAULT_NAME] {
                let xattr = Xattr {
                    name: name.to_vec(),
                    value: value.clone(),
                };
                let mut run = extraction(&sink);
                let refused = run.took_xattr(Err(errno), b"/f", &xattr, Holder::Directory);
                assert!(
                    matches!(
                        &refused,
                        Err(HostError::Acl { path, source })
                            if *path == host.path().join("f")
                                && !matches!(source, AclError::UndefinedId { .. })
                    ),
                    "{refused:?}"
                );
                // The same bytes under another name are an attribute like any other.
                let other = Xattr {
                    name: b"user.acl".to_vec(),
                    value: value.clone(),
                };
                let refused = run.took_xattr(Err(Errno::INVAL), b"/f", &other, Holder::Directory);
                assert!(matches!(refused, Err(HostError::Io { .. })), "{refused:?}");
            }
        }
        // A list that decodes and the host still refuses is the host's answer.
        let mut run = extraction(&sink);
        let refused = run.took_xattr(
            Err(Errno::INVAL),
            b"/f",
            &named(Acl::ACCESS_NAME),
            Holder::File,
        );
        assert!(matches!(refused, Err(HostError::Io { .. })), "{refused:?}");
    }

    #[test]
    fn a_file_keeps_its_set_id_bits_where_the_superuser_applied_its_owner_and_nowhere_else() {
        use crate::Timestamp;
        let host = tempfile::tempdir().expect("temp dir");
        let sink = DirectorySink::new(host.path()).expect("an empty destination");
        let meta = Metadata::new(0o6755, Timestamp::from_secs(0));
        for superuser in [false, true] {
            for owned in [false, true] {
                let mut run = extraction(&sink);
                run.superuser = superuser;
                let file = run.applied_mode(&meta, owned, false, b"/f");
                let dropped = run
                    .report
                    .fidelity
                    .count(Direction::Dropped, Property::SpecialBits);
                let kept = superuser && owned;
                assert_eq!(
                    (file.bits() & 0o7777, dropped),
                    if kept { (0o6755, 0) } else { (0o755, 1) },
                    "superuser {superuser}, owner applied {owned}"
                );
                // A directory's set-group-ID runs nothing, and stays.
                let dir = run.applied_mode(&meta, owned, true, b"/d");
                assert_eq!(dir.bits() & 0o7777, 0o6755);
                // And a mode with neither bit is the recorded one.
                let plain = Metadata::new(0o1755, Timestamp::from_secs(0));
                let mode = run.applied_mode(&plain, owned, false, b"/p");
                assert_eq!(mode.bits() & 0o7777, 0o1755);
                let after = run
                    .report
                    .fidelity
                    .count(Direction::Dropped, Property::SpecialBits);
                assert_eq!(after, dropped);
            }
        }
    }

    #[test]
    fn an_owner_the_user_namespace_does_not_map_is_a_privilege_the_run_lacks() {
        // Root in a user namespace holds CAP_CHOWN, and the kernel answers EINVAL for an owner
        // the namespace maps to no id: the owner cannot be set here, as without the privilege.
        let host = tempfile::tempdir().expect("temp dir");
        for refusal in [rustix::io::Errno::PERM, rustix::io::Errno::INVAL] {
            let strict = DirectorySink::new(host.path()).expect("an empty destination");
            let mut run = extraction(&strict);
            assert!(
                matches!(
                    run.took_ownership(Err(refusal), b"/file"),
                    Err(HostError::Unprivileged { .. })
                ),
                "{refusal:?}"
            );
            let lenient = DirectorySink::new(host.path())
                .expect("an empty destination")
                .skip_privileged();
            let mut run = extraction(&lenient);
            run.took_ownership(Err(refusal), b"/file")
                .expect("left to the process that wrote it");
            assert!(run.report.ownership_dropped, "{refusal:?}");
        }
    }

    /// The variable that tells [`an_id_in_an_attribute_the_user_namespace_does_not_map`] it is the
    /// copy running inside the namespace.
    const UNMAPPED_ATTRIBUTE: &str = "FERROSYS_TEST_UNMAPPED_ATTRIBUTE";

    #[test]
    fn an_id_in_an_attribute_the_user_namespace_does_not_map() {
        use crate::acl::{Acl, AclEntry, AclQualifier};
        if std::env::var_os(UNMAPPED_ATTRIBUTE).is_none() {
            crate::host::tests::inside_a_user_namespace(
                "host::sink::tests::an_id_in_an_attribute_the_user_namespace_does_not_map",
                UNMAPPED_ATTRIBUTE,
                std::ffi::OsStr::new("1"),
            );
            return;
        }

        // Inside, where one id is mapped and it is root's.
        let entry = |who, perm| AclEntry { who, perm };
        let list = |named: Option<AclQualifier>| {
            let mut entries = vec![
                entry(AclQualifier::UserObj, 7),
                entry(AclQualifier::GroupObj, 5),
                entry(AclQualifier::Mask, 5),
                entry(AclQualifier::Other, 0),
            ];
            entries.extend(named.map(|who| entry(who, 4)));
            Acl::new(entries).expect("a well-formed ACL").encode()
        };
        // Revision 3, no capability of any kind, held to user 4242.
        let mut capability = vec![0u8; 24];
        capability[3] = 3;
        capability[20..].copy_from_slice(&4242u32.to_le_bytes());

        let access = Acl::ACCESS_NAME;
        let default = Acl::DEFAULT_NAME;
        let user = AclQualifier::User(4242);
        let group = AclQualifier::Group(4242);
        let rows = [
            (access, list(None), true),
            (default, list(None), true),
            (access, list(Some(AclQualifier::User(0))), true),
            (default, list(Some(AclQualifier::Group(0))), true),
            (access, list(Some(user)), false),
            (default, list(Some(user)), false),
            (access, list(Some(group)), false),
            (default, list(Some(group)), false),
            (b"security.capability", capability, false),
        ];
        for (name, value, held) in rows {
            let xattr = Xattr {
                name: name.to_vec(),
                value,
            };
            let shown = String::from_utf8_lossy(name).into_owned();
            let judge = |sink: DirectorySink| {
                let mut run = extraction(&sink);
                let (fd, holder) = if name == default {
                    let dir = rustix::fs::open(
                        sink.root_path.as_path(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    );
                    (dir.expect("the destination"), Holder::Directory)
                } else {
                    let file = std::fs::File::create(sink.root_path.join("f")).expect("a file");
                    (OwnedFd::from(file), Holder::File)
                };
                let set = run.set_xattrs_on_fd(&fd, &[&xattr], b"/f", holder);
                (set, run.report.dropped_xattrs)
            };
            let host = tempfile::tempdir().expect("temp dir");
            let sink = || DirectorySink::new(host.path()).expect("an empty destination");
            let lenient = sink().skip_privileged();
            let (set, dropped) = judge(sink());
            assert!(dropped.is_empty(), "{shown}: {dropped:?}");
            if held {
                assert!(set.is_ok(), "{shown}: {set:?}");
                continue;
            }
            let said = match set {
                Err(HostError::Unprivileged { what, .. }) => what,
                other => panic!("{shown}: {other:?}"),
            };
            assert!(said.contains("user namespace"), "{shown}: {said}");
            // The opt-in an owner no id is mapped for goes with leaves the attribute out.
            let (set, dropped) = judge(lenient);
            assert!(set.is_ok(), "{shown}: {set:?}");
            assert_eq!(dropped, [name.to_vec()], "{shown}");
        }
    }

    #[test]
    fn a_node_left_without_its_acl_gives_its_group_what_the_list_did() {
        use crate::acl::{Acl, AclEntry, AclQualifier};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        const DROPPED_LIST: &str = "FERROSYS_TEST_DROPPED_LIST";
        let entry = |who, perm| AclEntry { who, perm };
        // An access list naming `who`, the owning group's entry and the mask as given.
        let list = |who, group, mask| Xattr {
            name: Acl::ACCESS_NAME.to_vec(),
            value: Acl::new(vec![
                entry(AclQualifier::UserObj, 6),
                entry(who, 7),
                entry(AclQualifier::GroupObj, group),
                entry(AclQualifier::Mask, mask),
                entry(AclQualifier::Other, 0),
            ])
            .expect("a well-formed ACL")
            .encode(),
        };
        // The owning group's entry, the mask a mode's group bits are, and what is left of them:
        // the entry within the mask, as `setfacl -b` leaves it (observed, 2.3).
        let rows = [(0, 7, 0), (7, 4, 4), (6, 6, 6), (5, 6, 4)];
        let named = AclQualifier::User(4242);
        for (group, mask, left) in rows {
            let mode = Mode::from_bits_retain(0o3600 | (mask << 3));
            let list = list(named, group, mask as u16);
            assert_eq!(
                without_list(mode, &[&list]).bits(),
                0o3600 | (left << 3),
                "{group:o} within {mask:o}"
            );
        }
        // No list, and one that states none, are the mode as it is recorded. So is a default
        // list, which says nothing of the directory it is on.
        let mode = Mode::from_bits_retain(0o670);
        assert_eq!(without_list(mode, &[]), mode);
        assert_eq!(without_list(mode, &[&self::named(Acl::ACCESS_NAME)]), mode);
        let mut default = list(named, 0, 7);
        default.name = Acl::DEFAULT_NAME.to_vec();
        assert_eq!(without_list(mode, &[&default]), mode);

        // A user namespace refuses a list naming an id it does not map, for each way a node is
        // finished, and takes one naming an id it does.
        if std::env::var_os(DROPPED_LIST).is_none() {
            crate::host::tests::inside_a_user_namespace(
                "host::sink::tests::a_node_left_without_its_acl_gives_its_group_what_the_list_did",
                DROPPED_LIST,
                std::ffi::OsStr::new("1"),
            );
            return;
        }
        let host = tempfile::tempdir().expect("temp dir");
        let sink = DirectorySink::new(host.path())
            .expect("an empty destination")
            .skip_privileged();
        let mut run = extraction(&sink);
        open_root(&mut run);
        for (who, held) in [(named, false), (AclQualifier::User(0), true)] {
            let xattrs = [list(who, 0, 7)];
            let mut meta = Metadata::new(0o670, Timestamp::from_secs(0));
            (meta.uid, meta.gid) = (0, 0);

            let file = host.path().join(format!("file-{held}"));
            let fd = OwnedFd::from(std::fs::File::create(&file).expect("a file"));
            run.finish_fd(&fd, &meta, &xattrs, b"/file", false)
                .expect("finished");
            let dir = host.path().join(format!("dir-{held}"));
            std::fs::create_dir(&dir).expect("a directory");
            let fd = OwnedFd::from(std::fs::File::open(&dir).expect("the directory"));
            run.finish_fd(&fd, &meta, &xattrs, b"/dir", true)
                .expect("finished");
            let name = format!("fifo-{held}");
            let fifo = host.path().join(&name);
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                FileType::Fifo,
                Mode::from_bits_retain(0o600),
                0,
            )
            .expect("a FIFO");
            let pin = run
                .pin(name.as_bytes(), FileType::Fifo, b"/fifo")
                .expect("the FIFO made");
            run.finish_pinned(&pin, &meta, &xattrs, b"/fifo", false)
                .expect("finished");

            for path in [&file, &dir, &fifo] {
                let at = std::fs::symlink_metadata(path).expect("made");
                assert_eq!((at.uid(), at.gid()), (0, 0));
                // A list the host takes makes the group bits its mask.
                let want = if held { 0o670 } else { 0o600 };
                assert_eq!(at.permissions().mode() & 0o7777, want, "{}", path.display());
            }
        }
        assert_eq!(run.report.dropped_xattrs, [Acl::ACCESS_NAME.to_vec()]);
    }

    /// The destination's own directory on a run's stack, where a walk begins.
    fn open_root(run: &mut Extraction<'_>) {
        let fd = rustix::fs::openat(
            &run.sink.root,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the destination");
        run.open.push(OpenDir {
            path: Vec::new(),
            fd,
            meta: Metadata::new(0o755, Timestamp::from_secs(0)),
            xattrs: Vec::new(),
        });
    }

    #[test]
    fn a_node_whose_name_another_process_took_is_refused_or_changed_where_it_is() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        // What a process that can write into the destination does to a run: it takes the name
        // of a node the run has just made, for something the run's privileges reach and its own
        // do not. Taken before the run holds the node, the name is refused; taken after, it is
        // the node that changes and not what holds its name.
        let host = tempfile::tempdir().expect("temp dir");
        let out = host.path().join("out");
        std::fs::create_dir(&out).expect("the destination");
        let sink = DirectorySink::new(&out).expect("an empty destination");
        let mut run = extraction(&sink);
        // The run the scenario is about is the superuser's, which writes every recorded bit.
        run.superuser = true;
        open_root(&mut run);

        let victim = host.path().join("victim");
        std::fs::write(&victim, b"").expect("a file outside the destination");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let before = std::fs::metadata(&victim).expect("its metadata");
        let fifo = |run: &Extraction<'_>, name: &str| {
            rustix::fs::mknodat(run.dir(), name, FileType::Fifo, BUILDING_NODE, 0).expect("a FIFO");
        };

        // Before: a symbolic link, another kind of node, and another name for a FIFO of
        // somebody else's.
        fifo(&run, "elsewhere");
        for swap in ["link", "file", "second"] {
            fifo(&run, "node");
            std::fs::remove_file(out.join("node")).expect("take the name");
            match swap {
                "link" => std::os::unix::fs::symlink(&victim, out.join("node")),
                "file" => std::fs::write(out.join("node"), b""),
                _ => std::fs::hard_link(out.join("elsewhere"), out.join("node")),
            }
            .expect("put something else there");
            assert!(
                matches!(
                    run.pin(b"node", FileType::Fifo, b"/node"),
                    Err(HostError::Replaced { path }) if path == out.join("node")
                ),
                "{swap}"
            );
            std::fs::remove_file(out.join("node")).expect("clear the name");
        }

        // After.
        fifo(&run, "node");
        let pin = run
            .pin(b"node", FileType::Fifo, b"/node")
            .expect("the node just made");
        std::fs::rename(out.join("node"), out.join("moved")).expect("move the node");
        std::os::unix::fs::symlink(&victim, out.join("node")).expect("take its name");
        let id = |path: &Path| {
            let held = std::fs::symlink_metadata(path).expect("metadata");
            (held.uid(), held.gid())
        };
        let (uid, gid) = id(&out.join("moved"));
        let meta = Metadata::new(0o4640, Timestamp::from_secs(1_600_000_000)).owned_by(uid, gid);
        run.finish_pinned(&pin, &meta, &[], b"/node", false)
            .expect("the node, under the name it moved to");
        let moved = std::fs::symlink_metadata(out.join("moved")).expect("the node");
        assert_eq!(moved.mode() & 0o7777, 0o4640);
        assert_eq!(moved.mtime(), 1_600_000_000);
        let after = std::fs::metadata(&victim).expect("its metadata");
        assert_eq!(
            (
                after.mode(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime_nsec()
            ),
            (
                before.mode(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime_nsec()
            ),
            "what the name leads to is as it was"
        );

        // And a symbolic link, whose own times are set and not those of what it names.
        rustix::fs::symlinkat(victim.as_path(), run.dir(), "link").expect("a link");
        let pin = run
            .pin(b"link", FileType::Symlink, b"/link")
            .expect("the link just made");
        let meta = Metadata::new(0o777, Timestamp::from_secs(1_500_000_000)).owned_by(uid, gid);
        run.finish_pinned(&pin, &meta, &[], b"/link", true)
            .expect("the link itself");
        let link = std::fs::symlink_metadata(out.join("link")).expect("the link");
        assert_eq!(link.mtime(), 1_500_000_000);
        let after = std::fs::metadata(&victim).expect("its metadata");
        assert_eq!(
            (after.mtime(), after.ctime_nsec()),
            (before.mtime(), before.ctime_nsec())
        );
    }

    #[test]
    fn a_node_the_host_made_as_another_device_is_taken_out_again() {
        // Making a device node takes a privilege, so this asks the read-back of a node any
        // process can make: a FIFO carries no device number, so read back against one it is
        // a node the host made as another device than the one asked for.
        let host = tempfile::tempdir().expect("temp dir");
        let wanted = rustix::fs::makedev(255, 16_777_215);
        for skip in [false, true] {
            let sink = DirectorySink::new(host.path()).expect("an empty destination");
            let sink = if skip { sink.skip_unsupported() } else { sink };
            let mut run = extraction(&sink);
            open_root(&mut run);
            rustix::fs::mknodat(
                run.dir(),
                "node",
                FileType::Fifo,
                Mode::from_bits_retain(0o600),
                0,
            )
            .expect("a FIFO");
            let pin = run
                .pin(b"node", FileType::Fifo, b"/node")
                .expect("the node just made");
            let held = run.held_device(&pin, b"node", b"/node", wanted);
            if skip {
                assert!(!held.expect("left out on request"));
                assert_eq!(run.report.skipped, vec![b"/node".to_vec()]);
            } else {
                assert!(matches!(
                    held,
                    Err(HostError::UnrepresentableDevice {
                        major: 255,
                        minor: 16_777_215,
                        ..
                    })
                ));
            }
            assert!(
                !host.path().join("node").exists(),
                "the node made as another device is not left behind"
            );
        }
    }

    #[test]
    fn a_time_the_destination_holds_as_another_is_refused_or_named() {
        // Which times a destination keeps is its own: a range, and a fraction. The node is read
        // back once its times are set, and these are the answers that read-back can give.
        let host = tempfile::tempdir().expect("temp dir");
        let recorded = Metadata::new(0o644, Timestamp::from_secs(-2_208_988_805));
        let held = [(-2_147_483_648, 0), (-2_208_988_805, 0)];
        let sink = DirectorySink::new(host.path()).expect("an empty destination");
        let mut run = extraction(&sink);
        assert!(matches!(
            run.took_times(&recorded, held, b"/old"),
            Err(HostError::TimeNotHeld {
                which: "access",
                ..
            })
        ));
        let sink = DirectorySink::new(host.path())
            .expect("an empty destination")
            .skip_unsupported();
        let mut run = extraction(&sink);
        run.took_times(&recorded, held, b"/old")
            .expect("kept as held on request");
        assert_eq!(run.report.times_not_held, vec![b"/old".to_vec()]);
        // A fraction cut, and a fraction past a second carried into the seconds it names:
        // the first is another time, the second is the same one.
        let fine = Metadata::new(
            0o644,
            Timestamp {
                secs: 10,
                nanos: 123_456_789,
            },
        );
        assert!(
            run.took_times(&fine, [(10, 123_456_000); 2], b"/fine")
                .is_ok()
        );
        assert_eq!(run.report.times_not_held.len(), 2);
        let carried = Metadata::new(
            0o644,
            Timestamp {
                secs: 10,
                nanos: 1_500_000_000,
            },
        );
        run.took_times(&carried, [(11, 500_000_000); 2], b"/carried")
            .expect("the same instant");
        assert_eq!(run.report.times_not_held.len(), 2);
    }

    #[test]
    fn an_attribute_too_large_for_the_destination_is_the_destinations_refusal() {
        // A value past the kernel's ceiling for one attribute, one the destination has no
        // room for, and one past a limit of the destination's own are each the destination
        // declining to hold it, whatever privilege the process has — the same refusal as an
        // attribute in no namespace the host knows.
        use rustix::io::Errno;
        let host = tempfile::tempdir().expect("temp dir");
        for errno in [Errno::TOOBIG, Errno::NOSPC, Errno::RANGE] {
            let sink = DirectorySink::new(host.path()).expect("an empty destination");
            let mut run = extraction(&sink);
            assert!(
                matches!(
                    run.took_xattr(Err(errno), b"/f", &named(b"user.big"), Holder::File),
                    Err(HostError::UnsupportedAttribute { .. })
                ),
                "{errno:?} is refused by name"
            );
            let sink = DirectorySink::new(host.path())
                .expect("an empty destination")
                .skip_unsupported();
            let mut run = extraction(&sink);
            run.took_xattr(Err(errno), b"/f", &named(b"user.big"), Holder::File)
                .expect("left out on request");
            assert_eq!(run.report.dropped_xattrs, vec![b"user.big".to_vec()]);
        }
        // A failure that is no rule of the destination's stays the failure it was.
        let sink = DirectorySink::new(host.path())
            .expect("an empty destination")
            .skip_unsupported();
        let mut run = extraction(&sink);
        assert!(matches!(
            run.took_xattr(Err(Errno::IO), b"/f", &named(b"user.big"), Holder::File),
            Err(HostError::Io { .. })
        ));
    }

    #[test]
    fn a_default_acl_on_a_file_is_the_destinations_refusal_rather_than_a_privilege() {
        // Set for real, on a file and a FIFO this process owns: the kernel answers with the
        // errno a missing privilege uses, for root as for anybody, since the list is one only
        // a directory holds.
        let host = tempfile::tempdir().expect("temp dir");
        let root = host.path().join("out");
        std::fs::create_dir(&root).expect("a destination");
        let entry = |who, perm| crate::acl::AclEntry { who, perm };
        let list = Xattr {
            name: crate::acl::Acl::DEFAULT_NAME.to_vec(),
            value: crate::acl::Acl::new(vec![
                entry(crate::acl::AclQualifier::UserObj, 7),
                entry(crate::acl::AclQualifier::GroupObj, 5),
                entry(crate::acl::AclQualifier::Other, 5),
            ])
            .expect("a list")
            .encode(),
        };
        let directory = OwnedFd::from(std::fs::File::open(&root).expect("the directory"));
        if rustix::fs::fsetxattr(
            &directory,
            crate::acl::Acl::DEFAULT_NAME,
            &list.value,
            rustix::fs::XattrFlags::empty(),
        )
        .is_err()
        {
            eprintln!("SKIPPED: {} holds no ACLs", root.display());
            return;
        }
        rustix::fs::fremovexattr(&directory, crate::acl::Acl::DEFAULT_NAME).expect("removed");
        let file = OwnedFd::from(std::fs::File::create(host.path().join("file")).expect("a file"));

        // As a run takes it, and leaving out either kind of refusal but not the other.
        let sink = || DirectorySink::new(&root).expect("an empty destination");
        for strict in [sink(), sink().skip_privileged()] {
            let mut run = extraction(&strict);
            assert!(matches!(
                run.set_xattrs_on_fd(&file, &[&list], b"/file", Holder::File),
                Err(HostError::UnsupportedAttribute { ref name, .. }) if *name == list.name
            ));
            assert!(run.report.dropped_xattrs.is_empty());
        }
        let lenient = sink().skip_unsupported();
        let mut run = extraction(&lenient);
        run.set_xattrs_on_fd(&file, &[&list], b"/file", Holder::File)
            .expect("left out on request");
        assert_eq!(run.report.dropped_xattrs, vec![list.name.clone()]);
        // On a directory it is an attribute like any other.
        let strict = sink();
        let mut run = extraction(&strict);
        run.set_xattrs_on_fd(&directory, &[&list], b"/", Holder::Directory)
            .expect("a directory holds it");
        assert!(run.report.dropped_xattrs.is_empty());
    }

    #[test]
    fn the_rules_that_go_by_the_kind_of_node_are_told_from_a_missing_privilege() {
        use rustix::io::Errno;
        let host = tempfile::tempdir().expect("temp dir");
        let sink = DirectorySink::new(host.path()).expect("an empty destination");
        let default = crate::acl::Acl::DEFAULT_NAME;
        for (holder, name, by_kind) in [
            (Holder::Directory, default, false),
            (Holder::Directory, b"user.note", false),
            (Holder::File, default, true),
            (Holder::File, b"user.note", false),
            (Holder::File, crate::acl::Acl::ACCESS_NAME, false),
            (Holder::Other, default, true),
            (Holder::Other, b"user.note", true),
            (Holder::Other, b"security.capability", false),
        ] {
            for errno in [Errno::PERM, Errno::ACCESS] {
                let mut run = extraction(&sink);
                let refused = run.took_xattr(Err(errno), b"/f", &named(name), holder);
                let what = String::from_utf8_lossy(name);
                if by_kind {
                    assert!(
                        matches!(refused, Err(HostError::UnsupportedAttribute { .. })),
                        "{what}: {refused:?}"
                    );
                } else {
                    assert!(
                        matches!(refused, Err(HostError::Unprivileged { .. })),
                        "{what}: {refused:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_image_path_lands_under_the_destination_rather_than_replacing_it() {
        let root = Path::new("/tmp/unpacked");
        // The case a plain join gets wrong: an absolute argument would discard the base and
        // name the host's own file.
        assert_eq!(
            under_root(root, b"/etc/hostname"),
            root.join("etc/hostname")
        );
        // The root of the image is the destination itself, spelled either way the walk
        // reaches it.
        assert_eq!(under_root(root, b"/"), root);
        assert_eq!(under_root(root, b""), root);
        // Repeated separators name no component, so they add none.
        assert_eq!(under_root(root, b"//var//log"), root.join("var/log"));
    }

    #[test]
    fn a_path_splits_into_the_directory_it_is_in_and_the_name_it_holds() {
        assert_eq!(
            split(b"/etc/hostname").unwrap(),
            (&b"/etc"[..], &b"hostname"[..])
        );
        // A top-level name's parent is the destination itself, which is the empty path.
        assert_eq!(split(b"/etc").unwrap(), (&b""[..], &b"etc"[..]));
    }

    #[test]
    fn a_name_that_could_leave_the_destination_is_refused() {
        // The walk filters these before a path is built, so nothing here reaches a
        // well-formed image. It is checked anyway, because the image is the input and this
        // is the check that makes a name inside the destination the only place a write can
        // land.
        for name in [&b".."[..], b".", b"", b"a/b", b"a\0b"] {
            assert!(
                matches!(check_name(name, b"/x"), Err(HostError::HostileName { .. })),
                "{name:?} must be refused"
            );
        }
        for name in [&b"etc"[..], b"..a", b"a..", b"...", b"\xff\xfe"] {
            assert!(check_name(name, b"/x").is_ok(), "{name:?} is a name");
        }
    }
}
