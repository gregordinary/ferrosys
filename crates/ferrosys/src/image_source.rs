//! A tree this crate reads, as a [`Source`]: what one image holds, handed to a format that
//! writes another.
//!
//! [`ImageSource::read`] walks any family's reader through the extraction surface,
//! [`FsTree`], and gives every entry it reaches as the [`SourceEntry`] that would write it
//! again: its path, its kind, its ownership, mode and times, its extended attributes, and
//! from a Darwin filesystem its BSD flags and a compressed file's stored form. A second name
//! for a node is a hard link to the first name the walk met. A regular file's
//! content is an [`ImageFile`], which reads the file from the image when a format places it,
//! and so is the resource fork a compressed file is stored in. What a source of a large image
//! costs in memory is its entry records, with their extended attributes, as it is for a host
//! directory, and not the bytes of its files.
//!
//! # What was read and what was invented
//!
//! A family whose format records no owner, mode or change time fills one from the
//! [`Synthesis`] a caller hands [`read`](ImageSource::read), as its reader always does. Each
//! property filled that way is a [`Direction::Synthesized`] record of
//! [`ImageSource::fidelity`], under the entry's path, so a caller writing the tree elsewhere
//! knows which values the image never held.
//!
//! A reader that goes on past deviations from its format hands the walk what it made of them,
//! and the report names each entry the walk reached that way, and is not faithful where the
//! reader went past any, at its open or on the walk. A file's content is read when a format
//! places it, and a format writes nothing it cannot say it holds whole: content the reader
//! gives only by going on past a deviation is a read error there.
//!
//! # The image must not change while the source is alive
//!
//! A file's bytes are read when it is placed, through the reader the source holds. A format
//! writing over the image the source reads is a format reading what it has already
//! overwritten.

use std::sync::{Arc, Mutex, PoisonError};

use crate::BadRangeRead;
use crate::fidelity::{Direction, DoubtfulTime, FidelityReport, Property, Synthesis};
use crate::source::{
    CompressedFile, Darwin, EntryKind, FileContent, Metadata, Source, SourceEntry,
};
use crate::tree::{FirstNames, FsTree, NodeKind, Part, TreeError, walk_contents};

/// A regular file's bytes in an image this crate reads, read when the file is placed: its
/// content, or the resource fork its content is stored compressed in.
///
/// Clones share the reader they read through, and a read names its own offset, so two reads of
/// one file, or of two files of one image, never disturb each other: each holds the reader for
/// the length of its own read.
#[derive(Clone)]
pub struct ImageFile {
    reader: Arc<Mutex<dyn ReadNode>>,
    index: usize,
    part: Part,
    len: u64,
}

/// Where a regular file's bytes are, for the [`ImageFile`]s made once every node is gathered.
struct Found {
    /// The index of its node.
    index: usize,
    /// The length of its content.
    len: u64,
    /// The length of the resource fork its content is stored in, where it is stored in one.
    fork: Option<u64>,
}

/// A reader holding the nodes of the files a source names, reading one by its index.
trait ReadNode: Send {
    /// Fill `buf` from `offset` of `part` of the file at `index`, returning how many bytes were
    /// placed.
    fn read_node(
        &mut self,
        index: usize,
        part: Part,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError>;
}

/// A family's reader and the node of every file a source of it names, by index.
struct Held<T: FsTree> {
    tree: T,
    nodes: Vec<T::Node>,
}

impl<T> ReadNode for Held<T>
where
    T: FsTree + Send,
    T::Node: Send,
{
    // With no family compiled in, `family()` cannot return, for the reason
    // [`FsTree::check_file_size`] gives, and that build has no tree to read.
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
    fn read_node(
        &mut self,
        index: usize,
        part: Part,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, TreeError> {
        let before = self.tree.passed_deviations().met();
        let filled = part.read(&mut self.tree, &self.nodes[index], offset, buf)?;
        // What a lenient reader gives by going on past a deviation is not the file's content
        // as the image holds it, and a format writing it would call it that.
        let passed = self.tree.passed_deviations();
        if passed.met() != before {
            // The caller's list says where the bytes came from, and nothing of the filesystem.
            if let Some(range) = passed.content_from() {
                let read = BadRangeRead {
                    what: "the file's content",
                    range: range.clone(),
                };
                return Err(TreeError::BadRange {
                    detail: read.to_string(),
                    family: self.tree.family(),
                });
            }
            return Err(TreeError::Malformed {
                family: self.tree.family(),
                detail: "the content reads only by going on past a deviation from the format"
                    .to_string(),
            });
        }
        Ok(filled)
    }
}

impl ImageFile {
    /// The file's length in bytes, as the image records it.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fill `buf` with the file's bytes from offset `at` onward.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::InvalidInput`] if `at` plus the buffer's length runs past the
    /// file's end; [`std::io::ErrorKind::UnexpectedEof`] if the image yields fewer bytes than
    /// the file's length says it holds; and otherwise the reader's own failure, as
    /// [`std::io::ErrorKind::InvalidData`] for a malformed image, a reader that gives the bytes
    /// only by going on past a deviation from its format among them, and for bytes in the
    /// [`BadRanges`](crate::BadRanges) the reader was opened with, or the kind of the
    /// underlying i/o error.
    pub fn read_at(&self, at: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let end = at.checked_add(buf.len() as u64);
        if end.is_none_or(|end| end > self.len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} bytes at {at} run past the end of a file of {} bytes in an image",
                    buf.len(),
                    self.len
                ),
            ));
        }
        let mut reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        let mut done = 0;
        while done < buf.len() {
            let n = reader
                .read_node(self.index, self.part, at + done as u64, &mut buf[done..])
                .map_err(io_error)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "a file of {} bytes in an image ends after {}",
                        self.len,
                        at + done as u64
                    ),
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// A read through the extraction surface's failure, as an i/o error a format reports.
fn io_error(e: TreeError) -> std::io::Error {
    match e {
        TreeError::Io { kind, message } => std::io::Error::new(kind, message),
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
    }
}

impl PartialEq for ImageFile {
    /// One part of one file of one image: the same reader and the same node.
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.reader, &other.reader)
            && (self.index, self.part) == (other.index, other.part)
    }
}

impl Eq for ImageFile {}

impl std::fmt::Debug for ImageFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageFile")
            .field("index", &self.index)
            .field("part", &self.part)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// A tree an image holds, as the entries a format writes it again from.
///
/// ```no_run
/// use ferrosys::{ImageSource, Synthesis, open};
///
/// let image = open(std::fs::File::open("root.img")?)?;
/// # let ferrosys::FsReader::Ext(reader) = image else { unreachable!() };
/// let source = ImageSource::read(reader, &Synthesis::default())?;
/// assert!(source.fidelity().is_faithful());
/// // `source` is a `Source`: hand it, or a `LayeredSource` holding it, to any format.
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ImageSource {
    entries: Vec<SourceEntry>,
    fidelity: FidelityReport,
}

impl ImageSource {
    /// Every entry `tree` walks, as the source that would write it again: the root first,
    /// then each entry in the order the walk meets it. An ext filesystem's `/lost+found` is not
    /// among them where it is an empty directory, which the format makes for itself, as no sink
    /// writes it out.
    ///
    /// A property the family's format does not record is filled from `synthesis`, as the
    /// reader's [`stat`](FsTree::stat) fills it, and recorded in
    /// [`fidelity`](Self::fidelity). So is each entry a lenient `tree` reached by going on past
    /// a deviation, as [`FidelityReport::read_past`] names it, and the report is not faithful
    /// where `tree` went past any. A regular file's content is an [`ImageFile`] reading from
    /// `tree`, which the source keeps, and so is the resource fork of one stored compressed.
    ///
    /// # Errors
    ///
    /// The [`TreeError`] the walk, a stat, a link's target, or the reader's cap on a file's
    /// length reports.
    pub fn read<T>(tree: T, synthesis: &Synthesis) -> Result<Self, TreeError>
    where
        T: FsTree + Send + 'static,
        T::Node: Send + 'static,
    {
        let mut tree = tree;
        let mut fidelity = FidelityReport::new();
        let mut nodes: Vec<T::Node> = Vec::new();
        // Each entry, and where it is a regular file, where its bytes are.
        let mut found: Vec<(SourceEntry, Option<Found>)> = Vec::new();
        gather(
            &mut tree,
            synthesis,
            |_, gathered| -> Result<(), TreeError> {
                let Gathered {
                    node,
                    entry,
                    file,
                    synthesized,
                    doubtful_times,
                    read_past,
                } = gathered;
                if read_past {
                    fidelity.note_read_past(&entry.path);
                }
                for property in synthesized {
                    fidelity.record(Direction::Synthesized, &entry.path, property);
                }
                fidelity.note_doubtful_times(&entry.path, doubtful_times);
                let content = file.map(|file| {
                    nodes.push(node);
                    Found {
                        index: nodes.len() - 1,
                        len: file.len,
                        fork: file.fork,
                    }
                });
                found.push((entry, content));
                Ok(())
            },
        )?;
        fidelity.note_reader(tree.passed_deviations());
        let reader: Arc<Mutex<dyn ReadNode>> = Arc::new(Mutex::new(Held { tree, nodes }));
        let entries = found
            .into_iter()
            .map(|(mut entry, content)| {
                if let Some(Found { index, len, fork }) = content {
                    let file = |part, len| {
                        FileContent::Image(ImageFile {
                            reader: Arc::clone(&reader),
                            index,
                            part,
                            len,
                        })
                    };
                    entry.kind = EntryKind::File(file(Part::Content, len));
                    if let Some(form) = entry.darwin.as_mut().and_then(|d| d.compressed.as_mut()) {
                        form.fork = fork.map(|len| file(Part::Fork, len));
                    }
                }
                entry
            })
            .collect();
        Ok(Self { entries, fidelity })
    }

    /// What the reader filled from the caller's [`Synthesis`] rather than read from the image,
    /// and what it reached by going on past a deviation from its format, by entry: empty for a
    /// family whose format records every property, read through a reader that went past none.
    #[must_use]
    pub const fn fidelity(&self) -> &FidelityReport {
        &self.fidelity
    }

    /// The entries, without consuming the source.
    #[must_use]
    pub fn entries(&self) -> &[SourceEntry] {
        &self.entries
    }
}

impl Source for ImageSource {
    fn into_entries(self) -> Vec<SourceEntry> {
        self.entries
    }
}

/// One entry of a tree, as a source of the tree gives it: what [`gather`] hands its visitor.
pub(crate) struct Gathered<N> {
    /// Its node.
    pub(crate) node: N,
    /// The entry that would write it again. A regular file's is
    /// [`EntryKind::File`] holding nothing, and its bytes are where [`file`](Self::file) says.
    pub(crate) entry: SourceEntry,
    /// For a regular file, where its bytes are.
    pub(crate) file: Option<FileAt>,
    /// The properties the reader filled from the caller's [`Synthesis`] rather than read.
    pub(crate) synthesized: Vec<Property>,
    /// The times the entry holds whose instants are in doubt.
    pub(crate) doubtful_times: Vec<DoubtfulTime>,
    /// Whether the reads that reached the entry, or that read what it records, went on past a
    /// deviation from the format.
    pub(crate) read_past: bool,
}

/// Where a regular file's bytes are in the tree a [`Gathered`] entry came from.
pub(crate) struct FileAt {
    /// The length of its content, held to the reader's cap on one.
    pub(crate) len: u64,
    /// The length of the resource fork its content is stored compressed in, where it is.
    pub(crate) fork: Option<u64>,
}

/// Walk `tree` as a sink writes it out, handing `visit` each entry as the [`SourceEntry`] that
/// would write it again: the root first, as `/`, then each entry as the walk meets it.
///
/// A second name for a node is a hard link to the first name the walk met, and the node's
/// metadata is read once, at the first. A property the family's format does not record is
/// filled from `synthesis` and named in [`Gathered::synthesized`]. What a regular file holds is
/// left to the visitor, which reads it through [`Gathered::file`].
///
/// # Errors
///
/// What `visit` returns, and the [`TreeError`] the walk, a stat, a link's target, or the
/// reader's cap on a file's length reports.
pub(crate) fn gather<T, E, F>(tree: &mut T, synthesis: &Synthesis, mut visit: F) -> Result<(), E>
where
    T: FsTree,
    E: From<TreeError>,
    F: FnMut(&mut T, Gathered<T::Node>) -> Result<(), E>,
{
    // For a node of more than one name, the path and metadata of the first.
    let mut first_names: FirstNames<Metadata> = FirstNames::new();
    walk_contents(tree, |tree, entry, reached| -> Result<(), E> {
        let before = tree.passed_deviations().met();
        let path = if entry.path.is_empty() {
            b"/".to_vec()
        } else {
            entry.path.clone()
        };
        if let Some((first, meta)) = entry.shared.and_then(|id| first_names.get(id)) {
            // Attributes and metadata belong to the node, which the first name carries, so the
            // node is read once however many names it has.
            let link = EntryKind::HardLink { target: first };
            let gathered = Gathered {
                node: entry.node,
                entry: SourceEntry::new(path, link, *meta),
                file: None,
                synthesized: Vec::new(),
                doubtful_times: Vec::new(),
                read_past: reached,
            };
            return visit(tree, gathered);
        }
        let attributes = tree.stat(&entry.node, synthesis)?;
        let mut fork = None;
        let mut darwin = match tree.bsd_flags(&entry.node)? {
            0 => None,
            flags => Some(Darwin::new(flags)),
        };
        if let Some(darwin) = &mut darwin
            && let Some(form) = tree.compressed_form(&entry.node)?
        {
            fork = form.fork_len;
            darwin.compressed = Some(CompressedFile::new(form.header, None));
        }
        let mut file = None;
        let kind = match entry.kind {
            NodeKind::Directory => EntryKind::Directory,
            NodeKind::File { size } => {
                tree.check_file_size(&path, size)?;
                file = Some(FileAt { len: size, fork });
                EntryKind::File(FileContent::Owned(Vec::new()))
            }
            NodeKind::Symlink => EntryKind::Symlink(tree.link_target(&entry.node)?),
            NodeKind::CharDevice { major, minor } => EntryKind::CharDevice { major, minor },
            NodeKind::BlockDevice { major, minor } => EntryKind::BlockDevice { major, minor },
            NodeKind::Fifo => EntryKind::Fifo,
            NodeKind::Socket => EntryKind::Socket,
        };
        if let Some(id) = entry.shared {
            first_names.insert(id, &path, attributes.meta);
        }
        let read_past = reached || tree.passed_deviations().met() != before;
        let mut source =
            SourceEntry::new(path, kind, attributes.meta).with_xattrs(attributes.xattrs);
        source.darwin = darwin;
        let gathered = Gathered {
            node: entry.node,
            entry: source,
            file,
            synthesized: attributes.synthesized,
            doubtful_times: attributes.doubtful_times,
            read_past,
        };
        visit(tree, gathered)
    })
}
