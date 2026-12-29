//! Writing a filesystem's contents out as a tar archive: the [`ArchiveSink`].
//!
//! This is [`ArchiveSource`](crate::archive::ArchiveSource) in the other direction, and the
//! two are deliberately a pair — what this writes, that reads, and the round trip
//! reproduces the filesystem it came from.
//!
//! # What the archive carries
//!
//! Everything the filesystem holds that tar can express, and nothing is dropped in silence.
//! Ownership, mode bits, symlinks, hard links, device and FIFO nodes come out in the header;
//! the times (to the nanosecond, and negative where the file predates the epoch), the paths,
//! the ids, the extended attributes, and the POSIX ACLs come out in PAX records, because the
//! header cannot hold them. A POSIX ACL is written twice: as the binary
//! `SCHILY.xattr.system.posix_acl_*` record a `getxattr` value makes, and as the
//! `SCHILY.acl.access` or `SCHILY.acl.default` text record, which names every user and group
//! by its numeric id, for a reader that applies only the text. A socket has no tar entry type at all, so a filesystem holding
//! one is a typed error rather than an archive quietly missing a file. A device number is
//! written into the header exactly — eight octal digits filling the field where seven do not
//! hold it — and one past what eight digits hold is a typed error too.
//!
//! The PAX record is authoritative for every field it carries, and it is always written. The
//! header's own path and link-target fields hold the same value when it fits in them, and
//! are left empty when it does not — so they are either right or absent, never subtly wrong.
//!
//! A record is written in the length-prefixed form the format defines, so its value is
//! delimited by the count and not by the newline that ends the record. A filesystem holding a
//! name with a newline in it therefore round-trips: the length says where the value stops.
//!
//! A `path` or `linkpath` record is UTF-8 unless the member says otherwise, so a member whose
//! name or link target is not UTF-8 opens its records with `hdrcharset=BINARY`, the standard's
//! name for a value that is bytes in no encoding. A reader that converts names takes the bytes
//! as they are. GNU tar 1.35, which converts none, names the record on its standard error as
//! one it does not know and extracts the member (observed).
//!
//! # Any family, and what that costs a value
//!
//! The source is any [`FsTree`], so the same sink drains whatever `open` hands back. A
//! filesystem that does not record ownership or permission bits has them filled from the
//! [`Synthesis`] the caller named, and every value invented that way is named in the
//! [`FidelityReport`] the write returns — so an archive built from such an image says what
//! in it was the image's and what was policy.
//!
//! # What comes out is what goes back in
//!
//! The archive opens with a `./` member describing the root directory, which is how the
//! root's own metadata survives a round trip. It omits an ext filesystem's `/lost+found` where
//! that is an empty directory, since every ext filesystem makes one for itself. One that holds
//! anything is written with what it holds, and so is a directory of that name on any other
//! family.
//!
//! # Memory
//!
//! A file's bytes are streamed from the filesystem into the archive, so an archive of a tree
//! far larger than memory costs the working set of one read rather than the size of its
//! largest file. The tree is walked entry by entry for the same reason: nothing accumulates
//! but the hard-link table, which holds one path per node that has more than one name.

use std::io::{Read, Write};

use tar::{Builder, EntryType, Header};

use crate::acl::Acl;
use crate::archive::ArchiveError;
use crate::bad_ranges::RangesMet;
use crate::fidelity::{Direction, FidelityReport, Property, Synthesis};
use crate::source::Metadata;
use crate::time::Timestamp;
use crate::tree::{
    Attributes, BODY_WINDOW, Budget, FirstNames, FsTree, NodeKind, Part, Survey, TreeEntry,
    TreeError, attribute_bytes, flags_not_carried, read_part, walk_contents,
};

/// Writes a filesystem's contents out as a tar archive with PAX extensions.
///
/// The counterpart to [`ArchiveSource`](crate::archive::ArchiveSource): one reads a tree
/// into a filesystem, this writes a filesystem back out as a tree, and an archive that makes
/// the round trip describes the same filesystem at both ends.
///
/// ```no_run
/// # use ferrosys::ArchiveSink;
/// # use ferrosys::ext::Reader;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut reader = Reader::open(std::fs::File::open("rootfs.img")?)?;
/// let out = std::io::BufWriter::new(std::fs::File::create("rootfs.tar")?);
/// let fidelity = ArchiveSink::new(out).write_tree(&mut reader)?;
/// assert!(fidelity.is_faithful());
/// # Ok(())
/// # }
/// ```
pub struct ArchiveSink<W: Write> {
    builder: Builder<W>,
    synthesis: Synthesis,
    budget: Budget,
}

impl<W: Write> ArchiveSink<W> {
    /// A sink that writes its archive to `out`.
    ///
    /// Nothing is buffered here beyond what tar's own framing needs, so a destination that
    /// benefits from buffering should be wrapped in a [`BufWriter`](std::io::BufWriter)
    /// before it is handed over.
    #[must_use]
    pub fn new(out: W) -> Self {
        Self {
            builder: Builder::new(out),
            synthesis: Synthesis::new(),
            budget: Budget::new(u64::MAX),
        }
    }

    /// Hold the file content and the attribute values this archive carries to `bytes`, summed
    /// over its members.
    ///
    /// Each member's length is one the filesystem declares, and
    /// [`Limits::max_file_bytes`](crate::Limits::max_file_bytes) holds each alone. Many files
    /// that each declare a length within that cap, and store none of it, make an archive of
    /// their sum from an image of any size, and so do many nodes whose attributes the image
    /// stores as one value between them. A member that takes the sum past `bytes` is refused
    /// before its header is written, as [`TreeError::LimitExceeded`] naming
    /// [`Bound::TotalBytes`](crate::Bound::TotalBytes). A second name for a file is a link in
    /// the archive and counts nothing.
    ///
    /// Defaults to no budget, as every cap in [`Limits`](crate::Limits) does.
    #[must_use]
    pub fn budget(mut self, bytes: u64) -> Self {
        self.budget = Budget::new(bytes);
        self
    }

    /// Name what to record for a property the source filesystem has no field for.
    ///
    /// Defaults to [`Synthesis::new`] — owned by root, `0644` for a file and `0755` for a
    /// directory. Ignored entirely by a filesystem that records the property itself.
    #[must_use]
    pub fn synthesis(mut self, synthesis: Synthesis) -> Self {
        self.synthesis = synthesis;
        self
    }

    /// Write the filesystem's whole tree, then finish the archive.
    ///
    /// The archive's first member is `./`, the root directory, so the root's own metadata
    /// and attributes survive; an ext filesystem's `/lost+found` is omitted where it is an
    /// empty directory, since the format makes it for itself. Every other
    /// name the filesystem holds appears exactly once, with the second and later names for
    /// one node written as hard links to the first.
    ///
    /// The returned [`FidelityReport`] names every property the source filesystem had no
    /// field for and the archive therefore carries an invented value of, as dropped every
    /// entry's BSD flags, which a Darwin filesystem records and a tar header has no field for,
    /// and each entry a lenient read went on past a deviation to hand out
    /// ([`FidelityReport::read_past`]).
    /// It is faithful for a family that records everything a tar member holds.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::Read`] if the filesystem cannot be read; [`ArchiveError::Io`] if the
    /// destination cannot be written; [`ArchiveError::Unrepresentable`] if the filesystem
    /// holds a socket, [`ArchiveError::DeviceUnrepresentable`] if it holds a device node whose
    /// numbers a tar header cannot hold, and [`ArchiveError::XattrNameUnrepresentable`] if an
    /// attribute's name cannot be written to a PAX record.
    pub fn write_tree<T: FsTree>(mut self, tree: &mut T) -> Result<FidelityReport, ArchiveError> {
        // The first name to reach a node is the file; every later name for the same node is
        // another name for it — a hard link — and the archive says so rather than storing
        // the bytes a second time.
        let mut named = FirstNames::new();
        let mut fidelity = FidelityReport::new();
        let synthesis = self.synthesis;

        // Walked entry by entry rather than gathered, so the memory an archive costs does
        // not grow with the number of names in the tree. The walk reports in this module's
        // own error vocabulary, so a member that cannot be written and a directory that
        // cannot be read both stop it as themselves. The root arrives first, under the empty
        // path, which is what becomes the `./` member.
        walk_contents(tree, |tree, entry, reached| -> Result<(), ArchiveError> {
            let before = tree.passed_deviations().met();
            let member = Member::of(tree, entry, &mut named, &synthesis, &mut fidelity)?;
            let mut bad = RangesMet::new();
            self.append(tree, &member, &mut bad)?;
            if reached || tree.passed_deviations().met() != before {
                fidelity.note_read_past(match member.path.as_slice() {
                    b"" => b"/",
                    path => path,
                });
            }
            fidelity.note_bad_ranges(&member.path, &bad);
            Ok(())
        })?;

        self.builder.finish().map_err(ArchiveError::Io)?;
        fidelity.note_reader(tree.passed_deviations());
        Ok(fidelity)
    }

    /// Ask of `tree` what [`write_tree`](Self::write_tree) asks of it before it reads a file's
    /// bytes, and write nothing.
    ///
    /// What [`survey`](crate::survey) asks of a tree for any destination, and of each entry
    /// whether an archive holds it: a socket, a device node whose numbers a header has no room
    /// for, an attribute whose name no record carries, and a stored ACL that does not decode
    /// are each refused here as the write refuses them, while there is nothing to take back.
    /// What only a file's content holds is met when the content is read.
    ///
    /// # Errors
    ///
    /// As [`write_tree`](Self::write_tree), but for a failure of the destination and a budget
    /// passed, which the sums returned are for.
    pub fn survey<T: FsTree>(&self, tree: &mut T) -> Result<Survey, ArchiveError> {
        let mut named = FirstNames::new();
        let mut found = Survey::default();
        let mut fidelity = FidelityReport::new();
        walk_contents(tree, |tree, entry, _| -> Result<(), ArchiveError> {
            let m = Member::of(tree, entry, &mut named, &self.synthesis, &mut fidelity)?;
            found.entries += 1;
            for xattr in &m.attrs.xattrs {
                attribute_records(&m.path, xattr)?;
            }
            found.attribute_bytes = found
                .attribute_bytes
                .saturating_add(attribute_bytes(&m.attrs));
            if let NodeKind::File { size } = m.kind
                && m.hardlink.is_none()
            {
                tree.check_file_size(&m.path, size)?;
                found.file_bytes = found.file_bytes.saturating_add(size);
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Append one member: its PAX records, then its header and contents.
    ///
    /// The records go first because that is where they apply — an `x` header describes the
    /// entry that follows it.
    ///
    /// `bad` is given the parts of its body that came from the reader's listed ranges.
    fn append<T: FsTree>(
        &mut self,
        tree: &mut T,
        m: &Member<T::Node>,
        bad: &mut RangesMet,
    ) -> Result<(), ArchiveError> {
        let name = member_name(&m.path, matches!(m.kind, NodeKind::Directory));

        let entry_type = if m.hardlink.is_some() {
            EntryType::Link
        } else {
            match m.kind {
                NodeKind::Directory => EntryType::Directory,
                NodeKind::File { .. } => EntryType::Regular,
                NodeKind::Symlink => EntryType::Symlink,
                NodeKind::CharDevice { .. } => EntryType::Char,
                NodeKind::BlockDevice { .. } => EntryType::Block,
                NodeKind::Fifo => EntryType::Fifo,
                // A socket has no tar entry type at all, and is refused before a member is
                // ever built for it. Matched by name rather than by wildcard so a
                // `NodeKind` a later family adds is a compile error here, which forces a
                // decision about how tar carries it.
                NodeKind::Socket => {
                    return Err(ArchiveError::Unrepresentable {
                        path: m.path.clone(),
                    });
                }
            }
        };
        let target = m.hardlink.as_ref().or(m.symlink.as_ref());
        let meta = &m.attrs.meta;

        // Every field the header cannot hold exactly goes into a PAX record, and the ones it
        // can go into both: the record is authoritative, and a reader that honours it — GNU
        // tar, bsdtar, and this crate's own archive source among them — takes the record's
        // value whatever the header says. One value has two readings: a time before 1970
        // with a fraction, which `pax_time` documents.
        let mut records: Vec<Record> = Vec::new();
        // First, since it says how the values after it are read.
        if [Some(&name), target]
            .into_iter()
            .flatten()
            .any(|value| std::str::from_utf8(value).is_err())
        {
            records.push(("hdrcharset".to_string(), b"BINARY".to_vec()));
        }
        records.extend([
            ("path".to_string(), name.clone()),
            ("atime".to_string(), pax_time(meta.atime).into()),
            ("ctime".to_string(), pax_time(meta.ctime).into()),
            ("mtime".to_string(), pax_time(meta.mtime).into()),
            ("uid".to_string(), meta.uid.to_string().into()),
            ("gid".to_string(), meta.gid.to_string().into()),
        ]);
        if let Some(target) = target {
            records.push(("linkpath".to_string(), target.clone()));
        }
        // A regular file's bytes are streamed out of the filesystem rather than held: the
        // reader fills the archive from the blocks as it goes. Everything else has no body
        // at all — a hard link's contents belong to the node the first name wrote.
        //
        // The size declared is the length the body will actually run to, which is what the
        // walk reported rather than what any size field claims. A header promising more than
        // the body carries is an archive a reader that trusts it mis-frames.
        let size = match m.kind {
            NodeKind::File { size } if m.hardlink.is_none() => size,
            _ => 0,
        };
        // What an archive *writes* is driven entirely by a length the filesystem declares,
        // and a hole reads back as zeros — so an inode claiming terabytes and mapping
        // nothing costs terabytes of members, from an image of a few kilobytes. The cap a
        // caller set on what a read will return governs that too, checked before a byte of
        // the member is written and against the same declared length a whole-file read would
        // have refused.
        tree.check_file_size(&m.path, size)?;
        self.budget.declare(
            || tree.family(),
            &m.path,
            size.saturating_add(attribute_bytes(&m.attrs)),
        )?;
        records.extend(size_record(size));
        for xattr in &m.attrs.xattrs {
            let (key, acl) = attribute_records(&m.path, xattr)?;
            records.push((key, xattr.value.clone()));
            records.extend(acl);
        }
        let borrowed: Vec<(&str, &[u8])> = records
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        self.builder
            .append_pax_extensions(borrowed)
            .map_err(ArchiveError::Io)?;

        let mut header = Header::new_ustar();
        header.set_entry_type(entry_type);
        header.set_mode(u32::from(meta.mode & 0o7777));
        set_numbers(&mut header, meta, size);
        if let NodeKind::CharDevice { major, minor } | NodeKind::BlockDevice { major, minor } =
            m.kind
            && let Some(ustar) = header.as_ustar_mut()
        {
            // Both fit: `Member::of` refused a node whose numbers do not.
            device_field(&mut ustar.dev_major, major);
            device_field(&mut ustar.dev_minor, minor);
        }
        // A path or a target that is text and short enough goes into the header as well,
        // where a reader that ignores PAX records finds it. One that is neither — not text,
        // or too long for the field — is left out rather than truncated into a name that is
        // not the file's, or transliterated into a differently-named file. The PAX record
        // above holds it exactly either way, so an empty field here is honestly absent,
        // never subtly wrong.
        name_fields(&mut header, &name, target.map(Vec::as_slice));

        header.set_cksum();
        if size == 0 {
            return self
                .builder
                .append(&header, std::io::empty())
                .map_err(ArchiveError::Io);
        }
        // `tar` copies a body a few kilobytes at a time. Buffered to the window, each read of
        // the filesystem moves up to a mebibyte, which is what lets a reader fetch the
        // blocks of a contiguous file in one request rather than two at a time.
        let window = usize::try_from(size).unwrap_or(usize::MAX).min(BODY_WINDOW);
        let mut body =
            std::io::BufReader::with_capacity(window, NodeData::new(tree, &m.node, size));
        match self.builder.append(&header, &mut body) {
            Ok(()) => {
                *bad = body.into_inner().bad;
                Ok(())
            }
            // The filesystem's own verdict, kept beside the I/O error it had to travel as,
            // so a file the image cannot yield is the image's failure and not the
            // destination's.
            Err(e) => {
                let body = body.into_inner();
                Err(match (body.failed, body.short) {
                    (Some(source), _) => ArchiveError::Read(source),
                    (None, true) => ArchiveError::ShortRead {
                        path: m.path.clone(),
                        size,
                        got: body.offset,
                    },
                    (None, false) => ArchiveError::from_body_io(e, &m.path),
                })
            }
        }
    }
}

/// Write a member's name, and its link target where it has one, into the header's own fields
/// where each is text the field holds whole, and leave a field empty otherwise.
///
/// A field that does not take a value may have taken part of it by the time it refuses, a
/// long name's leading directories for one, so each is written to a copy of the header that
/// replaces it only where the whole value went in.
fn name_fields(header: &mut Header, name: &[u8], target: Option<&[u8]>) {
    let mut filled = header.clone();
    if std::str::from_utf8(name).is_ok_and(|text| filled.set_path(text).is_ok()) {
        *header = filled;
    }
    let mut filled = header.clone();
    if target
        .and_then(|target| std::str::from_utf8(target).ok())
        .is_some_and(|text| filled.set_link_name(text).is_ok())
    {
        *header = filled;
    }
}

/// A regular file's bytes as a [`Read`], filled from the filesystem a window at a time.
///
/// This is what keeps an archive's memory bounded: `tar` copies a body out of a reader, so
/// handing it one that reads through the filesystem means neither side ever holds the file.
struct NodeData<'a, T: FsTree> {
    tree: &'a mut T,
    node: &'a T::Node,
    offset: u64,
    /// The length the header declared, which the body is held to exactly: a filesystem
    /// yielding more than was promised would push the archive's framing out of step with it.
    size: u64,
    /// The filesystem's failure, when a read of it is what stopped the body. A `Read` can
    /// only speak `io::Error`, so this is where the typed verdict waits to be handed back.
    failed: Option<TreeError>,
    /// Whether the filesystem yielded nothing with bytes of the declared length still owed.
    /// `tar` reads a zero as the end of the body and pads to the bytes it copied, so a short
    /// body is an error here and not an end.
    short: bool,
    /// The parts of the body that came from the reader's listed ranges.
    bad: RangesMet,
}

impl<'a, T: FsTree> NodeData<'a, T> {
    fn new(tree: &'a mut T, node: &'a T::Node, size: u64) -> Self {
        Self {
            tree,
            node,
            offset: 0,
            size,
            failed: None,
            short: false,
            bad: RangesMet::new(),
        }
    }
}

impl<T: FsTree> Read for NodeData<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.size.saturating_sub(self.offset);
        if left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        // A read failure of the *filesystem* has to leave through `io::Error`, because that
        // is the only failure a `Read` has. The typed error is kept here as well, and the
        // sink hands that back rather than the I/O error it travelled as.
        let filled = match read_part(
            self.tree,
            self.node,
            Part::Content,
            self.offset,
            &mut buf[..want],
            &mut self.bad,
        ) {
            Ok(filled) => filled,
            Err(e) => {
                let carried = match &e {
                    TreeError::Io { kind, message } => std::io::Error::new(*kind, message.clone()),
                    other => std::io::Error::other(other.to_string()),
                };
                self.failed = Some(e);
                return Err(carried);
            }
        };
        if filled == 0 {
            self.short = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the filesystem yielded fewer bytes than the file's length",
            ));
        }
        self.offset += filled as u64;
        Ok(filled)
    }
}

/// One archive member: what the header and its records say, and the node a body comes from.
struct Member<N> {
    /// The path in the filesystem. Empty for the root, which has no name of its own.
    path: Vec<u8>,
    /// What is at the path.
    kind: NodeKind,
    /// The mode, ownership, times, and attributes to record.
    attrs: Attributes,
    /// The member this name is a second name for, when it is a hard link.
    hardlink: Option<Vec<u8>>,
    /// Where a symbolic link points.
    symlink: Option<Vec<u8>>,
    /// The family's handle to the node, for streaming a regular file's bytes.
    node: N,
}

impl<N> Member<N> {
    /// Everything one walk entry contributes to the archive.
    fn of<T: FsTree<Node = N>>(
        tree: &mut T,
        entry: TreeEntry<N>,
        named: &mut FirstNames<Attributes>,
        synthesis: &Synthesis,
        fidelity: &mut FidelityReport,
    ) -> Result<Self, ArchiveError> {
        let TreeEntry {
            path,
            kind,
            shared,
            node,
            ..
        } = entry;
        if matches!(kind, NodeKind::Socket) {
            return Err(ArchiveError::Unrepresentable { path });
        }
        if let NodeKind::CharDevice { major, minor } | NodeKind::BlockDevice { major, minor } = kind
            && (major > DEVICE_MAX || minor > DEVICE_MAX)
        {
            return Err(ArchiveError::DeviceUnrepresentable { path, major, minor });
        }

        // A node the walk says is reachable by more than one name is the file the first time
        // it is seen and a hard link every time after. Only such a node carries an identity,
        // so the table holds the tree's hard links rather than a path per file in it.
        //
        // A hard link carries nothing of its own: the contents and the attributes belong to
        // the node, which the name that came first already wrote. Its header repeats that
        // name's ownership, mode and times, which are the node's, so the node is read once
        // however many names it has.
        let again = shared.and_then(|id| named.get(id));
        let (hardlink, attrs) = match again {
            // A hard link's target is a member of this same archive, so it is named the way
            // that member is named.
            Some((first, attrs)) => (Some(member_name(&first, false)), attrs.clone()),
            None => {
                let attrs = tree.stat(&node, synthesis)?;
                if let Some(id) = shared {
                    let kept = Attributes {
                        meta: attrs.meta,
                        xattrs: Vec::new(),
                        synthesized: attrs.synthesized.clone(),
                        doubtful_times: attrs.doubtful_times.clone(),
                    };
                    named.insert(id, &path, kept);
                }
                (None, attrs)
            }
        };
        for property in &attrs.synthesized {
            fidelity.record(Direction::Synthesized, &path, *property);
        }
        fidelity.note_doubtful_times(&path, attrs.doubtful_times.clone());
        // A tar header has no field a BSD flag goes in, so the archive does not carry one.
        if hardlink.is_none() && flags_not_carried(tree, &node)? != 0 {
            fidelity.record(Direction::Dropped, &path, Property::BsdFlags);
        }

        let symlink = if matches!(kind, NodeKind::Symlink) && hardlink.is_none() {
            Some(tree.link_target(&node)?)
        } else {
            None
        };

        Ok(Self {
            path,
            kind,
            attrs,
            hardlink,
            symlink,
            node,
        })
    }
}

/// The largest device number a tar header holds: eight octal digits filling its field.
const DEVICE_MAX: u32 = 0o7777_7777;

/// Write a device number into a header's eight-byte field: seven octal digits and a
/// terminator where they hold it, as every tar writer spells it, and eight digits filling the
/// field where they do not — the form bsdtar writes for a number past seven digits and GNU tar
/// reads back (both observed). Reports whether the number fit; one past [`DEVICE_MAX`] fits
/// neither form, and the field is left as it was.
fn device_field(field: &mut [u8; 8], value: u32) -> bool {
    let digits = if value <= 0o777_7777 {
        format!("{value:07o}\0")
    } else if value <= DEVICE_MAX {
        format!("{value:08o}")
    } else {
        return false;
    };
    field.copy_from_slice(digits.as_bytes());
    true
}

/// The largest number a `ustar` header's owner and group fields hold: seven octal digits and
/// the byte that ends them.
const MAX_OCTAL_ID: u64 = 0o777_7777;

/// The largest its size and modification time fields hold: eleven digits.
const MAX_OCTAL_LONG: u64 = 0o777_7777_7777;

/// The PAX record a body of `size` bytes needs: its length, where the header has no room for
/// it. The record is what a reader frames the archive by.
fn size_record(size: u64) -> Option<Record> {
    (size > MAX_OCTAL_LONG).then(|| ("size".to_string(), size.to_string().into()))
}

/// Write a member's numbers into its header, each as the octal digits a `ustar` field holds.
///
/// Every number the field has no room for is in a PAX record as well, and the record is
/// authoritative, so what the field holds is for a reader that ignores it:
///
/// - an owner or a group past the field is the largest the field holds, which is nobody's on
///   most systems and root's on none;
/// - a time past it is the latest the field holds, and one before the epoch, or the part of one
///   below a second, is the epoch and the second;
/// - a size past it is zero, which is what GNU tar writes beside the same record (observed),
///   and which such a reader stops at rather than reading past.
fn set_numbers(header: &mut Header, meta: &Metadata, size: u64) {
    header.set_uid(u64::from(meta.uid).min(MAX_OCTAL_ID));
    header.set_gid(u64::from(meta.gid).min(MAX_OCTAL_ID));
    header.set_mtime(
        u64::try_from(meta.mtime.secs)
            .unwrap_or(0)
            .min(MAX_OCTAL_LONG),
    );
    header.set_size(if size > MAX_OCTAL_LONG { 0 } else { size });
}

/// The name a path takes inside an archive: `/etc/hostname` becomes `./etc/hostname`, and
/// the root becomes `./`.
///
/// A relative name is what a tar archive carries and what an extractor unpacks without
/// argument; the archive source maps it back to an absolute path on the way in. A
/// directory's name ends in a slash, as every tar writer marks one.
fn member_name(path: &[u8], directory: bool) -> Vec<u8> {
    let mut name = Vec::with_capacity(path.len() + 2);
    name.push(b'.');
    name.extend_from_slice(path);
    if directory {
        name.push(b'/');
    }
    name
}

/// A timestamp as a PAX record's value: decimal seconds, with a fractional part when the
/// time carries one.
///
/// A negative time floors its seconds and carries the fraction up towards the next
/// second — the same convention the archive source reads back — so
/// `Timestamp { secs: -6, nanos: 750_000_000 }` is written `-5.250000000`, which is the
/// instant it names.
///
/// That is the decimal number the instant is, and the form GNU tar writes and reads for it
/// (observed, 1.35: `-5.25`). bsdtar writes the same instant `-6.75`, the whole second below
/// it and the fraction above that, and reads `-5.25` as a quarter second past five seconds
/// before the epoch (observed, 3.8.9). So a time before 1970 with a fraction is read from
/// this record as written by GNU tar and by this crate, and up to a second later by bsdtar;
/// a time with no fraction, and every time from 1970 on, has one reading.
///
/// A filesystem's stored fraction need not divide a second — ext4's is a thirty-bit field —
/// so an image this crate did not write can name more nanoseconds than there are in one.
/// Such a fraction is carried into the seconds before anything is written, so the record
/// names the instant the two fields describe and always holds a nine-digit fraction, rather
/// than a ten-digit one a reader would scale wrongly.
#[must_use]
fn pax_time(t: Timestamp) -> String {
    // Normalize first: every case below assumes a fraction smaller than a second.
    let t = Timestamp {
        secs: t
            .secs
            .saturating_add(i64::from(t.nanos / Timestamp::NANOS_PER_SEC)),
        nanos: t.nanos % Timestamp::NANOS_PER_SEC,
    };
    if t.nanos == 0 {
        return t.secs.to_string();
    }
    if t.secs < 0 {
        let whole = t.secs + 1;
        let frac = Timestamp::NANOS_PER_SEC - t.nanos;
        // A time inside the last second before the epoch has no negative whole part to
        // carry the sign, so the sign is written onto the zero.
        if whole == 0 {
            return format!("-0.{frac:09}");
        }
        return format!("{whole}.{frac:09}");
    }
    format!("{}.{:09}", t.secs, t.nanos)
}

/// The text record that states a POSIX ACL attribute's list a second time, for a reader that
/// applies only the text form, or `None` for any other attribute and for a value that
/// states no list.
///
/// GNU tar applies a `SCHILY.acl.access` or `SCHILY.acl.default` record on extraction and
/// not the binary `SCHILY.xattr.system.posix_acl_*` one (observed, GNU tar 1.35), so an
/// archive carrying only the binary form extracts there without its lists. Both are
/// written, and the archive source reads the binary one where both are present.
fn acl_text_record(
    path: &[u8],
    xattr: &crate::xattr::Xattr,
) -> Result<Option<Record>, ArchiveError> {
    let key = if xattr.name == Acl::ACCESS_NAME {
        "SCHILY.acl.access"
    } else if xattr.name == Acl::DEFAULT_NAME {
        "SCHILY.acl.default"
    } else {
        return Ok(None);
    };
    let acl = Acl::decode(&xattr.value).map_err(|source| ArchiveError::Acl {
        path: path.to_vec(),
        source,
    })?;
    Ok(acl.map(|acl| (key.to_string(), super::acl_text::write(&acl))))
}

/// A PAX record: its keyword and its value.
type Record = (String, Vec<u8>);

/// The records one extended attribute of the member at `path` is written as: the keyword its
/// value goes under, and for a POSIX ACL the text form beside it.
fn attribute_records(
    path: &[u8],
    xattr: &crate::xattr::Xattr,
) -> Result<(String, Option<Record>), ArchiveError> {
    Ok((
        pax_xattr_key(path, &xattr.name)?,
        acl_text_record(path, xattr)?,
    ))
}

/// The PAX keyword for an extended attribute, `SCHILY.xattr.<name>`.
///
/// A PAX record's keyword is text and cannot hold an `=` (its key/value delimiter) or a
/// newline (its record terminator), and a reader taking it as a C string ends it at a NUL, so
/// a name carrying any of the three, an empty name, or one that is not valid UTF-8 has no
/// faithful spelling. It is refused rather than flattened through U+FFFD or split at a
/// delimiter into a differently-named attribute, which would corrupt the round trip silently.
/// Standard attribute names are ASCII without these bytes.
fn pax_xattr_key(path: &[u8], name: &[u8]) -> Result<String, ArchiveError> {
    match std::str::from_utf8(name) {
        Ok(text) if !text.is_empty() && !text.contains(['=', '\n', '\0']) => {
            Ok(format!("SCHILY.xattr.{text}"))
        }
        _ => Err(ArchiveError::XattrNameUnrepresentable {
            path: path.to_vec(),
            name: name.to_vec(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A root holding one file under `names` names, which counts the reads of its nodes'
    /// attributes.
    #[cfg(feature = "ext")]
    struct Linked {
        names: usize,
        stats: usize,
    }

    #[cfg(feature = "ext")]
    impl FsTree for Linked {
        type Node = bool;

        fn family(&self) -> crate::Family {
            crate::Family::Ext
        }

        fn max_file_bytes(&self) -> u64 {
            u64::MAX
        }

        fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
        where
            E: From<TreeError>,
            F: FnMut(&mut Self, TreeEntry<bool>) -> Result<(), E>,
        {
            visit(self, TreeEntry::new(Vec::new(), NodeKind::Directory, false))?;
            for i in 0..self.names {
                let path = format!("/name{i}").into_bytes();
                let entry = TreeEntry::new(path, NodeKind::File { size: 5 }, true).shared(0);
                visit(self, entry)?;
            }
            Ok(())
        }

        fn stat(&mut self, node: &bool, _: &Synthesis) -> Result<Attributes, TreeError> {
            self.stats += 1;
            let meta = Metadata::new(0o640, Timestamp::from_secs(7)).owned_by(3, 4);
            let xattrs = if *node {
                vec![crate::Xattr {
                    name: b"user.note".to_vec(),
                    value: b"kept once".to_vec(),
                }]
            } else {
                Vec::new()
            };
            Ok(Attributes::read(meta, xattrs))
        }

        fn read_bytes(
            &mut self,
            _: &bool,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, TreeError> {
            let rest = &b"hello"[offset as usize..];
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            Ok(n)
        }

        fn link_target(&mut self, _: &bool) -> Result<Vec<u8>, TreeError> {
            unreachable!("the tree holds no link")
        }

        fn find(&mut self, _: &[u8]) -> Result<crate::tree::Child<bool>, TreeError> {
            unreachable!("the sink walks")
        }

        fn list(&mut self, _: &bool) -> Result<Vec<crate::tree::Child<bool>>, TreeError> {
            unreachable!("the sink walks")
        }

        fn usage(&mut self) -> Result<crate::tree::Usage, TreeError> {
            unreachable!("the sink walks")
        }
    }

    #[test]
    #[cfg(feature = "ext")]
    fn a_node_of_many_names_is_read_once_and_each_later_name_repeats_its_header() {
        let mut tree = Linked { names: 5, stats: 0 };
        let mut out = Vec::new();
        ArchiveSink::new(&mut out)
            .write_tree(&mut tree)
            .expect("writes");
        // The root and the file: four of the file's five names are links to the first.
        assert_eq!(tree.stats, 2);
        let mut archive = tar::Archive::new(out.as_slice());
        let mut links = 0;
        for member in archive.entries().expect("reads") {
            let member = member.expect("a member");
            let header = member.header();
            if header.entry_type() != EntryType::Link {
                continue;
            }
            links += 1;
            assert_eq!(header.mode().expect("a mode"), 0o640);
            assert_eq!(
                (header.uid().expect("uid"), header.gid().expect("gid")),
                (3, 4)
            );
            assert_eq!(header.mtime().expect("a time"), 7);
            assert_eq!(
                member.link_name_bytes().expect("a target").as_ref(),
                b"./name0"
            );
        }
        assert_eq!(links, 4);
    }

    #[test]
    #[cfg(feature = "ext")]
    fn a_budget_holds_what_an_archive_carries_to_its_sum_and_counts_a_link_as_nothing() {
        // One five-byte file under five names, with an attribute of nine. Both are an
        // archive's once, so a budget of fourteen carries all five names, and one of thirteen
        // refuses the file before a header for it is written.
        let mut tree = Linked { names: 5, stats: 0 };
        let mut out = Vec::new();
        ArchiveSink::new(&mut out)
            .budget(14)
            .write_tree(&mut tree)
            .expect("the file's bytes and its attribute's are within the budget");

        let mut tree = Linked { names: 5, stats: 0 };
        let mut refused = Vec::new();
        let err = ArchiveSink::new(&mut refused)
            .budget(13)
            .write_tree(&mut tree)
            .expect_err("the file passes the budget");
        assert!(
            matches!(
                &err,
                ArchiveError::Read(TreeError::LimitExceeded {
                    bound: crate::Bound::TotalBytes,
                    ..
                })
            ),
            "{err:?}"
        );
        let mut archive = tar::Archive::new(refused.as_slice());
        let names: Vec<Vec<u8>> = archive
            .entries()
            .expect("reads")
            .filter_map(Result::ok)
            .map(|member| member.path_bytes().into_owned())
            .collect();
        assert_eq!(
            names,
            vec![b"./".to_vec()],
            "the refused member left no header"
        );
    }

    #[test]
    #[cfg(feature = "ext")]
    fn a_survey_sums_what_a_write_declares_and_asks_about_a_node_once() {
        // A budget of exactly what the survey counts carries the tree, and one less does not.
        let mut tree = Linked { names: 5, stats: 0 };
        let found = ArchiveSink::new(std::io::sink())
            .survey(&mut tree)
            .expect("an archive holds the tree");
        assert_eq!(tree.stats, 2, "the root and the file");
        assert_eq!(
            (found.entries, found.file_bytes, found.attribute_bytes),
            (6, 5, 9)
        );
        for (budget, carried) in [
            (found.declared_bytes(), true),
            (found.declared_bytes() - 1, false),
        ] {
            let wrote = ArchiveSink::new(std::io::sink())
                .budget(budget)
                .write_tree(&mut Linked { names: 5, stats: 0 });
            assert_eq!(wrote.is_ok(), carried, "{budget}");
        }
    }

    #[test]
    #[cfg(feature = "ext")]
    fn a_survey_refuses_what_an_archive_cannot_hold_as_the_write_does() {
        use crate::ext::{FormatOptions, Reader, format};
        use crate::source::TreeBuilder;

        let time = Timestamp::from_secs(1_700_000_000);
        let meta = Metadata::new(0o644, time);
        let options = || FormatOptions::new([7; 16], time, [0; 16]);
        let survey = |source| {
            let image = format(source, 8 << 20, options()).expect("format");
            let mut reader = Reader::open(std::io::Cursor::new(image.into_bytes())).expect("open");
            let met = ArchiveSink::new(std::io::sink()).survey(&mut reader);
            let wrote = ArchiveSink::new(std::io::sink()).write_tree(&mut reader);
            // The verdict is one verdict, met before a byte is written.
            let (met, wrote) = (met.expect_err("refused"), wrote.expect_err("refused"));
            assert_eq!(met.to_string(), wrote.to_string());
            met
        };
        let socket = TreeBuilder::new().socket(b"/s".to_vec(), meta);
        assert!(matches!(
            survey(socket),
            ArchiveError::Unrepresentable { .. }
        ));
        let attribute = TreeBuilder::new()
            .file(b"/a".to_vec(), b"", meta)
            .xattr(b"user.k=v".to_vec(), b"x".to_vec());
        assert!(matches!(
            survey(attribute),
            ArchiveError::XattrNameUnrepresentable { .. }
        ));
    }

    /// A root holding `files` files of ten bytes, read leniently, whose reads of file `i` fail as
    /// damage of its own where `rotten` says, and whose account holds what an open went past
    /// where `opened` says.
    #[cfg(feature = "ext")]
    struct Rotten {
        files: u64,
        rotten: bool,
        passed: crate::finding::PassedDeviations,
    }

    #[cfg(feature = "ext")]
    impl Rotten {
        fn new(files: u64, rotten: bool, opened: bool) -> Self {
            let mut passed = crate::finding::PassedDeviations::new();
            if opened {
                passed.note(crate::finding::Finding {
                    severity: crate::Severity::Integrity,
                    family: crate::Family::Ext,
                    category: "superblock".into(),
                    offset: None,
                    coordinates: Vec::new(),
                    detail: "a copy differs".to_string(),
                });
            }
            Self {
                files,
                rotten,
                passed,
            }
        }
    }

    #[cfg(feature = "ext")]
    impl FsTree for Rotten {
        type Node = u64;

        fn family(&self) -> crate::Family {
            crate::Family::Ext
        }

        fn max_file_bytes(&self) -> u64 {
            u64::MAX
        }

        fn walk_tree<E, F>(&mut self, mut visit: F) -> Result<(), E>
        where
            E: From<TreeError>,
            F: FnMut(&mut Self, TreeEntry<u64>) -> Result<(), E>,
        {
            visit(self, TreeEntry::new(Vec::new(), NodeKind::Directory, 0))?;
            for i in 0..self.files {
                self.passed.reach();
                let path = format!("/f{i}").into_bytes();
                visit(self, TreeEntry::new(path, NodeKind::File { size: 10 }, i))?;
            }
            Ok(())
        }

        fn stat(&mut self, _: &u64, _: &Synthesis) -> Result<Attributes, TreeError> {
            let meta = Metadata::new(0o644, Timestamp::from_secs(7));
            Ok(Attributes::read(meta, Vec::new()))
        }

        fn read_bytes(
            &mut self,
            node: &u64,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, TreeError> {
            if self.rotten {
                return Err(TreeError::Malformed {
                    family: crate::Family::Ext,
                    detail: format!("block {node} is past the image"),
                });
            }
            let n = usize::try_from(10u64.saturating_sub(offset))
                .expect("ten at most")
                .min(buf.len());
            buf[..n].fill(b'x');
            Ok(n)
        }

        fn link_target(&mut self, _: &u64) -> Result<Vec<u8>, TreeError> {
            unreachable!("the tree holds no link")
        }

        fn find(&mut self, _: &[u8]) -> Result<crate::tree::Child<u64>, TreeError> {
            unreachable!("the sink walks")
        }

        fn list(&mut self, _: &u64) -> Result<Vec<crate::tree::Child<u64>>, TreeError> {
            unreachable!("the sink walks")
        }

        fn usage(&mut self) -> Result<crate::tree::Usage, TreeError> {
            unreachable!("the sink walks")
        }

        fn passed_deviations(&self) -> &crate::finding::PassedDeviations {
            &self.passed
        }

        fn read_on_past(&mut self, error: TreeError) -> Result<(), TreeError> {
            crate::tree::read_on_past(crate::ReadPolicy::Lenient, &mut self.passed, error)
        }
    }

    #[test]
    #[cfg(feature = "ext")]
    fn a_tree_read_past_a_deviation_no_entry_carries_is_not_faithful() {
        // What the open went past is on no entry, and the tree read through it is not the one
        // a strict read hands back.
        let fidelity = ArchiveSink::new(std::io::sink())
            .write_tree(&mut Rotten::new(3, false, true))
            .expect("a lenient read");
        assert!(fidelity.read_past().is_empty());
        assert!(!fidelity.is_faithful());

        let fidelity = ArchiveSink::new(std::io::sink())
            .write_tree(&mut Rotten::new(3, false, false))
            .expect("a read");
        assert!(fidelity.is_faithful());
    }

    #[test]
    #[cfg(feature = "ext")]
    fn every_entry_read_past_is_named_past_what_the_account_holds() {
        // The account holds a hundred deviations and says it met more; each file read past one
        // is named whether or not its deviation is among them.
        let files = crate::finding::PassedDeviations::MAX as u64 + 50;
        let mut tree = Rotten::new(files, true, false);
        let fidelity = ArchiveSink::new(std::io::sink())
            .write_tree(&mut tree)
            .expect("a lenient read");
        let named: Vec<Vec<u8>> = (0..files).map(|i| format!("/f{i}").into_bytes()).collect();
        assert_eq!(fidelity.read_past(), named);
        assert!(!fidelity.has_more_read_past());
        assert_eq!(
            tree.passed.findings().len(),
            crate::finding::PassedDeviations::MAX
        );
        assert!(tree.passed.has_more());
    }

    #[test]
    fn a_name_or_a_target_a_header_does_not_hold_whole_leaves_its_field_empty() {
        let blank = Header::new_ustar();
        let long = "n".repeat(101);
        let deep = format!("./{}/{}", "d".repeat(90), "n".repeat(120));
        let wide = format!("./{}/{}", "d".repeat(160), "n".repeat(60));
        let fits = format!("./{}/{}", "d".repeat(120), "n".repeat(60));
        for (name, held) in [
            ("./short", true),
            (fits.as_str(), true),
            (long.as_str(), false),
            (deep.as_str(), false),
            (wide.as_str(), false),
            ("./up/../name", false),
        ] {
            for target in [None, Some("to"), Some(long.as_str())] {
                let mut header = Header::new_ustar();
                name_fields(&mut header, name.as_bytes(), target.map(str::as_bytes));
                let (old, ustar) = (header.as_old(), header.as_ustar().expect("ustar"));
                if held {
                    // The field holds the name less the `./` the record keeps.
                    assert_eq!(header.path_bytes().as_ref(), &name.as_bytes()[2..]);
                } else {
                    let empty = blank.as_ustar().expect("ustar");
                    assert_eq!(
                        (&old.name[..], &ustar.prefix[..]),
                        (&blank.as_old().name[..], &empty.prefix[..]),
                        "{name}"
                    );
                }
                match target {
                    Some("to") => assert_eq!(
                        header.link_name_bytes().as_deref(),
                        Some(&b"to"[..]),
                        "{name}"
                    ),
                    _ => assert_eq!(old.linkname, blank.as_old().linkname, "{name}"),
                }
            }
        }
    }

    #[test]
    fn a_number_a_header_has_no_octal_for_is_bounded_there_and_whole_in_its_record() {
        // Every field, at the largest value it holds, one past it, and far past it: digits
        // and the byte that ends them, whatever the value, and the value itself up to the
        // largest.
        let field = |bytes: &[u8]| {
            let (end, digits) = bytes.split_last().expect("a field");
            assert_eq!(*end, 0, "{bytes:?}");
            assert!(
                digits.iter().all(|d| (b'0'..=b'7').contains(d)),
                "{bytes:?}"
            );
            u64::from_str_radix(std::str::from_utf8(digits).expect("digits"), 8).expect("octal")
        };
        for id in [0, 1000, 2_097_151, 2_097_152, 3_000_000, u32::MAX] {
            for secs in [
                0,
                1 << 32,
                8_589_934_591,
                8_589_934_592,
                i64::MAX,
                -1,
                i64::MIN,
            ] {
                for size in [0, 5, 8_589_934_591, 8_589_934_592, u64::MAX] {
                    let meta = Metadata::new(0o644, Timestamp::from_secs(secs)).owned_by(id, id);
                    let mut header = Header::new_ustar();
                    set_numbers(&mut header, &meta, size);
                    let old = header.as_old();
                    let want_id = u64::from(id).min(2_097_151);
                    assert_eq!(field(&old.uid), want_id);
                    assert_eq!(field(&old.gid), want_id);
                    assert_eq!(
                        field(&old.mtime),
                        u64::try_from(secs).unwrap_or(0).min(8_589_934_591)
                    );
                    let held = size <= 8_589_934_591;
                    assert_eq!(field(&old.size), if held { size } else { 0 });
                    let record = (!held).then(|| ("size".into(), size.to_string().into_bytes()));
                    assert_eq!(size_record(size), record);
                }
            }
        }
    }

    #[test]
    fn a_member_is_named_relative_to_the_archive_root() {
        assert_eq!(member_name(b"/etc/hostname", false), b"./etc/hostname");
        assert_eq!(member_name(b"/etc", true), b"./etc/");
        // The root has no name of its own, so it is the bare `./` — which is exactly what
        // the archive source reads back as the filesystem root.
        assert_eq!(member_name(b"", true), b"./");
    }

    #[test]
    fn a_device_number_fills_the_header_field_as_far_as_it_reads_back() {
        // Seven digits and a terminator up to 2097151, eight filling the field up to
        // 16777215 — Darwin's twenty-four-bit minor numbers among them — and each reads back
        // through the header as the number written.
        for value in [0u32, 3, 0o777_7777, 0o1000_0000, 16_777_215] {
            let mut header = Header::new_ustar();
            let ustar = header.as_ustar_mut().expect("a ustar header");
            assert!(device_field(&mut ustar.dev_minor, value), "{value}");
            assert_eq!(header.device_minor().expect("a number"), Some(value));
        }
        // The seven-digit form is the one every tar writer spells, so an archive of ordinary
        // devices is the bytes it is without this.
        let mut ours = Header::new_ustar();
        device_field(&mut ours.as_ustar_mut().expect("ustar").dev_minor, 3);
        let mut theirs = Header::new_ustar();
        theirs.set_device_minor(3).expect("a ustar header");
        assert_eq!(ours.as_bytes(), theirs.as_bytes());
        // Past eight digits there is no spelling, and nothing is written.
        let mut header = Header::new_ustar();
        let ustar = header.as_ustar_mut().expect("a ustar header");
        assert!(!device_field(&mut ustar.dev_minor, DEVICE_MAX + 1));
    }

    #[test]
    fn a_pax_xattr_key_is_built_for_a_plain_name_and_refused_otherwise() {
        // A standard ASCII name becomes the SCHILY.xattr keyword.
        assert_eq!(
            pax_xattr_key(b"/f", b"user.comment").unwrap(),
            "SCHILY.xattr.user.comment"
        );

        // A name a PAX keyword cannot carry faithfully is a typed error, not a silently
        // corrupted record: an embedded '=' or newline (the record's own delimiters), a NUL a
        // C-string reader ends the keyword at, no name at all, or a byte that is not valid UTF-8.
        for bad in [
            &b"user.a=b"[..],
            b"user.a\nb",
            b"user.a\0b",
            b"",
            b"user.\xff",
        ] {
            assert!(
                matches!(
                    pax_xattr_key(b"/f", bad),
                    Err(ArchiveError::XattrNameUnrepresentable { .. })
                ),
                "name {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn a_pax_time_is_the_instant_it_names() {
        assert_eq!(pax_time(Timestamp::from_secs(1_700_000_000)), "1700000000");
        assert_eq!(
            pax_time(Timestamp {
                secs: 1_700_000_000,
                nanos: 123_456_789
            }),
            "1700000000.123456789"
        );
        // A negative time stores the floored second and the fraction up to the next one;
        // the decimal form is the instant itself.
        assert_eq!(
            pax_time(Timestamp {
                secs: -6,
                nanos: 750_000_000
            }),
            "-5.250000000"
        );
        // Inside the last second before the epoch there is no negative whole part, so the
        // sign is written onto the zero.
        assert_eq!(
            pax_time(Timestamp {
                secs: -1,
                nanos: 500_000_000
            }),
            "-0.500000000"
        );
        assert_eq!(pax_time(Timestamp::from_secs(-1)), "-1");
    }

    #[test]
    fn a_pax_time_carries_an_over_long_fraction_into_the_seconds() {
        // A filesystem's stored fraction need not divide a second, so an image this crate
        // did not write can name more nanoseconds than a second holds. The record still
        // names the instant the two fields describe, with a nine-digit fraction: writing the
        // raw value would make a ten-digit one, which a reader scales as a tenth of what was
        // meant.
        assert_eq!(
            pax_time(Timestamp {
                secs: 100,
                nanos: 1_073_741_823 // the largest ext4's field holds
            }),
            "101.073741823"
        );
        // The same on the negative side, where the fraction is written as the distance to
        // the next second — the subtraction that an over-long fraction would otherwise
        // take below zero.
        assert_eq!(
            pax_time(Timestamp {
                secs: -6,
                nanos: 1_073_741_823
            }),
            "-4.926258177"
        );
        // A whole number of extra seconds leaves no fraction at all.
        assert_eq!(
            pax_time(Timestamp {
                secs: 10,
                nanos: 2_000_000_000
            }),
            "12"
        );
    }
}
