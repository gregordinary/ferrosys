//! Tar archives with PAX extensions, in both directions: [`ArchiveSource`] reads one into
//! the entries a format consumes, and [`ArchiveSink`] writes a filesystem's contents back out
//! as one. An archive that makes the round trip describes the same filesystem at both ends.
//!
//! [`ArchiveSource`] parses a tar stream into the [`SourceEntry`] list the model
//! consumes, carrying the fidelity a package-built rootfs needs: ownership and mode
//! bits, access/change/modification times (the latter two from PAX records), fast
//! and slow symlinks, hard links, device / FIFO nodes, extended attributes from
//! `SCHILY.xattr.*` records, and POSIX ACLs — from the binary version-2 form of a
//! `system.posix_acl_*` attribute, or the text form of a `SCHILY.acl.access` /
//! `SCHILY.acl.default` record — which arrive as one [`Acl`] whichever form carried them
//! and leave as the version-2 `posix_acl_xattr` bytes every boundary speaks. Narrowing
//! that to whatever a filesystem stores is the family's own work.
//!
//! A member may carry a list in both forms, as GNU tar's `--acls --xattrs` writes it. The
//! binary record is the list then, wherever it sits among the member's records: its ids
//! are the ones `getxattr` returned where the archive was made, and a text record beside
//! it is not read. A text record alone is the list, and a user or group it names by name
//! is resolved through the [`AccountNames`] the caller supplies and then the archive's own
//! `etc/passwd` and `etc/group`.
//!
//! An archive's own root member (`./`) describes the filesystem root: its mode,
//! ownership, times, and extended attributes become the root directory's.
//!
//! Parsing is fallible up front and infallible after: both constructors read every
//! header, path, and PAX record while parsing and return an [`ArchiveError`] on a
//! malformed or unsupported entry, so the [`Source`] the model later consumes cannot
//! fail. An entry type the model cannot represent is a typed error, never a silently
//! dropped entry.
//!
//! The two constructors differ in where a regular file's *contents* live.
//! [`ArchiveSource::from_reader`] takes any stream and reads every body into memory, so a
//! format needs the sum of the archive's file bytes. [`ArchiveSource::from_path`] opens
//! the archive itself, records where each body lies, and reads it only when that file is
//! placed, a window at a time — so a format needs one window. The handles keep the archive
//! open, and it must not be modified in place until the format finishes.
//!
//! Framing the tar stream and parsing its PAX records is this module's own work
//! (see `blocks`), so a PAX value carrying any byte — a newline included, which a
//! binary ACL naming user or group 10 produces — is read intact.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tar::EntryType;

use crate::acl::Acl;
use crate::source::{EntryKind, FileContent, FileRange, Metadata, Source, SourceEntry};
use crate::time::Timestamp;
use crate::xattr::Xattr;

mod acl_text;
mod blocks;
mod names;
mod sink;

use acl_text::TextError;
use blocks::{Member, MemberBody, PaxRecords};
pub use names::AccountNames;
pub use sink::ArchiveSink;

/// A failure reading or interpreting a tar archive.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArchiveError {
    /// An I/O error reading the archive stream.
    #[error("reading archive: {0}")]
    Io(#[from] std::io::Error),
    /// An entry could not be interpreted.
    #[error("archive entry {}: {reason}", crate::escape::printable(path))]
    #[non_exhaustive]
    Bad {
        /// The offending entry's path.
        path: Vec<u8>,
        /// What was wrong.
        reason: &'static str,
    },
    /// An entry has a type the model cannot represent.
    #[error(
        "archive entry {} has an unsupported type",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    Unsupported {
        /// The offending entry's path.
        path: Vec<u8>,
    },
    /// The archive's block structure, a header checksum, or a PAX extended header
    /// could not be read. The failure is in the framing rather than in one entry,
    /// so it names no path.
    #[error("malformed archive: {reason}")]
    #[non_exhaustive]
    Malformed {
        /// What was wrong.
        reason: &'static str,
    },
    /// The stream is a *compressed* archive, named by the magic at its head. This parser
    /// reads uncompressed tar, so the archive has to be decompressed first — through a pipe
    /// into [`ArchiveSource::from_reader`], or into a file for
    /// [`from_path`](ArchiveSource::from_path) to keep each member on disk.
    ///
    /// It is a variant of its own because everything else this parser could say about such
    /// a stream is about tar framing the caller never wrote, and the one useful fact — that
    /// these are gzip's bytes — is the one a message about framing does not carry.
    #[error(
        "the archive is {format}-compressed, and this reads uncompressed tar: decompress it first"
    )]
    #[non_exhaustive]
    Compressed {
        /// The compression format the head of the stream identifies: `gzip`, `zstd`, `xz`,
        /// `bzip2`, `lz4`, `lzma`, `lzop`, or `compress`.
        format: &'static str,
    },
    /// A `system.posix_acl_*` or `SCHILY.acl.*` record could not be translated into a valid
    /// ACL, or an entry's stored ACL could not be translated into one.
    #[error(
        "archive entry {} has an invalid ACL: {source}",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    Acl {
        /// The offending entry's path.
        path: Vec<u8>,
        /// The underlying ACL error.
        source: crate::acl::AclError,
    },
    /// A `SCHILY.acl.*` text record names a user or group by a name that neither the
    /// [`AccountNames`] the caller supplied nor the archive's own `etc/passwd` and
    /// `etc/group` define, and carries no id for it.
    #[error(
        "archive entry {}: its ACL names {account} {}, which neither the supplied account \
         names nor the archive's own etc/{} define",
        crate::escape::printable(path),
        crate::escape::printable(name.as_bytes()),
        if *account == "user" { "passwd" } else { "group" }
    )]
    #[non_exhaustive]
    AclNameUnresolved {
        /// The offending entry's path.
        path: Vec<u8>,
        /// Which kind of account the entry names: `user` or `group`.
        account: &'static str,
        /// The name as the record spells it.
        name: String,
    },
    /// The filesystem being written out could not be read.
    #[error(transparent)]
    Read(#[from] crate::tree::TreeError),
    /// A file's storage yielded fewer bytes than the length the image records for it, so
    /// its member would be shorter than the header declares and every member after it read
    /// out of step. The archive is refused rather than written mis-framed, as an extraction
    /// to a directory refuses the same file.
    #[error(
        "{}: the image records {size} bytes and its storage yielded {got}",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    ShortRead {
        /// The entry's path within the image.
        path: Vec<u8>,
        /// The length the image records.
        size: u64,
        /// The bytes its storage yielded.
        got: u64,
    },
    /// The filesystem holds an entry a tar archive has no way to express: a socket, which
    /// has no entry type at all. It is a typed error rather than an archive quietly missing
    /// a file.
    #[error(
        "{} is a socket, which a tar archive has no entry type for: writing it out would \
         drop it silently",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    Unrepresentable {
        /// The offending entry's path.
        path: Vec<u8>,
    },
    /// A device node whose numbers a tar header cannot hold. The header's field takes eight
    /// octal digits at most, so a major or minor number past 16777215 has no spelling there,
    /// and a reader that honours no PAX record for it would read another device. It is a
    /// typed error rather than an archive naming the wrong node.
    #[error(
        "{} is device {major}:{minor}, a number a tar header cannot hold",
        crate::escape::printable(path)
    )]
    #[non_exhaustive]
    DeviceUnrepresentable {
        /// The offending entry's path.
        path: Vec<u8>,
        /// The major number.
        major: u32,
        /// The minor number.
        minor: u32,
    },
    /// An extended-attribute name a PAX record's keyword cannot carry faithfully: it holds
    /// an `=` or a newline — the record's own delimiters — or a NUL, is empty, or is not valid
    /// UTF-8. It is refused rather than written as a differently-named attribute.
    #[error(
        "{}: extended-attribute name {} cannot be written to a PAX record: it holds an '=', \
         a newline or a NUL, is empty, or is not valid UTF-8",
        crate::escape::printable(path),
        crate::escape::printable(name)
    )]
    #[non_exhaustive]
    XattrNameUnrepresentable {
        /// The entry carrying the attribute.
        path: Vec<u8>,
        /// The offending attribute name.
        name: Vec<u8>,
    },
}

impl ArchiveError {
    /// Classify the failure of writing one member's body that the filesystem did not raise.
    ///
    /// `tar` copies a body out of a reader, so a failure there is the destination's or the
    /// filesystem's. The filesystem's is handed back as [`ArchiveError::Read`] by the sink,
    /// which kept it; this is the other kind, and the path names the member being written —
    /// which a bare i/o error would not.
    fn from_body_io(e: std::io::Error, path: &[u8]) -> Self {
        ArchiveError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", crate::escape::printable(path)),
        ))
    }
}

/// A [`Source`] that yields the entries parsed from a tar archive.
///
/// Build one with [`from_reader`](Self::from_reader), which reads the whole archive into
/// memory, or [`from_path`](Self::from_path), which leaves each file's bytes on disk
/// until that file is placed. Both produce byte-identical images.
pub struct ArchiveSource {
    entries: Vec<SourceEntry>,
}

impl ArchiveSource {
    /// Parse an entire tar archive from `reader` into a source.
    ///
    /// # Errors
    ///
    /// An [`ArchiveError`] if the stream cannot be read or an entry cannot be
    /// represented.
    pub fn from_reader<R: Read>(reader: R) -> Result<Self, ArchiveError> {
        Self::from_reader_with_names(reader, &AccountNames::new())
    }

    /// [`from_reader`](Self::from_reader), resolving a name an ACL's text record names a
    /// user or group by through `names` before the archive's own `etc/passwd` and
    /// `etc/group`.
    ///
    /// # Errors
    ///
    /// As [`from_reader`](Self::from_reader).
    pub fn from_reader_with_names<R: Read>(
        reader: R,
        names: &AccountNames,
    ) -> Result<Self, ArchiveError> {
        let entries = parse_members(blocks::read_members(reader)?, None, names)?;
        Ok(Self { entries })
    }

    /// Open the tar archive at `path` and parse it, leaving every file's bytes on disk
    /// until the file is placed.
    ///
    /// This is the memory-shaped alternative to [`from_reader`](Self::from_reader): the
    /// entry records, their paths, their metadata, and their extended attributes are read
    /// up front exactly as they are there, but a regular file's *contents* become a
    /// handle into the archive rather than a buffer, read a window at a time as the file is
    /// placed. A format's peak memory becomes one window rather than the sum of every file,
    /// which for a rootfs archive is the difference between gigabytes and a mebibyte.
    ///
    /// The archive is checked to hold every body it declares, so a truncated archive
    /// fails here rather than part-way through writing an image.
    ///
    /// # The archive must not change until the format finishes
    ///
    /// The bytes are read when each file is placed, so an edit between parsing and
    /// formatting reaches the image — as wrong bytes, not as an error. The descriptor is
    /// held open for the source's whole life, which narrows the exposure to exactly the
    /// case that matters: replacing the archive by writing a new file and renaming it
    /// into place leaves the original inode readable and the format unaffected, while an
    /// **in-place** modification or a truncation of the same inode does reach it.
    ///
    /// # Errors
    ///
    /// An [`ArchiveError`] if `path` cannot be opened, the archive cannot be read, or an
    /// entry cannot be represented.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        Self::from_path_with_names(path, &AccountNames::new())
    }

    /// [`from_path`](Self::from_path), resolving a name an ACL's text record names a user
    /// or group by through `names` before the archive's own `etc/passwd` and `etc/group`.
    ///
    /// # Errors
    ///
    /// As [`from_path`](Self::from_path).
    pub fn from_path_with_names(
        path: impl AsRef<Path>,
        names: &AccountNames,
    ) -> Result<Self, ArchiveError> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let members = blocks::read_members_seeking(&file)?;
        let backing = (Arc::new(file), path.to_path_buf());
        let entries = parse_members(members, Some(&backing), names)?;
        Ok(Self { entries })
    }

    /// The number of entries parsed, counting the archive's root member when it has
    /// one.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the archive contributed no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Source for ArchiveSource {
    fn into_entries(self) -> Vec<SourceEntry> {
        self.entries
    }
}

/// The PAX records this source understands, gathered before the entry body is read.
/// Each ACL is chosen once every record is seen, since a member may carry it in the
/// binary form, the text form, or both.
#[derive(Default)]
struct Pax {
    uid: Option<u64>,
    gid: Option<u64>,
    atime: Option<Timestamp>,
    ctime: Option<Timestamp>,
    mtime: Option<Timestamp>,
    xattrs: Vec<Xattr>,
    acl_access: Option<Acl>,
    acl_default: Option<Acl>,
    /// A device node's numbers from `SCHILY.devmajor` and `SCHILY.devminor`, which carry a
    /// number past what the header's seven octal digits hold.
    devmajor: Option<u32>,
    /// The same for the minor number.
    devminor: Option<u32>,
}

/// A header time field holding a negative number, or `None` for any other.
///
/// Observed: GNU tar 1.35, whose default format is `gnu`, writes a time before 1970 in the
/// binary form a numeric field takes past its octal range — the field read as one big-endian
/// two's-complement number, its leading byte `0xFF` for a negative one. The octal form and
/// the binary form of a positive number are what the `tar` crate decodes; this is the one it
/// decodes as unsigned.
fn negative_header_time(field: &[u8; 12]) -> Option<i64> {
    if field[0] != 0xFF {
        return None;
    }
    let value = field
        .iter()
        .fold(0i128, |acc, &byte| (acc << 8) | i128::from(byte))
        - (1i128 << 96);
    i64::try_from(value).ok()
}

/// Parse every member into a [`SourceEntry`].
///
/// Every member's records are read before any body is taken, so a name an ACL's text
/// record spells resolves through the archive's own `etc/passwd` and `etc/group` wherever
/// in the archive those sit. They are read once, and only when a member carries a text
/// record that names an account its caller's table does not define.
///
/// `backing` is the open archive a located body is read from later, present only for a
/// source built by [`ArchiveSource::from_path`].
fn parse_members(
    members: Vec<Member>,
    backing: Option<&(Arc<File>, PathBuf)>,
    names: &AccountNames,
) -> Result<Vec<SourceEntry>, ArchiveError> {
    let mut own: Option<AccountNames> = None;
    let mut paxes = Vec::with_capacity(members.len());
    for m in &members {
        let path = member_path(&m.path);
        let mut failed: Option<std::io::Error> = None;
        let mut resolve = |account, name: &str| {
            if let Some(id) = names.lookup(account, name) {
                return Some(id);
            }
            if own.is_none() {
                match names::own_names(&members, backing) {
                    Ok(table) => own = Some(table),
                    Err(e) => {
                        failed = Some(e);
                        return None;
                    }
                }
            }
            own.as_ref().and_then(|table| table.lookup(account, name))
        };
        let pax = collect_pax(&m.records, &path, &mut resolve);
        if let Some(e) = failed {
            return Err(ArchiveError::Io(e));
        }
        paxes.push(pax?);
    }
    members
        .into_iter()
        .zip(paxes)
        .map(|(m, pax)| parse_entry(m, pax, backing))
        .collect()
}

/// The filesystem path a member names: its archive path made absolute, with the
/// archive's root member (`./`) naming the filesystem root.
fn member_path(raw: &[u8]) -> Vec<u8> {
    normalize(raw).unwrap_or_else(|| b"/".to_vec())
}

/// Parse one archive member, its records already read, into a [`SourceEntry`].
fn parse_entry(
    member: Member,
    pax: Pax,
    backing: Option<&(Arc<File>, PathBuf)>,
) -> Result<SourceEntry, ArchiveError> {
    let Member {
        header,
        path: raw_path,
        link,
        body,
        ..
    } = member;
    // The archive's root member (`./`) describes the filesystem root, which already
    // exists: the model applies its metadata to inode 2 rather than creating an inode.
    let path = member_path(&raw_path);

    // A numeric field that is not the digits its form takes is the member's fault, named
    // with it, like every other field of the member that does not parse.
    let field = |reason: &'static str| {
        let path = path.clone();
        move |_: std::io::Error| ArchiveError::Bad { path, reason }
    };
    let mode = (header.mode().map_err(field("malformed mode"))? & 0o7777) as u16;
    // A PAX `uid`/`gid` record is authoritative over the header field, so ownership is
    // read from the record when the archive carries one and falls back to the header
    // otherwise — the same precedence the mtime path uses, taken from the record directly
    // rather than left to the tar layer to fold into the header. An owner is a 32-bit id,
    // so whichever source supplies the id is refused past that rather than truncated,
    // which would silently reassign ownership (e.g. 2^32 to root).
    let uid = match pax.uid {
        Some(id) => id,
        None => header.uid().map_err(field("malformed uid"))?,
    };
    let uid = u32::try_from(uid).map_err(|_| ArchiveError::Bad {
        path: path.clone(),
        reason: "the uid is past the 32 bits an owner holds",
    })?;
    let gid = match pax.gid {
        Some(id) => id,
        None => header.gid().map_err(field("malformed gid"))?,
    };
    let gid = u32::try_from(gid).map_err(|_| ArchiveError::Bad {
        path: path.clone(),
        reason: "the gid is past the 32 bits a group holds",
    })?;
    // The header carries whole-second mtime; a PAX record refines it (and adds
    // sub-second precision). PAX atime/ctime fall back to the modification time. A
    // malformed header mtime is a typed error, not a silent fallback to the epoch.
    let mtime = match (pax.mtime, negative_header_time(&header.as_old().mtime)) {
        (Some(t), _) => t,
        (None, Some(secs)) => Timestamp::from_secs(secs),
        (None, None) => {
            let secs = header.mtime().map_err(|_| ArchiveError::Bad {
                path: path.clone(),
                reason: "malformed modification time",
            })?;
            // The header carries an unsigned second count; a value past the signed seconds a
            // timestamp holds is refused rather than truncated, which would silently reassign
            // a far-future time to one before 1970 (the same guard the uid/gid path uses).
            let secs = i64::try_from(secs).map_err(|_| ArchiveError::Bad {
                path: path.clone(),
                reason: "the modification time is past the seconds a timestamp holds",
            })?;
            Timestamp::from_secs(secs)
        }
    };
    let meta = Metadata::new(mode, mtime).owned_by(uid, gid).with_times(
        pax.atime.unwrap_or(mtime),
        pax.ctime.unwrap_or(mtime),
        mtime,
    );

    let kind = match header.entry_type() {
        // A member of a file's type whose name ends in a slash is a directory. The oldest tar
        // format has no type for one and marks it so, and GNU tar 1.35 and bsdtar 3.8.9 both
        // make one of it whichever header form carries it, the name from the header or from a
        // PAX `path` record, and of the contiguous type as of the regular one (observed). One
        // holding a body is another matter: GNU tar skips the body and bsdtar reads its first
        // block as the next header (observed), so an archive with one has no one reading, and
        // is refused.
        EntryType::Regular | EntryType::Continuous if raw_path.ends_with(b"/") => {
            let held = match &body {
                MemberBody::Bytes(bytes) => bytes.len() as u64,
                MemberBody::Range { len, .. } => *len,
            };
            if held != 0 {
                return Err(ArchiveError::Bad {
                    path,
                    reason: "a member named as a directory, its name ending in a slash, \
                             holds a body",
                });
            }
            EntryKind::Directory
        }
        // A regular file: its bytes, or where a seekable archive holds them.
        EntryType::Regular | EntryType::Continuous => EntryKind::File(match body {
            MemberBody::Bytes(bytes) => FileContent::Owned(bytes),
            MemberBody::Range { offset, len } => {
                let (file, archive) = backing.expect("a located body comes from a backed parse");
                FileContent::Range(FileRange::new(
                    Arc::clone(file),
                    archive.clone(),
                    offset,
                    len,
                ))
            }
        }),
        EntryType::Directory => EntryKind::Directory,
        EntryType::Symlink => EntryKind::Symlink(link_target(link, &path)?),
        EntryType::Link => {
            // A hard link's target is a path within the archive.
            let target = link_target(link, &path)?;
            let target = normalize(&target).ok_or(ArchiveError::Bad {
                path: path.clone(),
                reason: "hard link targets the archive root",
            })?;
            EntryKind::HardLink { target }
        }
        EntryType::Char => {
            let (major, minor) = device(&header, &pax, &path)?;
            EntryKind::CharDevice { major, minor }
        }
        EntryType::Block => {
            let (major, minor) = device(&header, &pax, &path)?;
            EntryKind::BlockDevice { major, minor }
        }
        EntryType::Fifo => EntryKind::Fifo,
        _ => return Err(ArchiveError::Unsupported { path }),
    };

    // Whichever form an ACL arrived in — a binary version-2 attribute or SCHILY text — it
    // leaves here as the one form every boundary speaks, and the family narrows it and
    // holds it to the mode and the kind of entry it is stated for.
    let mut xattrs = pax.xattrs;
    for (name, acl) in [
        (Acl::ACCESS_NAME, &pax.acl_access),
        (Acl::DEFAULT_NAME, &pax.acl_default),
    ] {
        if let Some(acl) = acl {
            xattrs.push(Xattr {
                name: name.to_vec(),
                value: acl.encode(),
            });
        }
    }

    Ok(SourceEntry {
        path,
        kind,
        meta,
        xattrs,
        darwin: None,
    })
}

/// Take a symlink or hard link's target, which a link must have.
fn link_target(link: Option<Vec<u8>>, path: &[u8]) -> Result<Vec<u8>, ArchiveError> {
    link.ok_or(ArchiveError::Bad {
        path: path.to_vec(),
        reason: "link has no target",
    })
}

/// Read a device node's major/minor numbers: each from its PAX record where the member has
/// one, which is authoritative over the header field it shadows, and from the header
/// otherwise.
fn device(header: &tar::Header, pax: &Pax, path: &[u8]) -> Result<(u32, u32), ArchiveError> {
    let major = match pax.devmajor {
        Some(major) => major,
        None => header
            .device_major()
            .map_err(|_| ArchiveError::Bad {
                path: path.to_vec(),
                reason: "malformed device major number",
            })?
            .ok_or(ArchiveError::Bad {
                path: path.to_vec(),
                reason: "device has no major number",
            })?,
    };
    let minor = match pax.devminor {
        Some(minor) => minor,
        None => header
            .device_minor()
            .map_err(|_| ArchiveError::Bad {
                path: path.to_vec(),
                reason: "malformed device minor number",
            })?
            .ok_or(ArchiveError::Bad {
                path: path.to_vec(),
                reason: "device has no minor number",
            })?,
    };
    Ok((major, minor))
}

/// The records one list may arrive in: the binary version-2 attribute and the text form.
/// A repeated record takes its last value, as every PAX field does.
#[derive(Default)]
struct AclRecords<'a> {
    binary: Option<&'a [u8]>,
    text: Option<&'a [u8]>,
}

impl AclRecords<'_> {
    /// Whether either record is present.
    fn any(&self) -> bool {
        self.binary.is_some() || self.text.is_some()
    }

    /// The list the records state: the binary record's where there is one, and the text
    /// record's otherwise. A text record a binary one stands beside is not read, so a name
    /// in it that nothing resolves is no error. A record with no entries states no list.
    fn choose(
        &self,
        path: &[u8],
        resolve: &mut dyn FnMut(acl_text::Account, &str) -> Option<u32>,
    ) -> Result<Option<Acl>, ArchiveError> {
        if let Some(bytes) = self.binary {
            return Acl::decode(bytes).map_err(|source| ArchiveError::Acl {
                path: path.to_vec(),
                source,
            });
        }
        let Some(text) = self.text else {
            return Ok(None);
        };
        acl_text::parse(text, resolve).map_err(|e| match e {
            TextError::Bad(reason) => ArchiveError::Bad {
                path: path.to_vec(),
                reason,
            },
            TextError::Unresolved { account, name } => ArchiveError::AclNameUnresolved {
                path: path.to_vec(),
                account: account.as_str(),
                name,
            },
            TextError::Acl(source) => ArchiveError::Acl {
                path: path.to_vec(),
                source,
            },
        })
    }
}

/// Interpret a member's PAX records into the typed values the model consumes.
fn collect_pax(
    records: &PaxRecords,
    path: &[u8],
    resolve: &mut dyn FnMut(acl_text::Account, &str) -> Option<u32>,
) -> Result<Pax, ArchiveError> {
    let mut pax = Pax::default();
    let mut access = AclRecords::default();
    let mut default = AclRecords::default();
    // `libarchive` (bsdtar) writes each attribute twice: a `SCHILY.xattr.NAME` record
    // with the raw value and a `LIBARCHIVE.xattr.<percent-encoded>` record with a base64
    // one. The percent-decoded names are held until the whole set is read, then each is
    // reconciled against the `SCHILY` records: a duplicate is dropped, since the `SCHILY`
    // form already carries the value, and only a `LIBARCHIVE` record with no counterpart
    // is a lone attribute this crate cannot represent.
    let mut libarchive_names: Vec<Vec<u8>> = Vec::new();
    // Where each attribute name landed in `pax.xattrs`, so a repeat and the
    // reconciliation below are both one lookup. An archive is the documented untrusted
    // input, and a member may carry any number of records — a scan of the gathered list
    // per record would hand it a quadratic cost for linear bytes.
    let mut placed: HashMap<Vec<u8>, usize> = HashMap::new();
    for record in records.iter() {
        let (key, value) = (record.key, record.value);
        if key.starts_with(b"GNU.sparse.") {
            // A GNU-1.0 PAX sparse member stores a hole map in these records and a
            // mangled path; reading its body as-is would store the map, not the file.
            // It is refused rather than silently corrupted.
            return Err(ArchiveError::Bad {
                path: path.to_vec(),
                reason: "PAX-format sparse files are not supported",
            });
        } else if let Some(name) = key.strip_prefix(b"LIBARCHIVE.xattr.") {
            // Held for reconciliation once every SCHILY record has been seen.
            libarchive_names.push(percent_decode(name));
        } else if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
            // A `system.posix_acl_*` attribute holds the version-2 ACL form the syscall
            // boundary uses. It is held beside any text record for the same list, and the
            // two are chosen between once every record is seen.
            if name == Acl::ACCESS_NAME {
                access.binary = Some(value);
            } else if name == Acl::DEFAULT_NAME {
                default.binary = Some(value);
            } else {
                // Duplicate xattr names last-win: a later record replaces an earlier
                // one's value, so the region the model sees never carries a name twice.
                match placed.entry(name.to_vec()) {
                    Entry::Occupied(at) => pax.xattrs[*at.get()].value = value.to_vec(),
                    Entry::Vacant(slot) => {
                        slot.insert(pax.xattrs.len());
                        pax.xattrs.push(Xattr {
                            name: name.to_vec(),
                            value: value.to_vec(),
                        });
                    }
                }
            }
        } else if key == b"SCHILY.acl.access" {
            access.text = Some(value);
        } else if key == b"SCHILY.acl.default" {
            default.text = Some(value);
        } else if key == b"SCHILY.devmajor" {
            pax.devmajor = Some(parse_pax_device(value, path)?);
        } else if key == b"SCHILY.devminor" {
            pax.devminor = Some(parse_pax_device(value, path)?);
        } else if key == b"uid" {
            pax.uid = Some(parse_pax_id(value, "invalid PAX uid", path)?);
        } else if key == b"gid" {
            pax.gid = Some(parse_pax_id(value, "invalid PAX gid", path)?);
        } else if key == b"atime" {
            pax.atime = parse_pax_time(value, path)?;
        } else if key == b"ctime" {
            pax.ctime = parse_pax_time(value, path)?;
        } else if key == b"mtime" {
            pax.mtime = parse_pax_time(value, path)?;
        }
    }
    // Reconcile the held LIBARCHIVE names against what the SCHILY records supplied. A
    // name that arrived as a SCHILY xattr or a POSIX ACL is already carried; a name that
    // did not is a lone attribute whose value lives only in the base64 LIBARCHIVE record,
    // which this crate does not decode, so it is refused rather than silently dropped.
    for name in libarchive_names {
        let carried = placed.contains_key(&name)
            || (name == Acl::ACCESS_NAME && access.any())
            || (name == Acl::DEFAULT_NAME && default.any());
        if !carried {
            return Err(ArchiveError::Bad {
                path: path.to_vec(),
                reason: "a LIBARCHIVE.xattr record has no SCHILY counterpart to read it from",
            });
        }
    }
    pax.acl_access = access.choose(path, resolve)?;
    pax.acl_default = default.choose(path, resolve)?;
    Ok(pax)
}

/// Percent-decode a `LIBARCHIVE.xattr.*` attribute name: `libarchive` encodes a byte
/// outside the printable-ASCII range as `%XX`. A stray `%` not followed by two hex
/// digits is left as itself, matching how a permissive decoder reads a name that was
/// never encoded.
fn percent_decode(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        if name[i] == b'%'
            && i + 2 < name.len()
            && let (Some(hi), Some(lo)) = (hex_digit(name[i + 1]), hex_digit(name[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(name[i]);
        i += 1;
    }
    out
}

/// The value of one hexadecimal digit, or `None` for any other byte.
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a PAX `uid`/`gid` record: an unsigned decimal id. The narrowing to the 32 bits an
/// owner holds happens at the call site, so the header and PAX paths share one bound.
fn parse_pax_id(value: &[u8], reason: &'static str, path: &[u8]) -> Result<u64, ArchiveError> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| ArchiveError::Bad {
            path: path.to_vec(),
            reason,
        })
}

/// Parse a `SCHILY.devmajor` or `SCHILY.devminor` record: a decimal number a device number's
/// thirty-two bits hold.
fn parse_pax_device(value: &[u8], path: &[u8]) -> Result<u32, ArchiveError> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| ArchiveError::Bad {
            path: path.to_vec(),
            reason: "invalid PAX device number",
        })
}

/// Parse a PAX time record: decimal seconds with an optional fractional part.
///
/// The value is read as the decimal number it is, so `-5.25` is five and a quarter seconds
/// before the epoch, which is the form GNU tar writes for that instant (observed, 1.35).
/// bsdtar writes it `-6.75` (observed, 3.8.9), which read here is a second and a half
/// earlier than bsdtar means: the two writers give one record two meanings for a time before
/// 1970 with a fraction, and no other.
fn parse_pax_time(value: &[u8], path: &[u8]) -> Result<Option<Timestamp>, ArchiveError> {
    let text = std::str::from_utf8(value).map_err(|_| ArchiveError::Bad {
        path: path.to_vec(),
        reason: "non-UTF-8 PAX time",
    })?;
    let (secs_str, frac_str) = match text.split_once('.') {
        Some((s, f)) => (s, f),
        None => (text, ""),
    };
    let mut secs: i64 = secs_str.parse().map_err(|_| ArchiveError::Bad {
        path: path.to_vec(),
        reason: "invalid PAX time seconds",
    })?;
    // Up to nine fractional digits, right-padded to nanoseconds.
    //
    // The fraction is held to being digits before anything is derived from its length, and
    // that order is the whole of the check. Taking nine *characters* and then measuring
    // their length in *bytes* is not the same count: one multi-byte character makes the
    // scale below underflow, and it does so before the parse that would have refused the
    // input. Rejecting first also refuses `0.+5`, which Rust's integer parser accepts as a
    // signed five and which is not a fraction any archiver writes.
    let mut nanos: u32 = 0;
    if !frac_str.is_empty() {
        if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ArchiveError::Bad {
                path: path.to_vec(),
                reason: "invalid PAX time fraction",
            });
        }
        // Every byte is an ASCII digit, so nine bytes are nine characters and the slice
        // lands on a character boundary. At most nine digits parse to under a billion, and
        // scaling by the digits that are missing keeps it there.
        let digits = &frac_str[..frac_str.len().min(9)];
        let parsed: u32 = digits.parse().map_err(|_| ArchiveError::Bad {
            path: path.to_vec(),
            reason: "invalid PAX time fraction",
        })?;
        nanos = parsed * 10u32.pow(9 - digits.len() as u32);
    }
    // A negative time with a fraction is `secs.frac` below zero, i.e. the whole seconds
    // floored and the fraction its distance up to the next second. The seconds token
    // carries the sign, so a bare `-0.x` is detected from the raw text, not its parse.
    if nanos != 0 && (secs < 0 || secs_str.starts_with('-')) {
        // A crafted `i64::MIN` seconds token has no representable floor, so the borrow is
        // checked: it is refused as an invalid time rather than wrapping to a positive
        // value (release) or panicking (debug).
        secs = secs.checked_sub(1).ok_or(ArchiveError::Bad {
            path: path.to_vec(),
            reason: "invalid PAX time seconds",
        })?;
        nanos = Timestamp::NANOS_PER_SEC - nanos;
    }
    Ok(Some(Timestamp { secs, nanos }))
}

/// Normalize an archive path to an absolute filesystem path, or `None` when it names
/// the archive root and so has no components. Which elements of a path carry meaning is
/// [`canonical_parts`](crate::path::canonical_parts)'s answer, so an archive's spelling of a
/// path and a model's are one: `./etc/hostname`, `/./etc//hostname` and `etc/hostname` name
/// one file.
fn normalize(raw: &[u8]) -> Option<Vec<u8>> {
    let key = crate::path::canonical_key(raw);
    (!key.is_empty()).then(|| [b"/", key.as_slice()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_and_anchors() {
        assert_eq!(normalize(b"./etc/hostname").unwrap(), b"/etc/hostname");
        assert_eq!(normalize(b"bin/sh").unwrap(), b"/bin/sh");
        assert_eq!(normalize(b"var/log/").unwrap(), b"/var/log");
        assert_eq!(normalize(b"/./etc/passwd").unwrap(), b"/etc/passwd");
        assert_eq!(
            normalize(b"././/./etc//./passwd/.").unwrap(),
            b"/etc/passwd"
        );
        for root in [&b""[..], b".", b"./", b"/", b"/.", b"/./", b"././/"] {
            assert_eq!(normalize(root), None, "{}", String::from_utf8_lossy(root));
        }
        // A parent is for the model to refuse, so it is kept; so is a name opening with dots.
        assert_eq!(normalize(b"./../etc").unwrap(), b"/../etc");
        assert_eq!(normalize(b"..etc/.x").unwrap(), b"/..etc/.x");
    }

    #[test]
    fn pax_time_parses_seconds_and_fraction() {
        let t = parse_pax_time(b"1700000000.5", b"/x").unwrap().unwrap();
        assert_eq!(t.secs, 1_700_000_000);
        assert_eq!(t.nanos, 500_000_000);
        let t = parse_pax_time(b"42", b"/x").unwrap().unwrap();
        assert_eq!(t, Timestamp::from_secs(42));
    }

    #[test]
    fn pax_time_handles_negative_fractions() {
        // A negative time floors the seconds and complements the fraction: -5.25 is
        // -6 + 0.75, and the sign of a bare -0.x survives from the raw text.
        let t = parse_pax_time(b"-5.25", b"/x").unwrap().unwrap();
        assert_eq!((t.secs, t.nanos), (-6, 750_000_000));
        let t = parse_pax_time(b"-0.5", b"/x").unwrap().unwrap();
        assert_eq!((t.secs, t.nanos), (-1, 500_000_000));
        // A whole negative second is unchanged.
        let t = parse_pax_time(b"-1", b"/x").unwrap().unwrap();
        assert_eq!((t.secs, t.nanos), (-1, 0));
    }

    #[test]
    fn pax_time_refuses_a_fraction_that_is_not_digits() {
        // Nine characters are not nine bytes. A fraction whose first nine characters run
        // past nine bytes made the padding scale underflow — panicking in a debug build and
        // wrapping in a release one, where the wrapped exponent produced an arbitrary
        // nanosecond value that reached the on-disk timestamp. The check on the digits comes
        // first, so nothing is computed from a length that is not the count it was taken as.
        for value in [
            &b"1.12345678\xc3\xa9"[..],
            b"1.\xc3\xa9",
            b"1.\xe4\xb8\x80\xe4\xb8\x80\xe4\xb8\x80\xe4\xb8\x80\xe4\xb8\x80",
            b"1.123456789\xc3\xa9",
            // Rust's integer parser takes a leading sign; a fraction does not have one.
            b"0.+5",
            b"0.-5",
            b"1. 5",
        ] {
            let err = match parse_pax_time(value, b"/x") {
                Err(e) => e,
                Ok(t) => panic!("{value:?} is not a time, got {t:?}"),
            };
            assert!(
                matches!(err, ArchiveError::Bad { reason, .. } if reason.contains("fraction")),
                "{value:?}: {err:?}"
            );
        }
        // And a long fraction of real digits is still truncated to nanoseconds rather than
        // refused, which is what the bound is for.
        let t = parse_pax_time(b"1.123456789987654321", b"/x")
            .unwrap()
            .unwrap();
        assert_eq!((t.secs, t.nanos), (1, 123_456_789));
    }

    #[test]
    fn pax_time_refuses_the_unfloorable_minimum() {
        // `i64::MIN` seconds with a fraction has no representable floor: the borrow that
        // turns `secs.frac` into a floored second would overflow. A crafted archive must
        // get a typed refusal, never a debug panic or a release wrap to a positive time.
        let err = parse_pax_time(b"-9223372036854775808.5", b"/x").unwrap_err();
        assert!(matches!(err, ArchiveError::Bad { reason, .. } if reason.contains("seconds")));
        // The same seconds with no fraction takes no borrow and is a valid time.
        let t = parse_pax_time(b"-9223372036854775808", b"/x")
            .unwrap()
            .unwrap();
        assert_eq!((t.secs, t.nanos), (i64::MIN, 0));
    }
}
