//! Writing a file the caller named, with what a failure leaves behind decided first.
//!
//! Two commands write a whole artifact to a path: `format` writes an image, `extract
//! --to-tar` writes an archive. Both open the destination only once everything that could
//! fail without touching it has succeeded, so the mechanism lives here once rather than in
//! each of them.
//!
//! An image is always written beside its destination and named once it is whole. It takes a
//! name nothing holds, and replaces a file already there only where `--force` asks
//! ([`Destination::beside`]). An archive is written in place, and beside its destination under
//! `--atomic` ([`Destination::open`]). A manifest is written beside its destination, and in
//! place where that is a pipe, a device or a link ([`Destination::record`]).
//!
//! # A destination written in place is never a file the run reads
//!
//! `extract` reads the image it was given while it writes, and a manifest is written by a run
//! that has read an image, an archive or a tree. A destination written in place is truncated,
//! and truncating a file the run reads destroys the source and fills the artifact with what
//! the truncation left — zeros, or the bytes just written — with every step succeeding. So
//! each command names the files it reads as [`Reads`], and a destination written in place that
//! is one of them, by any name, is refused before a byte of it changes. One written beside its
//! destination is a new file renamed into place once everything has been read, so nothing is
//! refused.
//!
//! # What a stopped run leaves
//!
//! A run that fails removes the file it was writing beside the destination. One stopped by a
//! signal removes nothing, and that file stays: `.ferrosys-` and sixteen digits, ending in
//! `.tmp`, in the destination's directory. No run removes a file it did not make, since
//! nothing in a name says whether the run that made it is over.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ferrosys::{EntryKind, FileContent, SourceEntry};

use crate::Error;

/// The host files a run reads, by identity rather than by name.
///
/// A name is not what decides whether two paths are one file: a hard link, a symbolic link,
/// and two spellings of one directory all name one file several ways. On a Unix host the
/// identity is the device and inode number. Elsewhere the standard library names no
/// identity, and the canonical path stands in for it, which tells two spellings and a
/// symbolic link apart from a different file but takes a hard link for one.
#[derive(Default)]
pub struct Reads(BTreeSet<FileId>);

/// What makes two names one file. See [`Reads`].
#[cfg(unix)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct FileId(u64, u64);

/// What makes two names one file. See [`Reads`].
#[cfg(not(unix))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct FileId(PathBuf);

/// The identity of the file at `path`, whose metadata is `meta`.
#[cfg(unix)]
fn identity(_path: &Path, meta: &std::fs::Metadata) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    Ok(FileId(meta.dev(), meta.ino()))
}

/// The identity of the file at `path`, whose metadata is `meta`.
#[cfg(not(unix))]
fn identity(path: &Path, _meta: &std::fs::Metadata) -> std::io::Result<FileId> {
    std::fs::canonicalize(path).map(FileId)
}

impl Reads {
    /// The one file at `path`.
    pub fn file(path: &Path) -> Result<Self, Error> {
        let meta = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
        let id = identity(path, &meta).map_err(|e| Error::io(path, e))?;
        Ok(Self(BTreeSet::from([id])))
    }

    /// Every host file `entries` read their contents from as they are placed.
    ///
    /// Each path is looked up once however many ranges name it, so an archive's members cost
    /// one lookup between them. A path that cannot be looked up names no file a destination
    /// could be, and the placement that reads it reports why.
    pub fn of(entries: &[SourceEntry]) -> Self {
        let paths: BTreeSet<&Path> = entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                EntryKind::File(FileContent::Range(range)) => Some(range.path()),
                _ => None,
            })
            .collect();
        Self(
            paths
                .into_iter()
                .filter_map(|path| {
                    let meta = std::fs::metadata(path).ok()?;
                    identity(path, &meta).ok()
                })
                .collect(),
        )
    }

    /// These files and `other`'s.
    pub fn and(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }

    /// Refuse `out` if it is already one of these files.
    ///
    /// This is the early answer, given before anything is planned so a mistyped command
    /// costs nothing. [`Destination::open`] asks again from the handle it is about to
    /// truncate, which is the answer that holds.
    pub fn refuse(&self, out: &Path) -> Result<(), Error> {
        match std::fs::metadata(out) {
            Ok(meta) if self.holds(out, &meta) => {
                Err(Error::DestinationIsSource(crate::render::path(out)))
            }
            _ => Ok(()),
        }
    }

    /// Whether the file at `path`, whose metadata is `meta`, is one of these.
    fn holds(&self, path: &Path, meta: &std::fs::Metadata) -> bool {
        identity(path, meta).is_ok_and(|id| self.0.contains(&id))
    }
}

/// Whether `a` and `b` name one file: the same path as written, two names of one file that
/// exists, or one name of one directory, which is one file once either is written. A link is
/// also the name it leads to, so one to a file that is not there yet names that file.
pub fn same_file(a: &Path, b: &Path) -> bool {
    let end = |path: &Path| leads_to(path).unwrap_or_else(|_| path.to_path_buf());
    let (end_a, end_b) = (end(a), end(b));
    one_file(a, b) || one_file(&end_a, b) || one_file(a, &end_b) || one_file(&end_a, &end_b)
}

/// Whether `a` and `b`, taken as the names they are, name one file.
fn one_file(a: &Path, b: &Path) -> bool {
    let one = |a: &Path, b: &Path| match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(at_a), Ok(at_b)) => matches!(
            (identity(a, &at_a), identity(b, &at_b)),
            (Ok(x), Ok(y)) if x == y
        ),
        _ => false,
    };
    a == b
        || one(a, b)
        || (a.file_name().is_some()
            && a.file_name() == b.file_name()
            && one(directory(a), directory(b)))
}

/// A writer that keeps the first failure of the one it wraps, so a failure a reader reports
/// while writing out is told apart from one reading the image.
pub struct Watched<W> {
    inner: W,
    /// The first failure, or `None` where every call succeeded.
    pub failed: Option<io::Error>,
}

impl<W> Watched<W> {
    /// A watch over `inner` that has seen no failure.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            failed: None,
        }
    }

    /// The failure, kept as a copy of its kind and words: the original travels on to the
    /// caller that met it.
    fn keep(&mut self, e: &io::Error) {
        if self.failed.is_none() {
            self.failed = Some(io::Error::new(e.kind(), e.to_string()));
        }
    }
}

impl<W: Write> Write for Watched<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf).inspect_err(|e| self.keep(e))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().inspect_err(|e| self.keep(e))
    }
}

impl<W: Seek> Seek for Watched<W> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to).inspect_err(|e| self.keep(e))
    }
}

/// Where a command's bytes go, and what makes them the destination's.
///
/// Written in place, this is the destination itself: it is created, or truncated if it
/// exists, and whatever the run manages to write is what the path then holds. Written beside
/// it, this is a sibling temporary file that becomes the destination at
/// [`commit`](Self::commit) in one step, so a reader of the path sees either what was there
/// before or the complete new artifact, and a run that fails part-way through — or dies —
/// leaves the path as it was.
pub struct Destination {
    /// The path a caller asked for.
    out: PathBuf,
    /// The file being written: `out` itself, or the temporary sibling.
    written: PathBuf,
    file: File,
    /// How `written` becomes `out`.
    placing: Placing,
}

/// How the bytes written become the destination's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Placing {
    /// They are written to the destination itself.
    InPlace,
    /// The temporary file takes the destination's name, whatever holds it.
    Replacing,
    /// The temporary file takes the destination's name, which nothing may hold.
    New,
}

impl Destination {
    /// Refuse `out` where something is already at it, as [`Error::DestinationExists`].
    ///
    /// Asked of the name itself rather than of what it leads to, so a symbolic link is
    /// something at the path whether or not its target is there. This is the early answer,
    /// given before anything is planned; [`commit`](Self::commit) asks again as it takes the
    /// name, which is the answer that holds.
    ///
    /// # Errors
    ///
    /// And what the system answers for a name nothing could be written at: one longer than the
    /// filesystem takes, or one in something that is no directory.
    pub fn vacant(out: &Path) -> Result<(), Error> {
        if Self::held(out)? {
            return Err(Error::DestinationExists(crate::render::path(out)));
        }
        Ok(())
    }

    /// Whether something is at `out`, asked of the name itself.
    ///
    /// # Errors
    ///
    /// What the system answers for a name nothing could be written at, which a run that
    /// replaces what is there is refused for as one that does not.
    pub fn held(out: &Path) -> Result<bool, Error> {
        match std::fs::symlink_metadata(out) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::io(out, e)),
        }
    }

    /// Open a sibling temporary file that becomes `out` at [`commit`](Self::commit), taking a
    /// name something already holds only where `replace` says so.
    pub fn beside(out: &Path, replace: bool) -> Result<Self, Error> {
        let placing = if replace {
            Placing::Replacing
        } else {
            Self::vacant(out)?;
            Placing::New
        };
        Self::opened(out, placing, &Reads::default())
    }

    /// Open the destination for `out`, written in place, or beside it where `atomic` says so.
    ///
    /// The handle is returned rather than the path's metadata, so a caller with a
    /// requirement about what kind of file it wrote to — as `format` has — checks it from
    /// the handle and cannot be told about a path that changed underneath.
    ///
    /// Written in place, the destination is refused if it is one of `reads`, the files the
    /// run reads. It is judged from the handle the run writes through, before that handle
    /// truncates it, so no name reaches a file the run reads without the refusal seeing it.
    pub fn open(out: &Path, atomic: bool, reads: &Reads) -> Result<Self, Error> {
        let placing = if atomic {
            Placing::Replacing
        } else {
            Placing::InPlace
        };
        Self::opened(out, placing, reads)
    }

    /// Refuse `out` as a manifest's destination: where its directory is not there, where it is a
    /// directory itself, and where a file is at it and `replace` does not say to replace one.
    ///
    /// A pipe or a device is something to write into, and holds nothing a manifest would
    /// replace. This is the early answer, and [`record`](Self::record) and
    /// [`commit`](Self::commit) give the ones that hold.
    pub fn recordable(out: &Path, replace: bool) -> Result<(), Error> {
        if is_written_into(out) {
            return Ok(());
        }
        let end = leads_to(out).map_err(|e| Error::io(out, e))?;
        std::fs::metadata(directory(&end)).map_err(|e| Error::io(out, e))?;
        if !replace {
            return Self::vacant(out);
        }
        if std::fs::metadata(out).is_ok_and(|meta| meta.is_dir()) {
            return Err(Error::io(out, io::ErrorKind::IsADirectory.into()));
        }
        Self::held(&end).map(|_| ())
    }

    /// Open a manifest's destination: `out` itself where it leads to a pipe or a device, and
    /// otherwise beside it, taking a name something already holds only where `replace` says so.
    ///
    /// A link `replace` lets be replaced is the file it leads to: that file is the one replaced,
    /// and the link leads to the new one. So what a link leads to is as whole after a run that
    /// failed as what a name holds. It is refused where it is one of `reads`.
    pub fn record(out: &Path, replace: bool, reads: &Reads) -> Result<Self, Error> {
        if is_written_into(out) {
            return Self::opened(out, Placing::InPlace, reads);
        }
        reads.refuse(out)?;
        if !replace {
            return Self::beside(out, false);
        }
        let end = leads_to(out).map_err(|e| Error::io(out, e))?;
        Self::beside(&end, true)
    }

    /// Every way of opening one.
    fn opened(out: &Path, placing: Placing, reads: &Reads) -> Result<Self, Error> {
        let beside = placing != Placing::InPlace;
        let (written, file) = if beside {
            Self::temporary(out)?
        } else {
            // Replacing what is there is the whole request, so it is opened as it stands and
            // truncated below, once the handle shows it is not a file the run reads, rather
            // than by the open itself.
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(out)
                .map_err(|e| Error::io(out, e))?;
            (out.to_path_buf(), file)
        };
        if !beside {
            let meta = file.metadata().map_err(|e| Error::io(out, e))?;
            if reads.holds(out, &meta) {
                return Err(Error::DestinationIsSource(crate::render::path(out)));
            }
            // A FIFO or a terminal has no length to cut, and an open would not have cut one.
            if meta.file_type().is_file() {
                file.set_len(0).map_err(|e| Error::io(out, e))?;
            }
        }
        Ok(Self {
            out: out.to_path_buf(),
            written,
            file,
            placing,
        })
    }

    /// Create a file beside `out` for its bytes to be written to, and open it to be written and
    /// read back.
    ///
    /// It is a sibling, because a rename cannot cross filesystems: one in a scratch directory
    /// could not become this destination. It is one this run created: `create_new` fails where
    /// the name exists at all and never follows a link, and the name is drawn at random, so a
    /// name that exists is someone else's file, which is left as it is while another name is
    /// drawn. The name is the same length whatever the destination's is, so every name the
    /// filesystem takes for a destination has room beside it. It reaches no written byte, so
    /// it costs the output's reproducibility nothing.
    ///
    /// A failure is the destination's, which is the path the caller named.
    fn temporary(out: &Path) -> Result<(PathBuf, File), Error> {
        let mut attempts = 0;
        loop {
            let written = out.with_file_name(temporary_name());
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&written)
            {
                Ok(file) => return Ok((written, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 16 => {
                    attempts += 1;
                }
                Err(e) => return Err(Error::io(out, e)),
            }
        }
    }

    /// The handle the artifact is written through.
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// The bytes written beside the destination, read back from the first through the handle
    /// they were written through, so they are this run's whatever holds the path.
    pub fn read_back(&mut self) -> io::Result<&mut File> {
        self.file.rewind()?;
        Ok(&mut self.file)
    }

    /// Make the written bytes the destination's: [`settle`](Self::settle) them, and
    /// [`take`](Self::take) its name.
    pub fn commit(self) -> Result<(), Error> {
        self.settle()?;
        self.take()
    }

    /// Flush the written bytes to disk, leaving the destination's name as it is.
    ///
    /// This is also where a write the system accepted and could not carry out is reported: a
    /// close reports nothing a run can act on. For a file written beside its destination it
    /// comes before the name moves, since a name that reached the disk before the bytes it
    /// names would leave the destination holding an artifact that was never finished, which is
    /// the one outcome writing beside it exists to prevent. A run writing two artifacts
    /// settles both before either takes its name.
    pub fn settle(&self) -> Result<(), Error> {
        // A pipe or a terminal has nothing to flush to, and says so with an error that is
        // not a failed write.
        let regular = self.file.metadata().is_ok_and(|m| m.file_type().is_file());
        if regular {
            self.file.sync_all().map_err(|e| Error::io(&self.out, e))?;
        }
        Ok(())
    }

    /// Give the written bytes the destination's name, and flush the directory entry that does.
    ///
    /// # Errors
    ///
    /// [`Error::DestinationExists`] where the destination was to be new and something has
    /// taken its name since the run began. What took it is left as it is.
    pub fn take(self) -> Result<(), Error> {
        match self.placing {
            Placing::InPlace => return Ok(()),
            Placing::Replacing => {
                std::fs::rename(&self.written, &self.out).map_err(|e| Error::io(&self.out, e))?;
            }
            Placing::New => self.take_name()?,
        }
        // The directory entry the rename created. A parent that cannot be opened is not a
        // failure of the run — the artifact is written and in place — so the durability of
        // the entry is best-effort where the bytes' is not.
        if let Ok(dir) = File::open(directory(&self.out)) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// [`take`](Self::take) the destination's name, and keep what held it until the
    /// [`Taken`] this answers is dropped, so a run that fails after it can put that back.
    ///
    /// # Errors
    ///
    /// As [`take`](Self::take), with what held the name still holding it.
    pub fn take_keeping(self) -> Result<Taken, Error> {
        if self.placing == Placing::InPlace {
            return Ok(Taken {
                out: None,
                kept: None,
            });
        }
        let taken = Taken {
            out: Some(self.out.clone()),
            kept: match self.placing {
                Placing::Replacing => keep(&self.out)?,
                Placing::InPlace | Placing::New => None,
            },
        };
        match self.take() {
            Ok(()) => Ok(taken),
            Err(e) => {
                taken.restore();
                Err(e)
            }
        }
    }

    /// Give the bytes written the destination's name, which nothing may hold.
    ///
    /// A rename takes a name whatever holds it, so the name is taken as a second one for the
    /// file, which the system refuses where the name exists, and the temporary name is removed
    /// after it. A filesystem with no second names, as FAT and exFAT have none, refuses the
    /// link for that instead: the name is looked at once more there, and the file renamed.
    fn take_name(&self) -> Result<(), Error> {
        match std::fs::hard_link(&self.written, &self.out) {
            Ok(()) => {
                // The artifact is in place under its own name either way.
                let _ = std::fs::remove_file(&self.written);
                Ok(())
            }
            Err(_) => {
                Self::vacant(&self.out)?;
                std::fs::rename(&self.written, &self.out).map_err(|e| Error::io(&self.out, e))
            }
        }
    }
}

impl Drop for Destination {
    /// Remove the temporary file if it never became the destination, so a failed run
    /// leaves nothing beside it. A successful `commit` renamed it away, and the
    /// remove then finds nothing to do. A run stopped by a signal does not reach this.
    fn drop(&mut self) {
        if self.placing != Placing::InPlace {
            let _ = std::fs::remove_file(&self.written);
        }
    }
}

/// A destination's name, taken, and what held it before.
///
/// Dropped, it lets go of what held the name, which is then gone as a replaced file is.
pub struct Taken {
    /// The name, or `None` where the bytes were written into a pipe or a device, which gives
    /// nothing back.
    out: Option<PathBuf>,
    /// The name what held it is kept under, or `None` where nothing did.
    kept: Option<PathBuf>,
}

impl Taken {
    /// Put the name back as it was: what held it holds it again, or nothing does.
    pub fn give_back(mut self) {
        if self.kept.is_some() {
            self.restore();
        } else if let Some(out) = self.out.take() {
            let _ = std::fs::remove_file(out);
        }
    }

    /// Give the name back to what is kept of it, where anything is.
    ///
    /// The two names may still be of one file, where the name was never taken: a rename then
    /// does nothing, and dropping this removes the second of them.
    fn restore(&self) {
        if let (Some(out), Some(kept)) = (&self.out, &self.kept) {
            let _ = std::fs::rename(kept, out);
        }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        if let Some(kept) = &self.kept {
            let _ = std::fs::remove_file(kept);
        }
    }
}

/// Keep what holds `out` under a second name beside it, and answer that name, or `None` where
/// nothing holds it.
///
/// The second name is a hard link, so `out` holds what it did throughout. A filesystem with no
/// second names has the file renamed instead.
fn keep(out: &Path) -> Result<Option<PathBuf>, Error> {
    let kept = out.with_file_name(temporary_name());
    if std::fs::hard_link(out, &kept).is_ok() {
        return Ok(Some(kept));
    }
    match std::fs::rename(out, &kept) {
        Ok(()) => Ok(Some(kept)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(out, e)),
    }
}

/// The name a write to `path` reaches: `path` itself, or where the links from it end, whether or
/// not anything is there.
///
/// # Errors
///
/// What reading a link fails with, and [`io::ErrorKind::InvalidInput`] past as many links as the
/// system follows, as a loop of them is.
fn leads_to(path: &Path) -> io::Result<PathBuf> {
    /// The most links Linux follows in one path.
    const LINKS: usize = 40;
    let mut end = path.to_path_buf();
    for _ in 0..=LINKS {
        if !std::fs::symlink_metadata(&end).is_ok_and(|m| m.file_type().is_symlink()) {
            return Ok(end);
        }
        // Joined to an absolute target, a directory gives the target.
        end = directory(&end).join(std::fs::read_link(&end)?);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "too many levels of symbolic links",
    ))
}

/// Whether `path` is the standard output by another name, as `/dev/stdout` is, where that is a
/// file or a pipe: what is written to it under both names is one text mixed with another.
#[cfg(unix)]
pub fn is_standard_output(path: &Path) -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;
    let Ok(out) = io::stdout().as_fd().try_clone_to_owned() else {
        return false;
    };
    match (File::from(out).metadata(), std::fs::metadata(path)) {
        (Ok(out), Ok(named)) => {
            (out.is_file() || out.file_type().is_fifo())
                && matches!(
                    (identity(path, &out), identity(path, &named)),
                    (Ok(x), Ok(y)) if x == y
                )
        }
        _ => false,
    }
}

/// Whether `path` is the standard output by another name, which no path here is.
#[cfg(not(unix))]
pub fn is_standard_output(_path: &Path) -> bool {
    false
}

/// A name for a temporary file, drawn at random: `.ferrosys-`, sixteen hexadecimal digits, and
/// `.tmp`.
///
/// Two runs may write one destination from two hosts, or from two containers in each of which
/// the run is process 1, so nothing a run knows of itself tells it from the other. The digits
/// are a keyed hash of nothing, whose key the standard library draws from the system's
/// randomness.
fn temporary_name() -> String {
    format!(
        ".ferrosys-{:016x}.tmp",
        RandomState::new().build_hasher().finish()
    )
}

/// Whether what `path` leads to is something to write into rather than a file to replace: a
/// pipe, a socket, a terminal or another device.
fn is_written_into(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| !meta.is_file() && !meta.is_dir())
}

/// The directory `path`'s name is in: `.` for a name alone.
fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent.as_os_str() != OsStr::new("") => parent,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn two_runs_of_one_process_number_write_two_files() {
        // Two containers on one volume are each process 1, and one process stands for both
        // here: neither run takes the other's file, and what each commits is what it wrote.
        let dir = tempfile::tempdir().expect("a scratch directory");
        let out = dir.path().join("image.img");
        let mut first = Destination::open(&out, true, &Reads::default()).expect("open");
        first.file().write_all(b"first").expect("write");
        let mut second = Destination::open(&out, true, &Reads::default()).expect("open");
        assert_ne!(first.written, second.written);
        second.file().write_all(b"sec").expect("write");
        assert_eq!(names(dir.path()).len(), 2, "both files are there");
        first.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"first");
        second.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"sec");
        assert_eq!(names(dir.path()), ["image.img"]);
    }

    #[test]
    fn a_temporary_name_is_one_length_and_no_two_are_alike() {
        let drawn: BTreeSet<String> = (0..1000).map(|_| temporary_name()).collect();
        assert_eq!(drawn.len(), 1000);
        assert!(drawn.iter().all(|name| name.len() == 30), "{drawn:?}");
        // So the longest name a filesystem takes is one a run can write beside.
        let dir = tempfile::tempdir().expect("a scratch directory");
        let out = dir.path().join("x".repeat(255));
        let mut dest = Destination::beside(&out, false).expect("open");
        dest.file().write_all(b"whole").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"whole");
        // A longer one is refused when the run begins, under the name that was given.
        let longer = dir.path().join("x".repeat(256));
        let refused = Destination::vacant(&longer).expect_err("too long a name");
        assert!(refused.to_string().contains(&"x".repeat(256)), "{refused}");
    }

    #[test]
    fn a_name_alone_is_in_the_working_directory() {
        assert_eq!(directory(Path::new("image.img")), Path::new("."));
        assert_eq!(directory(Path::new("a/image.img")), Path::new("a"));
        assert_eq!(directory(Path::new("/image.img")), Path::new("/"));
    }

    #[test]
    fn a_new_destination_takes_no_name_something_holds() {
        // Asked when the run begins, and again as the name is taken: a file that appears at
        // the path while the run writes is left as it is, and so is a link leading nowhere.
        let dir = tempfile::tempdir().expect("a scratch directory");
        let out = dir.path().join("image.img");
        let mut dest = Destination::beside(&out, false).expect("nothing holds the name");
        dest.file().write_all(b"new").expect("write");
        std::fs::write(&out, b"someone else's").expect("write");
        assert!(matches!(dest.commit(), Err(Error::DestinationExists(_))));
        assert_eq!(std::fs::read(&out).expect("read"), b"someone else's");
        assert_eq!(
            names(dir.path()),
            ["image.img"],
            "the temporary file is gone"
        );
        assert!(matches!(
            Destination::beside(&out, false),
            Err(Error::DestinationExists(_))
        ));

        // Asked to replace it, the run does.
        let mut dest = Destination::beside(&out, true).expect("open");
        dest.file().write_all(b"newer").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"newer");
        assert_eq!(names(dir.path()), ["image.img"]);

        // A name nothing holds is taken, and the file has that one name.
        let fresh = dir.path().join("fresh.img");
        let mut dest = Destination::beside(&fresh, false).expect("open");
        dest.file().write_all(b"first").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&fresh).expect("read"), b"first");
        assert_eq!(names(dir.path()), ["fresh.img", "image.img"]);

        #[cfg(unix)]
        {
            let dangling = dir.path().join("dangling.img");
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).expect("link");
            assert!(matches!(
                Destination::beside(&dangling, false),
                Err(Error::DestinationExists(_))
            ));
        }
    }

    #[test]
    fn a_watched_writer_keeps_the_first_failure_of_the_one_it_wraps() {
        /// A writer that takes four bytes and then fails, each time in other words.
        struct Short(usize);
        impl Write for Short {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                if self.0 == 1 {
                    return Ok(buf.len().min(4));
                }
                Err(io::Error::other(format!("failure {}", self.0)))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut watched = Watched::new(Short(0));
        assert!(watched.failed.is_none());
        assert!(watched.write_all(b"more than four").is_err());
        assert!(watched.write(b"again").is_err());
        let kept = watched.failed.take().expect("the failure is kept");
        assert_eq!(kept.to_string(), "failure 2");
    }
}
