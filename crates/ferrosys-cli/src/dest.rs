//! Writing a file the caller named, with what a failure leaves behind decided first.
//!
//! Two commands write a whole artifact to a path: `format` writes an image, `extract
//! --to-tar` writes an archive. Both open the destination only once everything that could
//! fail without touching it has succeeded, so the mechanism lives here once rather than in
//! each of them.
//!
//! An image is always written beside its destination and named once it is whole. It takes a
//! name nothing holds, and replaces a file already there only where `--force` asks
//! ([`Destination::beside`]). An archive and a manifest are written in place, and an archive
//! beside its destination under `--atomic` ([`Destination::open`]).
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

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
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

/// Whether `a` and `b` name one file: the same path as written, or two names of one file that
/// exists.
pub fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(at_a), Ok(at_b)) => matches!(
            (identity(a, &at_a), identity(b, &at_b)),
            (Ok(x), Ok(y)) if x == y
        ),
        _ => false,
    }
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
    pub fn vacant(out: &Path) -> Result<(), Error> {
        match std::fs::symlink_metadata(out) {
            Ok(_) => Err(Error::DestinationExists(crate::render::path(out))),
            Err(_) => Ok(()),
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

    /// Every way of opening one, for [`open`](Self::open) and [`beside`](Self::beside).
    fn opened(out: &Path, placing: Placing, reads: &Reads) -> Result<Self, Error> {
        let beside = placing != Placing::InPlace;
        // The temporary file is a sibling, because a rename cannot cross filesystems: one
        // in a scratch directory could not become this destination. The process id keeps
        // two runs writing the same destination from writing the same temporary file; it
        // reaches no written byte, so it costs the output's reproducibility nothing.
        let written = if beside {
            let name = out.file_name().unwrap_or_default();
            let mut temp = name.to_os_string();
            temp.push(format!(".ferrosys-{}.tmp", std::process::id()));
            out.with_file_name(temp)
        } else {
            out.to_path_buf()
        };
        // The temporary file must be one this run created. Its name is derivable — the
        // destination and a process id — so opening whatever is already there would open
        // whatever someone else put there, including a symbolic link pointing anywhere this
        // process can write, which the truncate would then empty and the run would then fill.
        // `create_new` is what refuses all of that: it fails if the name exists at all, and
        // it never follows a link. The destination written in place is the opposite case —
        // replacing what is there is the whole request — and it is truncated below, once the
        // handle shows it is not a file the run reads, rather than by the open itself.
        let mut options = OpenOptions::new();
        options.write(true);
        if beside {
            options.create_new(true);
        } else {
            options.create(true);
        }
        let file = match options.open(&written) {
            // The temporary name holds this process's number, which no other running process
            // has. A file already there is what an earlier process of that number left when
            // it was stopped before it could remove it, and nothing else's: it is removed,
            // by its name and following no link, and the name is created again.
            Err(e) if beside && e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&written).map_err(|e| Error::io(&written, e))?;
                options.open(&written)
            }
            opened => opened,
        }
        .map_err(|e| Error::io(&written, e))?;
        if !beside {
            let meta = file.metadata().map_err(|e| Error::io(&written, e))?;
            if reads.holds(&written, &meta) {
                return Err(Error::DestinationIsSource(crate::render::path(out)));
            }
            // A FIFO or a terminal has no length to cut, and an open would not have cut one.
            if meta.file_type().is_file() {
                file.set_len(0).map_err(|e| Error::io(&written, e))?;
            }
        }
        Ok(Self {
            out: out.to_path_buf(),
            written,
            file,
            placing,
        })
    }

    /// The handle the artifact is written through.
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// The file the bytes were written to, for reading them back.
    pub fn written(&self) -> &Path {
        &self.written
    }

    /// Make the written bytes the destination's.
    ///
    /// A regular file's bytes are flushed to disk either way, which is also where a write
    /// the system accepted and could not carry out is reported: a close reports nothing a
    /// run can act on. For a file written beside its destination that comes before the
    /// name moves and the directory entry's flush after it, since a name that reached the
    /// disk before the bytes it names would leave the destination holding an artifact that
    /// was never finished, which is the one outcome writing beside it exists to prevent.
    ///
    /// # Errors
    ///
    /// [`Error::DestinationExists`] where the destination was to be new and something has
    /// taken its name since the run began. What took it is left as it is.
    pub fn commit(self) -> Result<(), Error> {
        // A pipe or a terminal has nothing to flush to, and says so with an error that is
        // not a failed write.
        let regular = self.file.metadata().is_ok_and(|m| m.file_type().is_file());
        if regular {
            self.file
                .sync_all()
                .map_err(|e| Error::io(&self.written, e))?;
        }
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
        if let Some(parent) = self.out.parent().filter(|p| !p.as_os_str().is_empty())
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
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
    /// remove then finds nothing to do. A run stopped by a signal does not reach this, and
    /// the file it leaves is removed by the next run to take its name.
    fn drop(&mut self) {
        if self.placing != Placing::InPlace {
            let _ = std::fs::remove_file(&self.written);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_atomic_write_takes_the_name_an_earlier_process_of_its_number_left() {
        // The temporary name holds this process's number, so a file already there is what an
        // earlier process of that number left. It is removed by its name and the name made
        // again: what it held is gone, and where it is a link, what it pointed at is whole.
        let dir = tempfile::tempdir().expect("a scratch directory");
        let out = dir.path().join("image.img");
        let temp = dir
            .path()
            .join(format!("image.img.ferrosys-{}.tmp", std::process::id()));

        std::fs::write(&temp, b"left behind").expect("write");
        let mut dest = Destination::open(&out, true, &Reads::default()).expect("open");
        dest.file().write_all(b"new").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"new");
        assert!(!temp.exists(), "the temporary file became the destination");

        #[cfg(unix)]
        {
            let elsewhere = dir.path().join("elsewhere");
            std::fs::write(&elsewhere, b"another file").expect("write");
            std::os::unix::fs::symlink(&elsewhere, &temp).expect("link");
            let mut dest = Destination::open(&out, true, &Reads::default()).expect("open");
            dest.file().write_all(b"newer").expect("write");
            dest.commit().expect("commit");
            assert_eq!(std::fs::read(&out).expect("read"), b"newer");
            assert_eq!(
                std::fs::read(&elsewhere).expect("read"),
                b"another file",
                "a link at the temporary name was written through"
            );
        }
    }

    #[test]
    fn a_new_destination_takes_no_name_something_holds() {
        // Asked when the run begins, and again as the name is taken: a file that appears at
        // the path while the run writes is left as it is, and so is a link leading nowhere.
        let dir = tempfile::tempdir().expect("a scratch directory");
        let names = || -> Vec<_> {
            let mut names: Vec<_> = std::fs::read_dir(dir.path())
                .expect("list")
                .map(|e| e.expect("entry").file_name())
                .collect();
            names.sort();
            names
        };
        let out = dir.path().join("image.img");
        let mut dest = Destination::beside(&out, false).expect("nothing holds the name");
        dest.file().write_all(b"new").expect("write");
        std::fs::write(&out, b"someone else's").expect("write");
        assert!(matches!(dest.commit(), Err(Error::DestinationExists(_))));
        assert_eq!(std::fs::read(&out).expect("read"), b"someone else's");
        assert_eq!(names(), ["image.img"], "the temporary file is gone");
        assert!(matches!(
            Destination::beside(&out, false),
            Err(Error::DestinationExists(_))
        ));

        // Asked to replace it, the run does.
        let mut dest = Destination::beside(&out, true).expect("open");
        dest.file().write_all(b"newer").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&out).expect("read"), b"newer");
        assert_eq!(names(), ["image.img"]);

        // A name nothing holds is taken, and the file has that one name.
        let fresh = dir.path().join("fresh.img");
        let mut dest = Destination::beside(&fresh, false).expect("open");
        dest.file().write_all(b"first").expect("write");
        dest.commit().expect("commit");
        assert_eq!(std::fs::read(&fresh).expect("read"), b"first");
        assert_eq!(names(), ["fresh.img", "image.img"]);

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
