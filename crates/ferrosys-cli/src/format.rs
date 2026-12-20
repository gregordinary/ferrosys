//! `ferrosys format`: write a filesystem into a file.
//!
//! The bytes stream out through the library's `FormatPlan`, which writes only the blocks
//! the filesystem uses, so a file destination stays sparse and an image far larger than
//! memory can be written. A `--from-tar` archive named by path is opened and left on
//! disk, each member read only as its file is placed and then a window at a time, so the
//! memory a run needs is one window rather than the whole archive; a `--from-dir` tree is
//! walked for its metadata alone and each file read as it is placed, which is the same
//! bound. An
//! archive arriving on the standard input has nothing to seek back to and is read whole, so
//! that one path carries a size cap: a stream with no end must not become memory with no
//! bound.
//!
//! # One spine, one writer per family
//!
//! `-t` names which filesystem to write, and everything only that family takes travels with
//! it. What is shared is above the split — the destination, the size, the time, the contents
//! — and each family's module holds its own options, its own plan, and its own report. A
//! later family is a module and a `match` arm.
//!
//! # The destination is touched last
//!
//! A format writes only the blocks the filesystem uses, so every byte of the destination
//! it does not write must already read as zero — which means creating the file, or
//! truncating one that exists, is part of formatting rather than something done to it
//! afterwards. So the order matters: the archive is parsed, the geometry planned, and the
//! inode model built and checked against it *before* the destination is opened. A run that
//! cannot succeed leaves the file that was there exactly as it was. `--size auto` searches
//! for the size in that same window, placing the contents into candidate geometries without
//! writing any of them, so a size that cannot be found is a run that never opened the file
//! either.
//!
//! `--atomic` goes further, for the case where a failure part-way through the writing must
//! not be visible either: the image is written to a sibling temporary file, flushed to
//! disk, and renamed over the destination once it is complete.
//!
//! # A manifest records the image and what it was made from
//!
//! A format is reproducible, so the arguments, the source and the tool's version decide the
//! image. `--manifest` writes down both ends once the image is written: the arguments that
//! asked for it, every entry of every source with its content's SHA-256, the image's length
//! and SHA-256, and the receipt `--json` prints. `--check-manifest` reads a manifest before
//! the run starts, writes the image as the arguments say, and holds the manifest this run
//! would write to it line by line. The image is written either way; a line that differs is a
//! failing verdict, and the run names each one.
//!
//! # `--from-dir` is Linux's
//!
//! Walking a host tree records Linux inode metadata and Linux extended attributes, so the
//! library builds its directory source on Linux alone. Everything else here — an empty
//! filesystem, `--from-tar`, and every geometry option — is the same on every platform, so
//! each family's module carries the boundary rather than the whole tool: `from_dir` is the
//! walk on Linux and a typed refusal elsewhere.

mod apfs;
mod btrfs;
mod exfat;
mod ext;
mod fat;

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "android"))]
use ferrosys::DirectorySource;
use ferrosys::{ArchiveSource, Manifest, Slack, Source, SourceEntry, TreeBuilder};

use crate::Error;
use crate::args::{Contents, FormatArgs, ManifestRequest, Size, Stream, Target, os};
use crate::dest::{Destination, Reads, Watched};

/// Write the filesystem the arguments describe, and record it in a manifest or hold it to
/// one where the arguments ask.
pub fn run(args: FormatArgs) -> Result<(), Error> {
    let recorded = recorded(&args)?;
    let mut manifest = args.manifest.as_ref().map(|request| Recording {
        manifest: requested(&args),
        reads: Reads::default(),
        out: match request {
            ManifestRequest::Write(path) => Some(path.clone()),
            ManifestRequest::Check(_) => None,
        },
    });
    let receipt = match &args.target {
        Target::Ext(target) => ext::run(&args, target, &mut manifest),
        Target::Fat(target) => fat::run(&args, target, &mut manifest),
        Target::ExFat(target) => exfat::run(&args, target, &mut manifest),
        Target::Btrfs(target) => btrfs::run(&args, target, &mut manifest),
        Target::Apfs(target) => apfs::run(&args, target, &mut manifest),
    }?;
    match (manifest, &args.manifest) {
        (Some(manifest), Some(request)) => finish(&args, manifest, &receipt, request, recorded),
        _ => Ok(()),
    }
}

/// The manifest `--check-manifest` names, read before anything is planned or written, or
/// `None` where the run is held to none.
///
/// Read first, so a manifest that does not read is a run that never starts. A manifest path
/// naming the destination is refused for either option: the image would be written over the
/// manifest, or the manifest over the image.
fn recorded(args: &FormatArgs) -> Result<Option<String>, Error> {
    let (ManifestRequest::Write(path) | ManifestRequest::Check(path)) = match &args.manifest {
        Some(request) => request,
        None => return Ok(None),
    };
    if crate::dest::same_file(path, &args.out) {
        return Err(Error::ManifestIsDestination(crate::render::path(path)));
    }
    let ManifestRequest::Check(path) = args.manifest.as_ref().expect("asked above") else {
        return Ok(None);
    };
    crate::manifest::recorded(path).map(Some)
}

/// A manifest being made, and the host files the run reads, which it is never written over.
///
/// Each source is listed into the manifest through this, and each file the run reads beside a
/// source is named to it: an archive, a firmlink list. A manifest `--manifest` names that is
/// one of them is refused where it is found, before the image is written, and again from the
/// handle the manifest is written through.
pub(crate) struct Recording {
    /// The manifest.
    manifest: Manifest,
    /// The host files the run reads.
    reads: Reads,
    /// Where `--manifest` writes the manifest, and `None` where `--check-manifest` holds the run
    /// to one, which writes nothing.
    out: Option<PathBuf>,
}

impl Recording {
    /// List `entries`, the run's source, into the manifest, and note the files they read.
    pub(crate) fn source(&mut self, entries: &[SourceEntry]) -> Result<(), Error> {
        self.manifest.source(entries)?;
        self.reading(Reads::of(entries))
    }

    /// List `entries`, the source of one tree of several, under `name`, and note the files
    /// they read.
    pub(crate) fn source_named(
        &mut self,
        name: &str,
        entries: &[SourceEntry],
    ) -> Result<(), Error> {
        self.manifest.source_named(name, entries)?;
        self.reading(Reads::of(entries))
    }

    /// Note the file at `path`, which the run reads beside its source.
    pub(crate) fn reads_file(&mut self, path: &Path) -> Result<(), Error> {
        self.reading(Reads::file(path)?)
    }

    /// The manifest, for a line of the caller's own.
    pub(crate) fn manifest(&mut self) -> &mut Manifest {
        &mut self.manifest
    }

    /// Note `reads`, refusing the manifest's destination where it is one of them.
    fn reading(&mut self, reads: Reads) -> Result<(), Error> {
        if let Some(out) = &self.out {
            reads.refuse(out).map_err(crate::manifest::refused)?;
        }
        self.reads = std::mem::take(&mut self.reads).and(reads);
        Ok(())
    }
}

/// A manifest holding what the arguments asked for: the arguments themselves, and
/// `SOURCE_DATE_EPOCH` where it supplied the time.
fn requested(args: &FormatArgs) -> Manifest {
    let mut manifest = crate::manifest::requested(&args.arguments);
    if let Some(epoch) = &args.source_date_epoch {
        manifest.record(|o| {
            let mut e = o.obj("environment");
            e.str("SOURCE_DATE_EPOCH", &os::shown(epoch));
            e.end();
        });
    }
    manifest
}

/// Record the image the run wrote and the receipt it printed or would have, and write the
/// manifest or hold it to the one recorded.
///
/// The manifest is written through a destination that refuses every file the run read, the
/// image among them, from the handle it is written through.
fn finish(
    args: &FormatArgs,
    recording: Recording,
    receipt: &str,
    request: &ManifestRequest,
    recorded: Option<String>,
) -> Result<(), Error> {
    let Recording {
        mut manifest,
        reads,
        ..
    } = recording;
    let image = File::open(&args.out).map_err(|e| Error::io(&args.out, e))?;
    manifest
        .digest("image", image)
        .map_err(|e| Error::io(&args.out, e))?;
    manifest.record(|o| o.raw("receipt", receipt.trim_end()));
    match request {
        ManifestRequest::Write(path) => {
            let reads = reads.and(Reads::file(&args.out)?);
            let mut dest =
                Destination::open(path, false, &reads).map_err(crate::manifest::refused)?;
            dest.file()
                .write_all(manifest.text().as_bytes())
                .map_err(|e| Error::io(path, e))?;
            dest.commit()
        }
        ManifestRequest::Check(path) => crate::manifest::hold(
            &manifest,
            path,
            recorded.as_deref().unwrap_or_default(),
            "the image and what it was made from",
        ),
    }
}

/// A family's format, decided but not yet performed.
///
/// The two ways a plan is arrived at, and nothing else: everything else about a plan —
/// what it writes, what geometry it realizes, what it costs in fidelity — is the family's
/// own and is read through its own type in its own module.
///
/// The trait exists so that [`planned`] is written once. Which source a run reads and how a
/// size is arrived at are questions about the command line rather than about a filesystem,
/// and answering them per family is a copy of a four-arm match in every family's module, each
/// of which must stay in step on a change to either question.
pub(crate) trait Plan: Sized {
    /// The options that family's format takes.
    type Options;

    /// Plan a filesystem of exactly `bytes` bytes.
    fn sized(source: impl Source, bytes: u64, options: Self::Options) -> Result<Self, Error>;

    /// Plan a filesystem sized to hold `source` with `slack` left free.
    ///
    /// The search is a family's own: how much room a filesystem has left follows from its
    /// size, so the size that just holds a tree is a fixed point arrived at by planning
    /// candidates and placing into them rather than by a formula.
    fn fitted(source: impl Source, options: Self::Options, slack: Slack) -> Result<Self, Error>;
}

/// A family whose plan is carried through to an image by [`realize`] and nothing else.
///
/// Every family but ext is: its whole write step is open the destination, write, commit, and
/// report the geometry that came back. ext's is not — it reads the filesystem's own free
/// counts back out of what was just written, between the write and the commit — so it opens
/// the destination itself, and this trait is every other family's.
///
/// That is the shape the split follows generally: what every family does identically is
/// written once, and a family that does something more keeps its own body rather than the
/// shared one growing a hook for it.
pub(crate) trait Written: Plan {
    /// The geometry this family's format realizes.
    ///
    /// Unbounded, because a geometry is whatever the family's is: the FATs' fit in a register,
    /// btrfs's is a list of chunks and APFS's a list of what each checkpoint placed. What
    /// [`realize`] does with one is hand it back, which needs nothing of it.
    type Layout;

    /// The geometry the plan will realize, before anything is written.
    fn planned_layout(&self) -> Self::Layout;

    /// Write the image, and hand back the geometry it actually took.
    fn write_to(&self, file: &mut Watched<&mut File>) -> Result<Self::Layout, Error>;
}

/// Write to `dest`'s file through `write`, and name the destination where the failure was
/// its own.
///
/// A format's error carries a failed write and a failed read of a source file alike, as the
/// system reported them, so a full destination and an unreadable source read the same. The
/// write's own failures are kept as they happen, and one of them is reported against `out`.
pub(crate) fn written_to<T>(
    dest: &mut Destination,
    out: &Path,
    write: impl FnOnce(&mut Watched<&mut File>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut watched = Watched::new(dest.file());
    let outcome = write(&mut watched);
    match watched.failed.take() {
        Some(source) => Err(Error::io(out, source)),
        None => outcome,
    }
}

/// Carry a plan through to the image, or stop at the plan.
///
/// A dry run reports the geometry the plan realizes and stops. The layout is the same value
/// the write would use, so what it reports is exact rather than an estimate — and the
/// destination is never opened at all.
///
/// The second half of the answer says which of the two happened, because a report has to: a
/// receipt claiming an image was written when none was is worse than one that says nothing.
pub(crate) fn realize<P: Written>(
    args: &FormatArgs,
    plan: &P,
    reads: &Reads,
) -> Result<(P::Layout, bool), Error> {
    if args.dry_run {
        return Ok((plan.planned_layout(), false));
    }
    let mut dest = open_destination(&args.out, args.atomic, reads)?;
    let layout = written_to(&mut dest, &args.out, |out| plan.write_to(out))?;
    dest.commit()?;
    Ok((layout, true))
}

/// Plan the format the arguments describe, without opening the destination, and name the
/// host files the write will read.
///
/// The source is consumed by value and each kind is a distinct type, so the plan is built
/// once per kind rather than behind a trait object the library would have to accept — which
/// is what makes this a four-arm match rather than one call.
///
/// An archive named by path is opened by the library, which keeps every file's bytes on disk
/// until the file is placed, and then reads it a window at a time: peak memory is one window
/// rather than the whole archive. A stream on the standard input has no such option — there is
/// nothing to seek back to — so it is read whole, under [`MAX_STDIN_ARCHIVE`]. A walked tree
/// names each file rather than reading it, so peak memory there is one window too.
///
/// The files read as they are placed are what the destination must not be, so those two
/// kinds come back with them named; a source held in memory reads nothing more.
///
/// Where a manifest is being made, every entry of the source is listed into it before the
/// plan takes the source.
pub(crate) fn planned<P: Plan>(
    args: &FormatArgs,
    options: P::Options,
    manifest: &mut Option<Recording>,
) -> Result<(P, Reads), Error> {
    match &args.contents {
        None => Ok((
            at_size(TreeBuilder::new(), args, options, manifest)?,
            Reads::default(),
        )),
        Some(Contents::Tar(Stream::Std)) => {
            let stream = bounded(std::io::stdin(), "the standard input");
            Ok((
                at_size(
                    ArchiveSource::from_reader(stream).map_err(Error::SourceArchive)?,
                    args,
                    options,
                    manifest,
                )?,
                Reads::default(),
            ))
        }
        // A named pipe, or the descriptor a shell names for a command's output: a file that
        // cannot be sought back over, read whole as the standard input is.
        Some(Contents::Tar(Stream::File(path))) if is_a_stream(path) => {
            if let Some(recording) = manifest {
                recording.reads_file(path)?;
            }
            let file = File::open(path).map_err(|e| Error::io(path, e))?;
            let stream = bounded(file, "that stream");
            Ok((
                at_size(
                    ArchiveSource::from_reader(stream).map_err(Error::SourceArchive)?,
                    args,
                    options,
                    manifest,
                )?,
                Reads::default(),
            ))
        }
        Some(Contents::Tar(Stream::File(path))) => {
            // The archive itself, which a source of directories alone reads none of the
            // members of.
            if let Some(recording) = manifest {
                recording.reads_file(path)?;
            }
            read_as_placed(
                ArchiveSource::from_path(path).map_err(Error::SourceArchive)?,
                args,
                options,
                manifest,
            )
        }
        Some(Contents::Dir(path)) => from_dir(path, args, options, manifest),
    }
}

/// Plan a source whose files are read from the host as they are placed, and name them.
///
/// A destination written in place that is one of them is refused here, before the planning,
/// so a mistyped command costs nothing; the destination's own open asks again from the handle
/// it truncates. Under `--atomic`, or in a dry run, nothing is truncated, and nothing is asked.
fn read_as_placed<P: Plan>(
    source: impl Source,
    args: &FormatArgs,
    options: P::Options,
    manifest: &mut Option<Recording>,
) -> Result<(P, Reads), Error> {
    let entries = source.into_entries();
    let reads = reads_of(&entries, args)?;
    Ok((at_size(entries, args, options, manifest)?, reads))
}

/// The host files `entries` read as they are placed, with the destination refused if it is one
/// of them, or none where the destination is not written in place.
pub(crate) fn reads_of(entries: &[SourceEntry], args: &FormatArgs) -> Result<Reads, Error> {
    if args.atomic || args.dry_run {
        return Ok(Reads::default());
    }
    let reads = Reads::of(entries);
    reads.refuse(&args.out)?;
    // The destination is about to be truncated, so a source file this run may not read is
    // refused while the image already there is whole.
    Reads::readable(entries)?;
    Ok(reads)
}

/// Plan one source at whichever size the arguments asked for, listing it into `manifest`
/// first where one is being made.
///
/// A named size is planned directly. `--size auto` is a search instead: candidate sizes are
/// planned and the source placed into each until the smallest one that holds it with the
/// requested room to spare is found. Either way what comes back is a plan over the same
/// model, so the search costs no second reading of the source and nothing downstream knows
/// which way the size was arrived at.
fn at_size<P: Plan>(
    source: impl Source,
    args: &FormatArgs,
    options: P::Options,
    manifest: &mut Option<Recording>,
) -> Result<P, Error> {
    let entries = source.into_entries();
    if let Some(recording) = manifest {
        recording.source(&entries)?;
    }
    match args.size {
        Size::Bytes(bytes) => P::sized(entries, bytes, options),
        Size::Fit(slack) => P::fitted(entries, options, slack),
    }
}

/// Plan a format from a walked directory tree.
///
/// The ownership override is applied to the walk, since it is what records the host's ids in
/// the first place.
fn from_dir<P: Plan>(
    path: &Path,
    args: &FormatArgs,
    options: P::Options,
    manifest: &mut Option<Recording>,
) -> Result<(P, Reads), Error> {
    read_as_placed(walked(path, args)?, args, options, manifest)
}

/// The entries of the directory tree at `path`, each owned as `--owner` says where it is
/// given.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn walked(path: &Path, args: &FormatArgs) -> Result<Vec<SourceEntry>, Error> {
    let mut source = DirectorySource::from_path(path)?;
    if let Some((uid, gid)) = args.owner {
        source = source.owner(uid, gid);
    }
    Ok(source.into_entries())
}

/// The same, on a platform the library builds no directory source for: a named failure
/// rather than a walk.
///
/// The refusal is the whole of what `--from-dir` does here, and it happens before the
/// destination is opened, like every other planning failure.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn walked(_path: &Path, _args: &FormatArgs) -> Result<Vec<SourceEntry>, Error> {
    Err(Error::NoDirectorySource)
}

/// What the build could not carry, one line per property, in this tool's own spelling.
///
/// Rendered here rather than taken from the library so the words are the ones `--accept-loss`
/// reads: a property this table names is one that can be typed straight back into the command
/// line that produced it.
///
/// Shared by every family, each of whose summaries reports a fidelity. FAT and exFAT lose the
/// same six properties for the same reason, ext loses an extended attribute named outside its
/// namespaces, and btrfs and APFS lose none and say so in the same line, so the accounting
/// behind this is one type in the library and what a person reads off it is one function here.
pub(crate) fn fidelity_table(fidelity: &ferrosys::FidelityReport) -> String {
    let summary = fidelity.summary();
    if summary.is_empty() {
        return "nothing dropped or synthesized\n".to_string();
    }
    let mut s = String::from("DIRECTION  PROPERTY             ENTRIES\n");
    for (direction, property, entries) in summary {
        s.push_str(&format!(
            "{:<11}{:<21}{}\n",
            direction.as_str(),
            crate::parse::property_name(property),
            entries
        ));
    }
    if fidelity.is_truncated() {
        // The counts are complete either way; it is the per-entry records that stopped.
        s.push_str("(more entries than the report stores individually; the counts are whole)\n");
    }
    s
}

/// What the build could not carry, as each receipt that reports a fidelity records it under
/// `fidelity`.
///
/// Whether or not it carried everything: `faithful` is the one field a caller acts on, and it
/// is always there to be read. The words are [`fidelity_table`]'s, the ones `--accept-loss`
/// reads.
pub(crate) fn fidelity_receipt(
    o: &mut crate::json::Object<'_>,
    fidelity: &ferrosys::FidelityReport,
) {
    let mut f = o.obj("fidelity");
    f.bool("faithful", fidelity.is_faithful());
    f.bool("truncated", fidelity.is_truncated());
    let mut a = f.arr("summary");
    for (direction, property, entries) in fidelity.summary() {
        let mut r = a.obj();
        r.str("direction", direction.as_str());
        r.str("property", crate::parse::property_name(property));
        r.u64("entries", entries);
        r.end();
    }
    a.end();
    f.end();
}

/// The most an archive arriving on the standard input may be.
///
/// An archive named by path is opened by the library and each member read as its file is
/// placed, a window at a time, so peak memory is one window. A stream has nothing to seek back to
/// and is read whole — which is inherent, and is why the cap is here rather than a defect to
/// fix. Without one, a service or CI step piping an untrusted or accidentally-huge tar into
/// the command has no way to bound what it costs.
///
/// Four gibibytes is far past any root filesystem anyone pipes in, and the way past it is to
/// name the archive as a file, which is not merely permitted but cheaper.
const MAX_STDIN_ARCHIVE: u64 = 4 << 30;

/// Whether the file at `path` is one that cannot be sought back over: a named pipe, a
/// socket, or a character device, which is what a shell's `<(command)` names.
fn is_a_stream(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path).is_ok_and(|meta| {
            let kind = meta.file_type();
            kind.is_fifo() || kind.is_socket() || kind.is_char_device()
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// `stream`, bounded, so an archive with no end cannot be read into memory without limit.
/// `what` is how a refusal names the stream.
///
/// The bound is reported as an I/O error because that is what a parser reading past it
/// meets, and it says what to do instead.
pub(crate) fn bounded<R: Read>(stream: R, what: &'static str) -> impl Read {
    struct Bounded<R> {
        inner: R,
        what: &'static str,
        left: u64,
    }
    impl<R: Read> Read for Bounded<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::Error::other(format!(
                    "the archive on {} is larger than {MAX_STDIN_ARCHIVE} bytes: a stream \
                     is read whole, so name it as a regular file instead, which is read a \
                     member at a time",
                    self.what
                )));
            }
            let want = buf
                .len()
                .min(usize::try_from(self.left).unwrap_or(usize::MAX));
            let read = self.inner.read(&mut buf[..want])?;
            self.left -= read as u64;
            Ok(read)
        }
    }
    Bounded {
        inner: stream,
        what,
        // One byte beyond the cap, so reading exactly the cap succeeds and the next read is
        // what refuses.
        left: MAX_STDIN_ARCHIVE + 1,
    }
}

/// Open the destination for the image, refusing anything but a regular file.
///
/// A format writes only the blocks the filesystem uses and extends the file to its full
/// size with a single byte at the end, so every byte it does not write must already read
/// as zero. Creating the file, or truncating one that exists, is what makes that true. A
/// block device cannot be made true that way: formatting one would leave whatever it held
/// interleaved with the new filesystem, and the result would pass no checker.
///
/// The kind is checked before the file is opened, so a device is never opened for writing
/// at all, and again after, from the handle itself, so a path that changed underneath the
/// first check cannot slip past.
///
/// Shared rather than per-family: the reasoning is about the destination, and every family
/// writes only what its filesystem occupies.
fn open_destination(out: &Path, atomic: bool, reads: &Reads) -> Result<Destination, Error> {
    let not_regular = || Error::NotARegularFile(crate::render::path(out));
    match std::fs::metadata(out) {
        Ok(meta) if !meta.file_type().is_file() => return Err(not_regular()),
        // A path that does not exist yet is about to be a regular file.
        Ok(_) | Err(_) => {}
    }
    let mut dest = Destination::open(out, atomic, reads)?;
    let meta = dest
        .file()
        .metadata()
        .map_err(|e| Error::io(dest.written(), e))?;
    if !meta.file_type().is_file() {
        return Err(not_regular());
    }
    Ok(dest)
}
