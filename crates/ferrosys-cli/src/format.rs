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
//! it does not write must already read as zero, which a new file's bytes do. So the image is
//! written to a sibling temporary file, flushed to disk, and given the destination's name
//! once it is complete. A run that fails, at its source, its geometry or part-way through the
//! writing, leaves the path exactly as it was.
//!
//! A file already at the destination is refused before anything is planned, and replaced only
//! where `--force` says so: a mistyped path is as likely to name an image worth keeping as a
//! name nothing holds. So is one at the path `--manifest` names.
//!
//! The image takes its name last of all. The manifest and the receipt are written before it, so
//! a destination of theirs that is full or that cannot be written is a failed run like any
//! other, with the file that was at the image's path still there.
//!
//! # A manifest records the image and what it was made from
//!
//! A format is reproducible, so the arguments, the source and the tool's version decide the
//! image. `--manifest` writes down both ends once the image is written: the arguments that
//! asked for it, every entry of every source with its content's SHA-256, the image's length
//! and SHA-256, and the receipt `--json` prints. `--check-manifest` opens a manifest before
//! the run starts, writes the image as the arguments say, and holds the manifest this run
//! would write to it line by line. The image is written either way; a line that differs is a
//! failing verdict, and the run names each one.
//!
//! The image is digested through the handle it was written through, so what is recorded is the
//! image this run wrote whatever else is writing at the path. The manifest's text is held until
//! then, as the source's entries are: a file made any sooner might be in the tree the run
//! walks.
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

use crate::args::{Contents, FormatArgs, ManifestRequest, Size, Stream, Target, UsageError, os};
use crate::dest::{Destination, Reads, Watched};
use crate::manifest::Recorded;
use crate::{Error, emit};

/// Write the filesystem the arguments describe, and record it in a manifest or hold it to
/// one where the arguments ask.
pub fn run(mut args: FormatArgs) -> Result<(), Error> {
    args.manifest = args.manifest.map(ManifestRequest::settled);
    if args.json && args.manifest == Some(ManifestRequest::Write(Stream::Std)) {
        return Err(UsageError::ManifestWithJson.into());
    }
    let recorded = recorded(&args)?;
    // A dry run writes no destination, so what is there is nothing to it.
    if !args.dry_run {
        writable(&args.out, args.force)?;
    }
    let mut recording = args
        .manifest
        .as_ref()
        .map(|request| Recording::new(&args, request));
    let Made {
        receipt,
        summary,
        mut image,
    } = match &args.target {
        Target::Ext(target) => ext::run(&args, target, &mut recording),
        Target::Fat(target) => fat::run(&args, target, &mut recording),
        Target::ExFat(target) => exfat::run(&args, target, &mut recording),
        Target::Btrfs(target) => btrfs::run(&args, target, &mut recording),
        Target::Apfs(target) => apfs::run(&args, target, &mut recording),
    }?;
    // The image is whole and under another name. Everything else that can fail is done before
    // it takes its own.
    let mut written = None;
    let mut held = None;
    if let (Some(recording), Some(request), Some(image)) = (recording, &args.manifest, &mut image) {
        let (manifest, reads) = recording.finish(&args, image, &receipt)?;
        match request {
            ManifestRequest::Write(Stream::Std) => emit(&manifest)?,
            ManifestRequest::Write(Stream::File(path)) => {
                let mut dest = Destination::record(path, args.force, &reads)
                    .map_err(crate::manifest::refused)?;
                dest.file()
                    .write_all(&manifest)
                    .map_err(|e| Error::io(path, e))?;
                dest.settle()?;
                written = Some(dest);
            }
            ManifestRequest::Check(path) => held = recorded.map(|check| (check, path, manifest)),
        }
    }
    if let Some(image) = &image {
        image.settle()?;
    }
    if args.json {
        emit(receipt.as_bytes())?;
    }
    // The manifest first, and what held its name is kept until the image has its own.
    let manifest = written.map(Destination::take_keeping).transpose()?;
    if let Some(image) = image
        && let Err(e) = image.take()
    {
        if let Some(manifest) = manifest {
            manifest.give_back();
        }
        return Err(e);
    }
    if !args.json {
        note!("{summary}");
    }
    match held {
        Some((mut check, path, manifest)) => {
            check.write_all(&manifest).map_err(|e| Error::io(path, e))?;
            crate::manifest::hold(check, path, "the image and what it was made from")
        }
        None => Ok(()),
    }
}

/// What a family's format came to: what it says of itself, and the image it wrote.
pub(crate) struct Made {
    /// The receipt `--json` prints and a manifest records.
    pub(crate) receipt: String,
    /// The summary a person reads.
    pub(crate) summary: String,
    /// The image, whole and yet to take the destination's name, or `None` where a dry run
    /// wrote none.
    pub(crate) image: Option<Destination>,
}

/// The manifest `--check-manifest` names, opened before anything is planned or written, or
/// `None` where the run is held to none.
///
/// Opened first, so a file that is no manifest is a run that never starts. A manifest path
/// naming the destination is refused for either option: the image would be written over the
/// manifest, or the manifest over the image. So is one `--manifest` could not write.
fn recorded(args: &FormatArgs) -> Result<Option<Recorded>, Error> {
    let path = match &args.manifest {
        Some(ManifestRequest::Write(Stream::File(path)) | ManifestRequest::Check(path)) => path,
        Some(ManifestRequest::Write(Stream::Std)) | None => return Ok(None),
    };
    if crate::dest::same_file(path, &args.out) {
        return Err(Error::ManifestIsDestination(crate::render::path(path)));
    }
    match &args.manifest {
        Some(ManifestRequest::Check(path)) => crate::manifest::recorded(path).map(Some),
        _ => Destination::recordable(path, args.force).map(|()| None),
    }
}

/// A manifest being made, and the host files the run reads, which it is never written over.
///
/// Each source is listed into the manifest through this, and each file the run reads beside a
/// source is named to it: an archive, a firmlink list. A manifest `--manifest` names that is
/// one of them is refused where it is found, before the image is written, and again as the
/// manifest is.
pub(crate) struct Recording {
    /// The manifest, whose text is held until the image is written.
    manifest: Manifest<Vec<u8>>,
    /// The host files the run reads.
    reads: Reads,
    /// The file `--manifest` writes the manifest to, and `None` where it writes none.
    out: Option<PathBuf>,
}

/// What a write to a manifest held in memory answers.
const HELD: &str = "a manifest held in memory takes every write";

impl Recording {
    /// A manifest holding what the arguments asked for: the arguments themselves, and
    /// `SOURCE_DATE_EPOCH` where it supplied the time.
    fn new(args: &FormatArgs, request: &ManifestRequest) -> Self {
        let mut manifest = Manifest::new(Vec::new()).digests(args.digests.iter().copied());
        crate::manifest::requested(&mut manifest, &args.arguments).expect(HELD);
        if let Some(epoch) = &args.source_date_epoch {
            manifest
                .record(|o| {
                    let mut e = o.obj("environment");
                    e.str("SOURCE_DATE_EPOCH", &os::shown(epoch));
                    e.end();
                })
                .expect(HELD);
        }
        Self {
            manifest,
            reads: Reads::default(),
            out: match request {
                ManifestRequest::Write(Stream::File(path)) => Some(path.clone()),
                ManifestRequest::Write(Stream::Std) | ManifestRequest::Check(_) => None,
            },
        }
    }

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

    /// Record `bytes`, what a file the run reads beside its source holds, under `key`.
    pub(crate) fn digest(&mut self, key: &str, bytes: &[u8]) {
        self.manifest.digest(key, bytes).expect(HELD);
    }

    /// Note `reads`, refusing the manifest's destination where it is one of them.
    fn reading(&mut self, reads: Reads) -> Result<(), Error> {
        if let Some(out) = &self.out {
            reads.refuse(out).map_err(crate::manifest::refused)?;
        }
        self.reads = std::mem::take(&mut self.reads).and(reads);
        Ok(())
    }

    /// Record the image `image` holds and the receipt the run prints or would have, and give the
    /// manifest's text and the files the run read.
    fn finish(
        mut self,
        args: &FormatArgs,
        image: &mut Destination,
        receipt: &str,
    ) -> Result<(Vec<u8>, Reads), Error> {
        image
            .read_back()
            .and_then(|image| self.manifest.digest("image", image))
            .map_err(|e| Error::io(&args.out, e))?;
        self.manifest
            .record(|o| o.raw("receipt", receipt.trim_end()))
            .expect(HELD);
        Ok((self.manifest.finish().expect(HELD), self.reads))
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
/// counts back out of what was just written — so it opens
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
/// The second half of the answer is the image, where one was written, because a report has to
/// say which of the two happened: a receipt claiming an image was written when none was is
/// worse than one that says nothing.
pub(crate) fn realize<P: Written>(
    args: &FormatArgs,
    plan: &P,
) -> Result<(P::Layout, Option<Destination>), Error> {
    if args.dry_run {
        return Ok((plan.planned_layout(), None));
    }
    let mut dest = Destination::beside(&args.out, args.force)?;
    let layout = written_to(&mut dest, &args.out, |out| plan.write_to(out))?;
    Ok((layout, Some(dest)))
}

/// Plan the format the arguments describe, without opening the destination.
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
/// Where a manifest is being made, every entry of the source is listed into it before the
/// plan takes the source.
pub(crate) fn planned<P: Plan>(
    args: &FormatArgs,
    options: P::Options,
    manifest: &mut Option<Recording>,
) -> Result<P, Error> {
    match &args.contents {
        None => at_size(TreeBuilder::new(), args, options, manifest),
        Some(Contents::Tar(Stream::Std)) => {
            let stream = bounded(std::io::stdin(), "the standard input");
            at_size(
                ArchiveSource::from_reader(stream).map_err(Error::SourceArchive)?,
                args,
                options,
                manifest,
            )
        }
        // A named pipe, or the descriptor a shell names for a command's output: a file that
        // cannot be sought back over, read whole as the standard input is.
        Some(Contents::Tar(Stream::File(path))) if is_a_stream(path) => {
            if let Some(recording) = manifest {
                recording.reads_file(path)?;
            }
            let file = File::open(path).map_err(|e| Error::io(path, e))?;
            let stream = bounded(file, "that stream");
            at_size(
                ArchiveSource::from_reader(stream).map_err(Error::SourceArchive)?,
                args,
                options,
                manifest,
            )
        }
        Some(Contents::Tar(Stream::File(path))) => {
            // The archive itself, which a source of directories alone reads none of the
            // members of.
            if let Some(recording) = manifest {
                recording.reads_file(path)?;
            }
            at_size(
                ArchiveSource::from_path(path).map_err(Error::SourceArchive)?,
                args,
                options,
                manifest,
            )
        }
        Some(Contents::Dir(path)) => at_size(walked(path, args)?, args, options, manifest),
    }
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

/// The entries of the directory tree at `path`, each owned as `--owner` says where it is
/// given: the walk is what records the host's ids, so the override is applied to it.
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

/// Refuse a destination a format cannot write: anything but a regular file, and a file
/// already there where `--force` does not say to replace it.
///
/// A format writes only the blocks the filesystem uses and extends the file to its full
/// size with a single byte at the end, so every byte it does not write must already read
/// as zero. A new file makes that true. A block device cannot be made true that way:
/// formatting one would leave whatever it held interleaved with the new filesystem, and the
/// result would pass no checker. So what is there is looked at before anything is planned,
/// and a device is never opened at all.
///
/// Shared rather than per-family: the reasoning is about the destination, and every family
/// writes only what its filesystem occupies.
fn writable(out: &Path, force: bool) -> Result<(), Error> {
    match std::fs::metadata(out) {
        Ok(meta) if !meta.file_type().is_file() => {
            Err(Error::NotARegularFile(crate::render::path(out)))
        }
        _ if force => Destination::held(out).map(|_| ()),
        _ => Destination::vacant(out),
    }
}
