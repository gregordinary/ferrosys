//! `ferrosys extract`: read a filesystem's contents back out — as a tar archive, as a
//! directory tree, as one file's bytes, as a listing, or as one path's full metadata.
//!
//! The archive is written by the library's `ArchiveSink` and the tree by its `DirectorySink`,
//! and both are generic over the four operations any family's reader supplies — so what each
//! carries is the library's contract rather than this tool's, and it is the same contract
//! whichever family the image holds. Feeding what comes out to `ferrosys format --from-tar`
//! or `--from-dir` reproduces the filesystem it came from.
//!
//! A walk can fail part-way — at a socket the archive format cannot carry, an inode that
//! does not read, an ACL that does not decode — and a named destination is created and
//! truncated before the walk starts. `--to-tar FILE --atomic` is for the case where that
//! must not be visible: the archive is written to a sibling temporary file and renamed
//! over the destination once the walk is complete, exactly as `format --atomic` does.
//! `--to-dir` has no such option, because there is no rename that publishes a whole tree at
//! once; what it offers instead is a destination that must start empty, so a failure leaves a
//! partial tree in a directory that held nothing rather than mixed into one that did.
//!
//! # What a report says when the format records no such thing
//!
//! A listing and a stat describe a name in the vocabulary every family answers: what it is,
//! who owns it, what its mode is, how large it is, and when it was touched. A family with no
//! field for one of those has the value filled in from `--assume-owner` and `--assume-modes`,
//! and every property so filled is named — so a report never states an owner as though the
//! image had recorded one.
//!
//! What is *reported at all* varies with the family, and it varies by omission rather than by
//! invention. A FAT volume has no inode numbers and no second name for a node, so its entries
//! carry no inode and no link count: there is nothing to say, and a zero or a one would be
//! this tool answering a question the format never asked.
//!
//! # `--to-dir` is Linux's
//!
//! Writing a tree back out sets Linux inode metadata and Linux extended attributes, so the
//! library builds its directory sink on Linux alone. Everything else here — `--to-tar`,
//! `--cat`, `--list`, `--stat` — is the same on every platform, so this module carries the
//! boundary rather than the whole tool: [`to_dir`] is the write on Linux and a typed refusal
//! elsewhere.
//!
//! # What is read before anything is written
//!
//! An image read strictly is first asked what the mode asks of it, but for a file's content:
//! every entry's metadata, a link's target and a file's length for a tree, the path for one
//! file. Nothing is written while it is. A deviation met there is one a lenient read may get
//! past, so without `--strict` the image is opened again leniently, the deviation is named on
//! the standard error, and the mode is carried out from the start: a tar archive on the
//! standard output holds one reading of the image, and never a strict one cut off part-way.
//! What only a file's content holds is met where the content is read, and stops the run.
//!
//! # Memory
//!
//! Nothing here holds a whole file, or a whole tree. `--cat` streams one file's bytes to the
//! standard output, `--to-tar` streams each member's bytes into the archive, and `--list`
//! writes each name as the walk reaches it, so pulling a multi-gigabyte file out of an image
//! costs a working set rather than the file's size, and listing a tree costs its walk.
//!
//! What a file's *declared* size costs is a separate question, and the one an image gets to
//! choose. A read of a file writes its declared length, holes reading back as zeros, and
//! nothing structural bounds that length — a sparse file is legitimately larger than the
//! filesystem holding it. So this command caps it whether or not it was asked to: at
//! `--max-file-bytes` where that is given, and at [`SPARSE_HEADROOM`] times the length of the
//! filesystem otherwise. What the files declare between them is held the same way, at
//! `--max-total-bytes` or the same multiple of the filesystem, since many files each within
//! the first cap write their sum; their lengths are summed before anything is written, so an
//! extraction past it writes nothing. The library defaults to no cap, which is right for a
//! caller that knows what it opened; this tool is most often pointed at an image someone else
//! produced.

mod apfs;
mod btrfs;
mod exfat;
mod ext;
mod fat;

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use ferrosys::ArchiveSink;
#[cfg(any(target_os = "linux", target_os = "android"))]
use ferrosys::DirectorySink;
use ferrosys::{
    Attributes, Direction, FidelityReport, FsReader, FsTree, Limits, NodeKind, OpenOptions,
    Property, ReadPolicy, Survey, Synthesis, Timestamp, Xattr,
};

use ferrosys::Acl;

use crate::args::{ExtractArgs, ExtractMode, Stream};
use crate::dest::{Destination, Reads, Watched};
use crate::json::Object;
use crate::{Error, emit, render};

/// One name as this tool reports it, in the vocabulary every family answers.
///
/// The `Option` fields are the whole reason this type exists rather than one family's entry
/// being rendered directly: they are the questions a family may have no answer to, and `None`
/// means the format has no such notion — not that the value is zero.
pub struct Described {
    /// Absolute path from the filesystem root, as the walk reached it.
    pub path: Vec<u8>,
    /// What is at the path, or `None` where the filesystem names a type this vocabulary has
    /// no word for — which a malformed ext inode read leniently can.
    pub kind: Option<NodeKind>,
    /// The length the filesystem records for the node.
    ///
    /// Taken from the family rather than from [`kind`](Self::kind), which carries one only
    /// for a regular file: ext records a length for a directory too, and a report should
    /// show what the image holds rather than what the shared vocabulary happens to carry.
    pub size: u64,
    /// Ownership, mode, times, extended attributes, and what of those was assumed.
    pub attrs: Attributes,
    /// The family's own number for the node, for a family that numbers them.
    pub number: Option<u64>,
    /// How many names reach the node, for a family that counts them.
    pub links: Option<u32>,
    /// A symbolic link's target, for a link.
    pub target: Option<Vec<u8>>,
    /// The blocks the node occupies, for a family that records the count.
    pub blocks: Option<u64>,
    /// The BSD flags the node records, for a Darwin filesystem's node with any set.
    pub flags: Option<u32>,
}

/// How far past the filesystem's own length a file's declared size may reach before the
/// default cap refuses it.
///
/// A file's size is a claim the image makes, and nothing structural bounds it: a sparse
/// file's holes cost no storage, so a well-formed file may be larger than the filesystem
/// holding it and must read back at its full length. That is what an inode claiming sixteen
/// tebibytes and mapping nothing exploits — an extraction writes the declared length, holes
/// reading back as zeros, and fills the destination from an image of a hundred kilobytes.
///
/// So the tool takes the image's own length as the scale and allows a generous multiple of
/// it. A file sixteen times the filesystem that holds it is sparse beyond anything a rootfs
/// carries, and one that large is worth naming: `--max-file-bytes` is how a caller who means
/// it says so.
const SPARSE_HEADROOM: u64 = 16;

/// Read the filesystem the arguments name.
pub fn run(args: ExtractArgs) -> Result<(), Error> {
    let image = args.image.display().to_string();
    let mut file = File::open(&args.image).map_err(|e| Error::io(&args.image, e))?;
    // The filesystem's share of the source, which the defaults below are scaled by: where the
    // source ends rather than the length its metadata gives, which for a block device is zero,
    // less the offset, and within the region where one is named.
    let len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| Error::io(&args.image, e))?
        .saturating_sub(args.offset);
    let len = args.length.map_or(len, |length| length.min(len));
    drop(file);
    // The defaults are derived rather than absent. The library's own default is no cap, which
    // is right for a caller that knows what it opened; this tool is most often pointed at an
    // image someone else produced, so it starts from what the image could plausibly hold.
    let max_file_bytes = args
        .max_file_bytes
        .unwrap_or(len.saturating_mul(SPARSE_HEADROOM));
    let budget = args
        .max_total_bytes
        .unwrap_or(len.saturating_mul(SPARSE_HEADROOM));
    let limits = Limits::new().max_file_bytes(max_file_bytes);
    // Opening goes through the root, so every mode below reaches whichever family the image
    // turns out to hold rather than one this command chose in advance.
    //
    // The strict read is tried first whatever was asked for, and this is the one command
    // where that matters most: extraction writes the image's contents somewhere, so a
    // filesystem carrying a feature this reader does not follow yields output that looks
    // complete and is not. `--strict` makes the refusal the answer. Without it the read
    // falls back to lenient — which is what lets a damaged or unfamiliar image be recovered
    // at all — and the refusal it fell back from is reported rather than dropped, so a run
    // that decided to interpret a deviation says which one. A refusal may come from the open
    // or from the probe below, which reads what the mode will read before anything is
    // written, so the fallback is taken while it is still a choice.
    // The volumes a read passes over are named once, though the lenient read passes over the
    // same ones the strict read did.
    let said = std::cell::Cell::new(false);
    let open = |policy| {
        let file = File::open(&args.image).map_err(|e| Error::io(&args.image, e))?;
        let mut options = OpenOptions::new()
            .base(args.offset)
            .policy(policy)
            .limits(limits);
        options.len = args.length;
        crate::apfs::open_choosing(
            file,
            &image,
            &options,
            &args.choice,
            &said,
            args.family,
            args.charset,
        )
    };
    let lenient = |refused: Error| -> Result<(FsReader<File>, Option<Survey>), Error> {
        let mut reader = open(ReadPolicy::Lenient)?;
        // The refusal as the family said it, without the path this line already names.
        let reason = match &refused {
            Error::NotAFilesystem { source, .. } => source.to_string(),
            Error::Fat { source, .. } => source.to_string(),
            other => other.to_string(),
        };
        noteln!("{}: reading {image} leniently: {reason}", crate::args::TOOL);
        noteln!(
            "{}: what it holds is interpreted best-effort; --strict refuses instead",
            crate::args::TOOL
        );
        // What a lenient read of a tree declares is summed before it is written as well.
        let survey = match writes(&args.mode) {
            true => Some(survey_of(&mut reader, &args.synthesis)?),
            false => None,
        };
        Ok((reader, survey))
    };
    let (reader, survey) = match open(ReadPolicy::Strict) {
        Ok(mut reader) => match probe(&mut reader, &args.mode, &args.synthesis) {
            Ok(survey) => (reader, survey),
            Err(refused) if args.strict || !refused.is_a_refusal() => return Err(refused),
            Err(refused) => {
                drop(reader);
                lenient(refused)?
            }
        },
        Err(refused) if args.strict || !refused.is_a_refusal() => return Err(refused),
        Err(refused) => lenient(refused)?,
    };
    // The files declare more between them than an extraction writes: refused here, where
    // nothing has been written.
    if let Some(survey) = survey
        && writes(&args.mode)
        && survey.file_bytes > budget
    {
        return Err(Error::PastBudget {
            declared: survey.file_bytes,
            budget,
            named: args.max_total_bytes.is_some(),
        });
    }

    let named_the_cap = args.max_file_bytes.is_some();
    let named_the_budget = args.max_total_bytes.is_some();
    let outcome = match reader {
        FsReader::Ext(mut reader) => dispatch(&mut reader, ext::Family, args, budget),
        FsReader::Fat(mut reader) => dispatch(&mut reader, fat::Family, args, budget),
        FsReader::ExFat(mut reader) => dispatch(&mut reader, exfat::Family, args, budget),
        FsReader::Btrfs(mut reader) => {
            let outcome = dispatch(&mut reader, btrfs::Family, args, budget);
            btrfs::note_unverified(&reader);
            outcome
        }
        FsReader::Apfs(mut reader) => dispatch(&mut reader, apfs::Family, args, budget),
        // A family the library compiled in and this command cannot read back. The binary
        // compiles in every family the library has, so nothing in this workspace reaches it.
        _ => Err(Error::UnsupportedFamily),
    };
    // The file-size cap stopped the read, and the cap in force was this tool's rather than
    // one the invocation named. Saying so is what keeps the default from being a refusal with
    // no way forward: the message the library raises names the cap, and this names where it
    // came from and what raises it. Another bound has no setting here, and its own message is
    // the whole answer.
    if let Err(error) = &outcome
        && !named_the_cap
        && stopped_by(error, ferrosys::Bound::FileBytes)
    {
        noteln!(
            "{}: no --max-file-bytes was given, so this run refused any file or attribute \
             larger than {max_file_bytes} bytes — {SPARSE_HEADROOM} times the length of the \
             filesystem being read",
            crate::args::TOOL
        );
        noteln!(
            "{}: a file may legitimately be that sparse, and an attribute that large — name \
             a larger --max-file-bytes to read one",
            crate::args::TOOL
        );
    }
    // The same for the budget, where a sink met it rather than the sum above.
    if let Err(error) = &outcome
        && !named_the_budget
        && stopped_by(error, ferrosys::Bound::TotalBytes)
    {
        noteln!(
            "{}: no --max-total-bytes was given, so this run writes at most {budget} bytes of \
             file content — {SPARSE_HEADROOM} times the length of the filesystem being read; \
             name a larger --max-total-bytes to extract more",
            crate::args::TOOL
        );
    }
    outcome
}

/// Whether `mode` writes the tree's file content somewhere, which is what the budget holds.
fn writes(mode: &ExtractMode) -> bool {
    matches!(mode, ExtractMode::ToTar(_) | ExtractMode::ToDir { .. })
}

/// Ask of `reader` what `mode` will ask of it, but for a file's content, and write nothing:
/// every entry of a tree a mode writes or lists, one path's description, or the file a path
/// names. Where the mode writes the tree, what its files declare comes back.
fn probe(
    reader: &mut FsReader<File>,
    mode: &ExtractMode,
    synthesis: &Synthesis,
) -> Result<Option<Survey>, Error> {
    match reader {
        FsReader::Ext(reader) => probe_with(reader, &ext::Family, mode, synthesis),
        FsReader::Fat(reader) => probe_with(reader, &fat::Family, mode, synthesis),
        FsReader::ExFat(reader) => probe_with(reader, &exfat::Family, mode, synthesis),
        FsReader::Btrfs(reader) => probe_with(reader, &btrfs::Family, mode, synthesis),
        FsReader::Apfs(reader) => probe_with(reader, &apfs::Family, mode, synthesis),
        _ => Err(Error::UnsupportedFamily),
    }
}

/// [`probe`], for one family's reader.
fn probe_with<R: FsTree, D: Describe<R>>(
    reader: &mut R,
    family: &D,
    mode: &ExtractMode,
    synthesis: &Synthesis,
) -> Result<Option<Survey>, Error> {
    match mode {
        ExtractMode::ToTar(_) | ExtractMode::ToDir { .. } | ExtractMode::List { .. } => {
            Ok(Some(ferrosys::survey(reader, synthesis)?))
        }
        // The description itself, which is written only once it is whole.
        ExtractMode::Stat { path, .. } => family.one(reader, path, synthesis).map(|_| None),
        ExtractMode::Cat(path) => {
            reader.find(path)?;
            Ok(None)
        }
    }
}

/// What a tree's files declare, as [`ferrosys::survey`] sums it, for whichever family `reader`
/// is.
fn survey_of(reader: &mut FsReader<File>, synthesis: &Synthesis) -> Result<Survey, Error> {
    let survey = match reader {
        FsReader::Ext(reader) => ferrosys::survey(reader, synthesis),
        FsReader::Fat(reader) => ferrosys::survey(reader, synthesis),
        FsReader::ExFat(reader) => ferrosys::survey(reader, synthesis),
        FsReader::Btrfs(reader) => ferrosys::survey(reader, synthesis),
        FsReader::Apfs(reader) => ferrosys::survey(reader, synthesis),
        _ => return Err(Error::UnsupportedFamily),
    };
    Ok(survey?)
}

/// Whether `error` is a read `bound` stopped, whichever surface it reached this command
/// through.
///
/// The ways out of an image carry the reader's verdict differently: `--cat` and `--stat`
/// name a path and get one family's own error, while a drained tree goes through the shared
/// extraction surface — as itself for `--list`, wrapped once by an archive, wrapped again by
/// a host tree. What the bound stopped is the same read in all of them.
fn stopped_by(error: &Error, bound: ferrosys::Bound) -> bool {
    let through_the_tree = match error {
        // Every family's read a bound stopped, `--cat` and `--stat` included, reaches this
        // command through the shared classification, which says which bound it was.
        Error::Limit(source) | Error::Tree(source) => Some(source),
        Error::Archive(ferrosys::ArchiveError::Read(source)) => Some(source),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Error::Host(ferrosys::HostError::Read { source, .. }) => Some(source),
        _ => None,
    };
    matches!(
        through_the_tree,
        Some(ferrosys::TreeError::LimitExceeded { bound: stopped, .. }) if *stopped == bound
    )
}

/// What one family answers that the extraction surface does not.
///
/// The four modes that drain a tree are written once against
/// [`FsTree`](ferrosys::FsTree) and need none of this. The three that name a path or list one
/// do: resolving a path and describing a node are questions each family answers out of its
/// own structures, and neither belongs on a trait whose whole point is what a *sink* calls.
/// So they are an inherent method of the same shape on each family and a small implementation
/// of this here, which is the same arrangement the library uses for a question only a
/// concrete reader can answer.
pub trait Describe<R: FsTree> {
    /// Everything reported about one path. A path naming a symbolic link describes the link
    /// itself rather than its target, because a question about a path is a question about
    /// that path.
    fn one(&self, reader: &mut R, path: &[u8], synthesis: &Synthesis) -> Result<Described, Error>;

    /// Everything reported about every name in the tree, each handed to `visit` as a walk
    /// reaches it.
    ///
    /// `xattrs` says whether each entry's extended attributes are gathered. Only the JSON
    /// listing shows them, and reading a whole tree's attributes to print none of them is a
    /// read per name for nothing.
    fn each(
        &self,
        reader: &mut R,
        synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut dyn FnMut(Described) -> Result<(), Error>,
    ) -> Result<(), Error>;

    /// Stream one regular file's bytes to `out`.
    fn cat(&self, reader: &mut R, path: &[u8], out: &mut dyn Write) -> Result<(), Error>;
}

/// How much of a stream of file bytes or archive members is gathered before it is
/// written: enough that the output is a write per stretch of it, rather than one per
/// member's header and per few kilobytes of each body.
const OUTPUT_BUFFER: usize = 1 << 20;

/// Carry out the mode the arguments asked for against one family's open reader, writing at
/// most `budget` bytes of file content.
fn dispatch<R, D>(reader: &mut R, family: D, args: ExtractArgs, budget: u64) -> Result<(), Error>
where
    R: FsTree,
    D: Describe<R>,
{
    match args.mode {
        ExtractMode::Cat(path) => to_stdout(|out| family.cat(reader, &path, out)),
        ExtractMode::Stat { path, json } => {
            let described = family.one(reader, &path, &args.synthesis)?;
            let text = if json {
                stat_json(&described)
            } else {
                stat_table(&described)
            };
            emit(text.as_bytes())
        }
        ExtractMode::List { json } => {
            to_stdout(|out| list(&family, reader, &args.synthesis, json, out))
        }
        ExtractMode::ToTar(Stream::Std) => {
            // The archive is the artifact, and it is the only thing on the standard
            // output: no summary and no count. The standard error names only what the
            // archive does not carry.
            let stdout = io::stdout();
            let mut out = io::BufWriter::with_capacity(OUTPUT_BUFFER, stdout.lock());
            let fidelity = ArchiveSink::new(&mut out)
                .synthesis(args.synthesis)
                .budget(budget)
                .write_tree(reader)?;
            out.flush().map_err(|source| Error::Io {
                what: "standard output".to_string(),
                source,
            })?;
            note!("{}", not_kept(&fidelity));
            Ok(())
        }
        ExtractMode::ToTar(Stream::File(path)) => {
            // The archive is written while the image is still being read, so an archive
            // written in place over the image would truncate what is left to read.
            let reads = Reads::file(&args.image)?;
            let mut dest = Destination::open(&path, args.atomic, &reads)?;
            let mut out = io::BufWriter::with_capacity(OUTPUT_BUFFER, dest.file());
            let fidelity = ArchiveSink::new(&mut out)
                .synthesis(args.synthesis)
                .budget(budget)
                .write_tree(reader)?;
            out.flush().map_err(|e| Error::io(&path, e))?;
            drop(out);
            dest.commit()?;
            note!("{}", not_kept(&fidelity));
            Ok(())
        }
        ExtractMode::ToDir {
            path,
            skip_privileged,
            skip_unsupported,
        } => to_dir(
            reader,
            &path,
            skip_privileged,
            skip_unsupported,
            args.synthesis,
            budget,
        ),
    }
}

/// Run `write` against the standard output, buffered, and flush it.
///
/// A reader reports a write its output refused as an I/O error of its own, which would read as
/// the image failing, so the output's own failure is the one named wherever it stopped the run.
fn to_stdout(write: impl FnOnce(&mut dyn Write) -> Result<(), Error>) -> Result<(), Error> {
    let stdout = io::stdout();
    let mut out = Watched::new(io::BufWriter::with_capacity(OUTPUT_BUFFER, stdout.lock()));
    let wrote = write(&mut out);
    let flushed = match wrote {
        Ok(()) => out.flush(),
        Err(_) => Ok(()),
    };
    if let Some(source) = out.failed.take() {
        return Err(Error::Io {
            what: "standard output".to_string(),
            source,
        });
    }
    wrote?;
    flushed.map_err(|source| Error::Io {
        what: "standard output".to_string(),
        source,
    })
}

/// Write the listing to `out`, each name as the walk reaches it: a line per name for a person,
/// or one JSON document for a machine, written an entry at a time.
fn list<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    synthesis: &Synthesis,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let written = |e: io::Error| Error::Io {
        what: "standard output".to_string(),
        source: e,
    };
    let mut document = json.then(|| crate::json::Streamed::new("entries"));
    if let Some(document) = &document {
        out.write_all(document.head().as_bytes()).map_err(written)?;
    }
    family.each(reader, synthesis, json, &mut |e| {
        let text = match &mut document {
            Some(document) => document.element(|j| list_entry(j, &e)),
            None => list_row(&e),
        };
        out.write_all(text.as_bytes()).map_err(written)
    })?;
    if let Some(document) = &document {
        out.write_all(document.tail().as_bytes()).map_err(written)?;
    }
    Ok(())
}

/// A property and how many entries it was, as a summary line gives it.
fn counted(property: Property, entries: u64) -> String {
    format!(
        "{} ({entries} {})",
        crate::parse::property_name(property),
        if entries == 1 { "entry" } else { "entries" }
    )
}

/// What an archive held that a tar member does not carry, one line per property, or nothing.
fn not_kept(fidelity: &FidelityReport) -> String {
    let mut rows = render::Rows::summary();
    for (direction, property, entries) in fidelity.summary() {
        if direction == Direction::Dropped {
            rows.row("Not kept:", counted(property, entries));
        }
    }
    rows.finish()
}

/// Write the whole tree into a directory on this host.
///
/// The directory is made when it is not already there, so a caller names where the tree goes
/// rather than preparing the place first. It must be empty: an extraction states what the
/// filesystem holds, and a name already present would be an entry that could not be created,
/// found part-way through with the tree half written.
///
/// What was written goes to the standard error, as every summary here does — the artifact of
/// this mode is the tree, and it is already on disk.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn to_dir<R: FsTree>(
    reader: &mut R,
    path: &Path,
    skip_privileged: bool,
    skip_unsupported: bool,
    synthesis: Synthesis,
    budget: u64,
) -> Result<(), Error> {
    if !path.exists() {
        std::fs::create_dir_all(path).map_err(|e| Error::io(path, e))?;
    }
    let mut sink = DirectorySink::new(path)?
        .synthesis(synthesis)
        .budget(budget);
    if skip_privileged {
        sink = sink.skip_privileged();
    }
    if skip_unsupported {
        sink = sink.skip_unsupported();
    }
    let report = sink.write_tree(reader)?;

    let mut rows = render::Rows::summary();
    rows.row("Names written:", report.written);
    if report.ownership_dropped {
        rows.row(
            "Ownership:",
            "not applied — this process may not set another owner",
        );
    }
    for name in &report.dropped_xattrs {
        rows.row("Attribute not set:", render::printable(name));
    }
    if report.more_dropped_xattrs {
        rows.row(
            "Attribute not set:",
            format!(
                "and more, past the {} this report names",
                ferrosys::ExtractReport::MAX_DROPPED_XATTRS
            ),
        );
    }
    // What the image never held, as against what this host refused above. An ext filesystem
    // records every property a host file needs, so this says nothing about one; a FAT volume
    // records almost none of them, and this is where it says so.
    // And what it held and the destination does not: a Darwin filesystem's BSD flags.
    for (direction, property, entries) in report.fidelity.summary() {
        let label = match direction {
            Direction::Dropped => "Not kept:",
            _ => "Assumed:",
        };
        rows.row(label, counted(property, entries));
    }
    for path in &report.times_not_held {
        rows.row("Time not held:", render::printable(path));
    }
    if report.more_times_not_held {
        rows.row(
            "Time not held:",
            format!(
                "and more, past the {} this report names",
                ferrosys::ExtractReport::MAX_SKIPPED
            ),
        );
    }
    for skipped in &report.skipped {
        rows.row("Skipped:", render::printable(skipped));
    }
    if report.more_skipped {
        rows.row(
            "Skipped:",
            format!(
                "and more, past the {} this report names",
                ferrosys::ExtractReport::MAX_SKIPPED
            ),
        );
    }
    note!("{}", rows.finish());
    Ok(())
}

/// The same, on a platform the library builds no directory sink for: a named failure rather
/// than a tree.
///
/// Writing a tree back out sets Linux inode metadata and Linux extended attributes, so the
/// library builds its directory sink on Linux alone. `--to-tar` writes the same contents as
/// an archive anywhere.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn to_dir<R: FsTree>(
    _reader: &mut R,
    _path: &Path,
    _skip_privileged: bool,
    _skip_unsupported: bool,
    _synthesis: Synthesis,
    _budget: u64,
) -> Result<(), Error> {
    Err(Error::NoDirectorySink)
}

/// One path's metadata as a person reads it: one field per line, attributes last.
fn stat_table(e: &Described) -> String {
    let mut rows = render::Rows::summary();
    let mut line = |k: &str, v: String| rows.row(k, v);
    line("Path:", render::printable(&e.path));
    if let Some(number) = e.number {
        line("Inode:", number.to_string());
    }
    line("Type:", kind_name(e.kind).to_string());
    // The mode twice over: octal, which is how a mode is written and read, and the symbolic
    // form a listing shows.
    line(
        "Mode:",
        format!(
            "{:04o} ({})",
            e.attrs.meta.mode,
            render::mode(e.attrs.meta.mode | file_type_bits(e.kind))
        ),
    );
    line(
        "Owner:",
        format!("{}:{}", e.attrs.meta.uid, e.attrs.meta.gid),
    );
    if let Some(links) = e.links {
        line("Links:", links.to_string());
    }
    line("Size:", e.size.to_string());
    if let Some(blocks) = e.blocks {
        line("Blocks:", blocks.to_string());
    }
    if let Some((major, minor)) = device_of(e.kind) {
        line("Device:", format!("{major}:{minor}"));
    }
    if let Some(target) = &e.target {
        line("Symlink target:", render::printable(target));
    }
    if let Some(flags) = e.flags {
        line("BSD flags:", format!("{flags:#010x}"));
    }
    let mut times = vec![
        ("Accessed:", e.attrs.meta.atime),
        ("Modified:", e.attrs.meta.mtime),
        ("Changed:", e.attrs.meta.ctime),
    ];
    if let Some(created) = e.attrs.meta.btime {
        times.push(("Created:", created));
    }
    for (label, t) in times {
        line(
            label,
            format!("{} ({} ns)", render::iso8601(t.secs), t.nanos),
        );
    }
    for xattr in &e.attrs.xattrs {
        // A POSIX ACL is stored in ext's compact form, which is not what a person means by
        // an ACL: it is decoded to `getfacl`'s entry spelling, comma-joined so the value
        // stays on one line of the table. Every other attribute is bytes, shown the way a
        // name is.
        let rendered = acl_text(xattr).unwrap_or_else(|| render::printable(&xattr.value));
        line(
            &format!("Xattr {}:", render::printable(&xattr.name)),
            rendered,
        );
    }
    // Last, because it qualifies everything above it: whichever of those lines the image did
    // not record and this tool filled in from `--assume-owner` and `--assume-modes`.
    if !e.attrs.synthesized.is_empty() {
        line("Assumed:", property_list(&e.attrs.synthesized));
    }
    rows.finish()
}

/// One path's metadata as a machine reads it, attributes included.
fn stat_json(e: &Described) -> String {
    crate::json::document(|o| {
        let mut j = o.obj("entry");
        entry_fields(&mut j, e);
        if let Some(blocks) = e.blocks {
            j.u64("blocks", blocks);
        }
        if let Some(flags) = e.flags {
            j.u64("bsd_flags", u64::from(flags));
        }
        if let Some(created) = e.attrs.meta.btime {
            time(&mut j, "crtime", created);
        }
        if let Some((major, minor)) = device_of(e.kind) {
            let mut d = j.obj("device");
            d.u64("major", u64::from(major));
            d.u64("minor", u64::from(minor));
            d.end();
        }
        xattr_fields(&mut j, &e.attrs.xattrs);
        j.end();
    })
}

/// One line of the listing a person reads, in the columns `ls -l` puts them in.
///
/// The columns are fixed widths, so a line is written as its name is reached. The link-count
/// column is `-` for a family that does not count them, which keeps the columns in place
/// without printing a count nothing recorded.
fn list_row(e: &Described) -> String {
    let mut s = format!(
        "{} {:>3} {:>6} {:>6} {:>10} {} {}",
        render::mode(e.attrs.meta.mode | file_type_bits(e.kind)),
        e.links.map_or_else(|| "-".to_string(), |n| n.to_string()),
        e.attrs.meta.uid,
        e.attrs.meta.gid,
        e.size,
        render::iso8601(e.attrs.meta.mtime.secs),
        render::printable(&e.path),
    );
    if let Some(target) = &e.target {
        s.push_str(" -> ");
        s.push_str(&render::printable(target));
    }
    s.push('\n');
    s
}

/// One entry of the listing a machine reads.
fn list_entry(j: &mut Object<'_>, e: &Described) {
    entry_fields(j, e);
    if !e.attrs.xattrs.is_empty() {
        xattr_fields(j, &e.attrs.xattrs);
    }
}

/// The fields a listing and a stat agree on, written once so the two documents cannot drift.
///
/// A field a family has no answer for is absent rather than null or zero: a FAT volume has no
/// inode numbers and no link counts, and reporting either would be this tool answering a
/// question the format never asked.
fn entry_fields(o: &mut Object<'_>, e: &Described) {
    o.bytes("path", &e.path);
    if let Some(number) = e.number {
        o.u64("inode", number);
    }
    o.str("type", kind_name(e.kind));
    // The permission bits as a number. JSON has no octal literal, so this is decimal — 509
    // is `0o775` — and `mode_octal` beside it carries the spelling a mode is written in.
    o.u64("mode", u64::from(e.attrs.meta.mode));
    o.str("mode_octal", &format!("{:04o}", e.attrs.meta.mode));
    o.u64("uid", u64::from(e.attrs.meta.uid));
    o.u64("gid", u64::from(e.attrs.meta.gid));
    if let Some(links) = e.links {
        o.u64("links", u64::from(links));
    }
    o.u64("size", e.size);
    time(o, "atime", e.attrs.meta.atime);
    time(o, "ctime", e.attrs.meta.ctime);
    time(o, "mtime", e.attrs.meta.mtime);
    if let Some(target) = &e.target {
        o.bytes("target", target);
    }
    // Always present, empty or not: a consumer must be able to tell "this image recorded
    // every field" from "this document did not say", and an absent array would read as the
    // first when it is neither.
    let names: Vec<&str> = e
        .attrs
        .synthesized
        .iter()
        .map(|p| crate::parse::property_name(*p))
        .collect();
    o.strings("synthesized", &names);
}

/// An entry's extended attributes, each as a name, a value, and — for a POSIX ACL — the
/// decoded text form, since the stored bytes are ext's compact encoding rather than anything
/// a consumer would recognize.
fn xattr_fields(o: &mut Object<'_>, xattrs: &[Xattr]) {
    let mut a = o.arr("xattrs");
    for xattr in xattrs {
        let mut x = a.obj();
        x.bytes("name", &xattr.name);
        x.bytes("value", &xattr.value);
        if let Some(text) = acl_text(xattr) {
            x.str("acl", &text);
        }
        x.end();
    }
    a.end();
}

/// The properties a read filled in, as one comma-joined phrase for a person to read.
///
/// Named the way `format --accept-loss` names them, which is the tool's one spelling: a
/// property this report shows is one that can be typed back in.
fn property_list(properties: &[Property]) -> String {
    properties
        .iter()
        .map(|p| crate::parse::property_name(*p))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `getfacl`-style text of an attribute that holds a POSIX ACL, or `None` for any other
/// attribute.
///
/// An ACL a read hands back is in the boundary form, and a value that will not parse as one
/// never reaches here: the read itself refuses it, and a scan says which inode holds it.
fn acl_text(xattr: &Xattr) -> Option<String> {
    if xattr.name != Acl::ACCESS_NAME && xattr.name != Acl::DEFAULT_NAME {
        return None;
    }
    Acl::decode(&xattr.value)
        .ok()
        .flatten()
        .map(|acl| render::acl(&acl))
}

/// A timestamp as two integers: the whole seconds, which reach back past the epoch and so
/// are signed, and the nanoseconds within the second, which do not.
fn time(o: &mut Object<'_>, key: &str, t: Timestamp) {
    o.i64(key, t.secs);
    o.u64(&format!("{key}_nanos"), u64::from(t.nanos));
}

/// What a node is, by name.
///
/// `unknown` covers both the image naming a type nothing recognizes and a newer library
/// reporting a kind this build has no word for. Neither is a claim about what is there, and
/// neither should be rendered as though it were a file.
fn kind_name(kind: Option<NodeKind>) -> &'static str {
    match kind {
        Some(NodeKind::Directory) => "directory",
        Some(NodeKind::File { .. }) => "file",
        Some(NodeKind::Symlink) => "symlink",
        Some(NodeKind::CharDevice { .. }) => "char_device",
        Some(NodeKind::BlockDevice { .. }) => "block_device",
        Some(NodeKind::Fifo) => "fifo",
        Some(NodeKind::Socket) => "socket",
        _ => "unknown",
    }
}

/// The file-type bits of a mode, which `Metadata` does not carry — it holds permission bits
/// alone — and the symbolic rendering needs.
fn file_type_bits(kind: Option<NodeKind>) -> u16 {
    match kind {
        Some(NodeKind::Directory) => 0o040000,
        Some(NodeKind::File { .. }) => 0o100000,
        Some(NodeKind::Symlink) => 0o120000,
        Some(NodeKind::CharDevice { .. }) => 0o020000,
        Some(NodeKind::BlockDevice { .. }) => 0o060000,
        Some(NodeKind::Fifo) => 0o010000,
        Some(NodeKind::Socket) => 0o140000,
        _ => 0,
    }
}

/// A device node's major and minor numbers, or `None` for anything else.
fn device_of(kind: Option<NodeKind>) -> Option<(u32, u32)> {
    match kind {
        Some(NodeKind::CharDevice { major, minor } | NodeKind::BlockDevice { major, minor }) => {
            Some((major, minor))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrosys::Metadata;

    /// The listing a machine reads, of `entries`, as `--list --json` streams it.
    fn list_json(entries: &[Described]) -> String {
        let mut document = crate::json::Streamed::new("entries");
        let mut out = document.head();
        for e in entries {
            out.push_str(&document.element(|j| list_entry(j, e)));
        }
        out.push_str(document.tail());
        out
    }

    /// The listing a person reads, of `entries`, as `--list` streams it.
    fn list_table(entries: &[Described]) -> String {
        entries.iter().map(list_row).collect()
    }

    /// A description carrying just enough to render.
    fn described(kind: NodeKind) -> Described {
        Described {
            path: b"/etc/hostname".to_vec(),
            kind: Some(kind),
            size: match kind {
                NodeKind::File { size } => size,
                _ => 0,
            },
            attrs: Attributes::read(Metadata::new(0o644, Timestamp::from_secs(0)), Vec::new()),
            number: None,
            links: None,
            target: None,
            blocks: None,
            flags: None,
        }
    }

    #[test]
    fn a_family_with_no_answer_omits_the_field_rather_than_inventing_one() {
        // The two questions a family may have no answer to. Absent is the report saying
        // nothing; a zero or a one would be it answering.
        let json = list_json(&[described(NodeKind::File { size: 9 })]);
        assert!(!json.contains("\"inode\""), "no inode number was recorded");
        assert!(!json.contains("\"links\""), "no link count was recorded");
        assert!(
            json.contains("\"size\":9"),
            "the length is the family's own"
        );

        // ...and a family that answers them says so in the same fields.
        let mut e = described(NodeKind::File { size: 9 });
        e.number = Some(12);
        e.links = Some(2);
        let json = list_json(&[e]);
        assert!(json.contains("\"inode\":12"));
        assert!(json.contains("\"links\":2"));
    }

    #[test]
    fn a_nodes_bsd_flags_are_reported_where_it_records_any() {
        let mut e = described(NodeKind::Directory);
        assert!(!stat_table(&e).contains("BSD flags:"));
        assert!(!stat_json(&e).contains("bsd_flags"));
        e.flags = Some(0x8000);
        let table = stat_table(&e);
        assert!(
            table
                .lines()
                .any(|l| l.starts_with("BSD flags:") && l.ends_with(" 0x00008000")),
            "{table}"
        );
        assert!(stat_json(&e).contains("\"bsd_flags\":32768"));
    }

    #[test]
    fn an_archive_names_what_it_does_not_carry_and_nothing_else() {
        let mut fidelity = FidelityReport::new();
        fidelity.record(Direction::Synthesized, b"/a", Property::Ownership);
        assert_eq!(not_kept(&fidelity), "");
        fidelity.record(Direction::Dropped, b"/a", Property::BsdFlags);
        assert_eq!(
            not_kept(&fidelity),
            "Not kept:               bsd-flags (1 entry)\n"
        );
    }

    #[test]
    fn what_a_read_invented_is_named_whether_or_not_anything_was() {
        // Always present, so "the image recorded everything" and "this document does not
        // say" are distinguishable. An ext image reports the first.
        let json = list_json(&[described(NodeKind::Directory)]);
        assert!(json.contains("\"synthesized\":[]"));

        let mut e = described(NodeKind::Directory);
        e.attrs.synthesized = vec![Property::Ownership, Property::ChangeTime];
        let json = list_json(&[e]);
        // The spelling is the one `format --accept-loss` reads, so a property a listing
        // names is a property that can be typed straight back into a build.
        assert!(json.contains(r#""synthesized":["ownership","change-time"]"#));
    }

    #[test]
    fn the_symbolic_mode_carries_the_type_the_metadata_does_not() {
        // `Metadata` holds permission bits alone, so the type comes from the kind. Without
        // it every line of a listing would begin with a hyphen.
        let dir = list_table(&[described(NodeKind::Directory)]);
        assert!(dir.starts_with("drw-r--r--"), "got {dir}");
        let file = list_table(&[described(NodeKind::File { size: 9 })]);
        assert!(file.starts_with("-rw-r--r--"), "got {file}");
        // A family with no link count leaves the column in place and prints no number, so
        // the columns after it stay where a reader expects them.
        assert!(dir.starts_with("drw-r--r--   -"), "got {dir}");

        // A family that counts them fills the same column.
        let mut linked = described(NodeKind::File { size: 9 });
        linked.links = Some(2);
        let text = list_table(&[linked]);
        assert!(text.starts_with("-rw-r--r--   2"), "got {text}");
    }

    #[test]
    fn a_report_shows_the_length_the_family_records() {
        // Not the one the shared vocabulary carries, which a regular file alone has: ext
        // records a length for a directory as well, and a listing that zeroed it would be
        // hiding what the image holds.
        let mut e = described(NodeKind::Directory);
        e.size = 4096;
        assert!(list_json(&[e]).contains("\"size\":4096"));
    }
}
