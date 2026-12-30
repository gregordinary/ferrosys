//! `ferrosys extract`: read a filesystem's contents back out — as a tar archive, as a
//! directory tree, as one file's bytes, as a listing, or as one path's full metadata — or
//! record what an image holds in a manifest, and hold a later read to one.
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
//! over the destination once the walk is complete, as `format` writes every image.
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
//! An image is first read strictly, and asked what the mode asks of it but for a file's
//! content: every entry's metadata, a link's target and a file's length for a tree, the path
//! for one file. Nothing is written while it is. A deviation met there is one a lenient read
//! may get past, so without `--strict` the image is asked the same again leniently, and the
//! mode is then carried out from the start: a tar archive on the standard output holds one
//! reading of the image, and never a strict one cut off part-way. So a run reads the metadata
//! it writes out at least twice, and a file's content once.
//!
//! # What a lenient read gets past
//!
//! A file's content is met where it is read, which is while it is written out. Without
//! `--strict` it is read leniently whatever the metadata was: data that fails its checksum is
//! written as the image holds it, zeros stand for content the image cannot give at all, and
//! the files after it are written too. Each deviation the read went on past is named on the
//! standard error, and each entry it touched, and the run ends with a status of its own
//! ([`Outcome::Deviated`]), so output that departs from a strict read of the image never
//! passes for one that does not. `--strict` refuses at the first instead.
//!
//! A deleted file is read from clusters nothing holds for it, so `--deleted` ends the same way,
//! strict or not, where what it read is short of the file or may be another's. A file no path
//! reaches is read from blocks nothing checks, on a filesystem that was damaged, so
//! `--unreached` does too wherever it reads one's content.
//!
//! # Memory
//!
//! Nothing here holds a whole file, or a whole tree. `--cat` streams one file's bytes to the
//! standard output, `--to-tar` streams each member's bytes into the archive, and `--list`
//! writes each name as the walk reaches it, so pulling a multi-gigabyte file out of an image
//! costs a working set rather than the file's size, and listing a tree costs its walk.
//! `--manifest` writes each line as the walk reaches its entry, but for up to 32 MiB of them held
//! back while the image is digested on another thread, and `--check-manifest` reads the recorded
//! one beside it, so a manifest is held whole by neither. A check keeps a digest of each
//! line the two do not yet share, and a bounded amount of their text.
//!
//! What a file's *declared* size costs is a separate question, and the one an image gets to
//! choose. A read of a file writes its declared length, holes reading back as zeros, and
//! nothing structural bounds that length — a sparse file is legitimately larger than the
//! filesystem holding it. So this command caps it whether or not it was asked to: at
//! `--max-file-bytes` where that is given, and at [`SPARSE_HEADROOM`] times the length of the
//! filesystem otherwise. What the files declare between them is held the same way, at
//! `--max-total-bytes` or the same multiple of the filesystem, since many files each within
//! the first cap write their sum. The values of extended attributes count in that sum, since
//! an image may store one value for any number of nodes. A JSON listing writes each node's
//! attributes whole, names and values, under every name the node has, and what those take in
//! the document is the whole of its sum. A manifest reads each file and writes a line for each
//! name, and what the two come to is the whole of its own, but for the bad ranges a file's
//! line lists, which only reading the file finds. A body file holding MD5s reads each
//! file once, and what those files declare is the whole of its own. The sum is taken before
//! anything is written, so a run past it writes nothing. The library defaults to no cap, which is right for a caller
//! that knows what it opened; this tool is most often pointed at an image someone else
//! produced.

mod apfs;
mod btrfs;
mod deleted;
mod dos;
mod ext;
mod lost_names;
mod unreached;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ferrosys::ArchiveSink;
#[cfg(any(target_os = "linux", target_os = "android"))]
use ferrosys::DirectorySink;
use ferrosys::ext::SuperblockCopy;
use ferrosys::{
    Attributes, ClockDoubt, ContentRead, Direction, DoubtfulTime, Family, FidelityReport, FsReader,
    FsTree, Limits, Manifest, NodeKind, OpenOptions, PassedDeviations, Property, ReadPolicy,
    Synthesis, Timestamp, Xattr,
};
use ferrosys::{Digest, DigestAlgorithm};

use ferrosys::Acl;

use crate::args::{Asked, ExtractArgs, ExtractMode, InodeId, Listing, ManifestRequest, Stream};
use crate::bad_ranges::{self, BadList};
use crate::dest::{Destination, Reads, Watched};
use crate::json::Object;
use crate::manifest::Recorded;
use crate::paths::{self, Answer, PathList};
use crate::region::Span;
use crate::{Error, Outcome, emit, render};

/// One name as this tool reports it, in the vocabulary every family answers.
///
/// The `Option` fields are the whole reason this type exists rather than one family's entry
/// being rendered directly: they are the questions a family may have no answer to, and `None`
/// means the format has no such notion — not that the value is zero.
pub struct Described {
    /// Absolute path from the filesystem root, as the walk reached it. Empty for an inode
    /// reached by its number, which says nothing of its names.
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
    /// The subvolume `number` is one of, for a family that numbers its nodes in each apart.
    pub subvolume: Option<u64>,
    /// How many names reach the node, for a family that counts them.
    pub links: Option<u32>,
    /// A symbolic link's target, for a link.
    pub target: Option<Vec<u8>>,
    /// The blocks the node occupies, for a family that records the count.
    pub blocks: Option<u64>,
    /// The BSD flags the node records, for a Darwin filesystem's node with any set.
    pub flags: Option<u32>,
    /// What is said of a deleted entry beyond what is said of a live one, for an entry
    /// `--deleted` reached.
    pub gone: Option<deleted::Gone>,
    /// What is said of a name in the root of the tree `--unreached` reads, for one there.
    pub unreached: Option<unreached::Top>,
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

/// What bounds a run, and whether each bound was named on the command line.
struct Caps {
    /// The largest file or attribute a read hands out.
    file: u64,
    /// The most the run writes as file content and attribute values.
    total: u64,
    /// Whether `--max-file-bytes` named the first.
    file_named: bool,
    /// Whether `--max-total-bytes` named the second.
    total_named: bool,
}

impl Caps {
    /// Say where the bound that stopped the run came from and what raises it, where `error`
    /// is a bound's doing and the bound was this tool's rather than one the invocation named.
    ///
    /// The message the library raises names the bound, and this names the way past it, which
    /// is what keeps a default from being a refusal with no way forward. A bound is met
    /// wherever a length is, before anything is written or while a file is, so every way out
    /// of a run passes through here. Another bound has no setting, and its own message is the
    /// whole answer.
    fn explain(&self, error: Error) -> Error {
        if !self.file_named && stopped_by(&error, ferrosys::Bound::FileBytes) {
            noteln!(
                "{}: no --max-file-bytes was given, so this run refused any file or attribute \
                 larger than {} bytes — {SPARSE_HEADROOM} times the length of the filesystem \
                 being read",
                crate::args::TOOL,
                self.file
            );
            noteln!(
                "{}: a file may legitimately be that sparse, and an attribute that large — \
                 name a larger --max-file-bytes to read one",
                crate::args::TOOL
            );
        }
        if !self.total_named && stopped_by(&error, ferrosys::Bound::TotalBytes) {
            noteln!(
                "{}: no --max-total-bytes was given, so this run writes at most {} bytes of \
                 content and attributes — {SPARSE_HEADROOM} times the length of the \
                 filesystem being read; name a larger --max-total-bytes to extract more",
                crate::args::TOOL,
                self.total
            );
        }
        error
    }

    /// Refuse a run that would write `declared` bytes of content and attributes, where that is
    /// past the budget.
    fn hold(&self, declared: u64) -> Result<(), Error> {
        self.held(declared, false)
    }

    /// Refuse a run whose entries reached so far would write `declared` bytes of content and
    /// attributes, where that is past the budget: the run declares at least that.
    fn hold_reached(&self, declared: u64) -> Result<(), Error> {
        self.held(declared, true)
    }

    /// Refuse `declared` bytes past the budget, which the entries declare at least of where
    /// `floor` says.
    fn held(&self, declared: u64, floor: bool) -> Result<(), Error> {
        if declared > self.total {
            return Err(Error::PastBudget {
                declared,
                floor,
                budget: self.total,
                named: self.total_named,
            });
        }
        Ok(())
    }
}

/// The filesystem's share of `image`, the region `span` names in it: from its offset to where
/// the image ends rather than the length its metadata gives, which for a block device is zero,
/// and within the span's length where it has one.
fn filesystem_len(image: &Path, span: Span) -> Result<u64, Error> {
    let mut file = File::open(image).map_err(|e| Error::io(image, e))?;
    let len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| Error::io(image, e))?
        .saturating_sub(span.offset);
    Ok(span.length.map_or(len, |length| length.min(len)))
}

/// Read the filesystem the arguments name.
pub fn run(mut args: ExtractArgs) -> Result<Outcome, Error> {
    if let ExtractMode::Manifest(request) = args.mode {
        args.mode = ExtractMode::Manifest(request.settled());
    }
    let image = crate::render::path(&args.image);
    // The manifest `--check-manifest` names is read before anything else, so one that does not
    // read is a run that never starts. The one `--manifest` names is refused here where it is the
    // image, which writing it would destroy, and where a file is at it and `--force` does not
    // say to replace one. The image is asked of first, since `--force` answers the other alone.
    // So is the list `--bad-ranges` names, whose every line has to be a range.
    let bad = match &args.bad_ranges {
        Some(path) => Some(BadList::read(path)?),
        None => None,
    };
    // And the one `--paths-from` names, whose every line has to be a path. It is read once, since
    // it may be the standard input.
    let paths = match &args.paths_from {
        Some(from) => Some(PathList::read(from)?),
        None => None,
    };
    let recorded = match &args.mode {
        ExtractMode::Manifest(ManifestRequest::Check(path)) => {
            Some(crate::manifest::recorded(path)?.any_version())
        }
        ExtractMode::Manifest(ManifestRequest::Write(Stream::File(path))) => {
            files_read(&args)?
                .refuse(path)
                .map_err(crate::manifest::refused)?;
            Destination::recordable(path, args.force)?;
            None
        }
        _ => None,
    };
    // Where the filesystem is: the bytes named, or the partition named, found in the image's
    // table.
    let span = {
        let file = File::open(&args.image).map_err(|e| Error::io(&args.image, e))?;
        crate::region::resolve(&file, &args.image, args.region, args.block_size)?
    };
    // What the defaults below are scaled by.
    let len = filesystem_len(&args.image, span)?;
    // The defaults are derived rather than absent. The library's own default is no cap, which
    // is right for a caller that knows what it opened; this tool is most often pointed at an
    // image someone else produced, so it starts from what the image could plausibly hold.
    let caps = Caps {
        file: args
            .max_file_bytes
            .unwrap_or(len.saturating_mul(SPARSE_HEADROOM)),
        total: args
            .max_total_bytes
            .unwrap_or(len.saturating_mul(SPARSE_HEADROOM)),
        file_named: args.max_file_bytes.is_some(),
        total_named: args.max_total_bytes.is_some(),
    };
    let limits = Limits::new().max_file_bytes(caps.file);
    // The volumes a read passes over are named once, though a later open passes over the same
    // ones the first did.
    let said = std::cell::Cell::new(false);
    // Opening goes through the root, so every mode below reaches whichever family the image
    // turns out to hold rather than one this command chose in advance.
    let open = |policy| {
        let file = File::open(&args.image).map_err(|e| Error::io(&args.image, e))?;
        let mut options = OpenOptions::new()
            .base(span.offset)
            .policy(policy)
            .limits(limits)
            .threads(args.threads);
        options.len = span.length;
        if let Some(bad) = &bad {
            options.bad_ranges = bad.ranges.clone();
        }
        crate::apfs::open_choosing(
            file,
            &image,
            span,
            &options,
            &args.choice,
            &said,
            args.family,
        )
    };
    // The image opened under `policy`, and asked what the mode will ask of it before anything
    // is written.
    let asked = |policy| -> Result<FsReader<File>, Error> {
        let mut reader = open(policy)?;
        probe(&mut reader, &args, paths.as_ref(), &caps, policy)?;
        Ok(reader)
    };
    // The strict read is tried first whatever was asked for, and this is the one command
    // where that matters most: extraction writes the image's contents somewhere, so a
    // filesystem carrying a feature this reader does not follow yields output that looks
    // complete and is not. `--strict` makes the refusal the answer. Without it the read falls
    // back to a lenient one, which is what lets a damaged or unfamiliar image be recovered at
    // all, while falling back is still a choice.
    let (reader, lenient) = match asked(ReadPolicy::Strict) {
        Ok(reader) if args.strict || !reads_content(&args.mode) => (reader, false),
        // Everything but the files' content reads strictly. The content is read next, and for
        // the first time, so it is read by a reader that goes on past what is wrong with it.
        Ok(_) => (open(ReadPolicy::Lenient)?, false),
        Err(refused) if args.strict || !refused.is_a_refusal() => {
            return Err(caps.explain(refused));
        }
        Err(refused) => match asked(ReadPolicy::Lenient) {
            Ok(reader) => {
                noteln!(
                    "{}: reading {} leniently: {}",
                    crate::args::TOOL,
                    render::path(&args.image),
                    refused.reason()
                );
                noteln!(
                    "{}: what it holds is interpreted best-effort; --strict refuses instead",
                    crate::args::TOOL
                );
                (reader, true)
            }
            // A bound is the run's, and the same under either policy: the way past it is the
            // option that raises it.
            Err(stopped) if is_a_bound(&stopped) => return Err(caps.explain(stopped)),
            // A lenient read stops at what neither policy reads past, and at what the image's
            // first fault leads to: a path through a directory it could not list, a volume it
            // could not find. The strict read met that fault, so its refusal is the answer and
            // the image is the same verdict with `--strict` and without it.
            Err(stopped) => {
                if stopped.reason() != refused.reason() {
                    noteln!(
                        "{}: a lenient read of {} stops as well: {}",
                        crate::args::TOOL,
                        render::path(&args.image),
                        stopped.reason()
                    );
                }
                return Err(refused);
            }
        },
    };

    // A run by a copy of the superblock says so, and its status does, strict or not: the copy
    // was named by whoever ran it, and what it gives is for them to hold to the volume.
    let copy = match &reader {
        FsReader::Ext(reader) => reader.superblock_copy(),
        _ => None,
    };
    if let Some(copy) = copy {
        noteln!(
            "{}: {image}: read by the superblock copy at byte {}, in block group {}, and not by \
             the filesystem's first superblock",
            crate::args::TOOL,
            copy.offset,
            copy.group
        );
    }
    let run = Run {
        budget: caps.total,
        how: How { lenient, copy },
        recorded,
        span,
        bad,
        paths,
    };
    let ended = match reader {
        FsReader::Fat(mut reader) if args.deleted => recover(&mut reader, args, run),
        FsReader::ExFat(mut reader) if args.deleted => recover(&mut reader, args, run),
        FsReader::Ext(mut reader) if args.unreached => {
            let tree = unreached::view(&mut reader)?;
            unreached(tree, unreached::Family, args, run)
        }
        FsReader::Btrfs(mut reader) if args.unreached => {
            let tree = reader.unreached().map_err(crate::from_btrfs_read)?;
            unreached(tree, unreached::Named(btrfs::Family), args, run)
        }
        FsReader::Apfs(mut reader) if args.unreached => {
            let tree = reader.unreached().map_err(crate::from_apfs_read)?;
            unreached(tree, unreached::Named(apfs::Family), args, run)
        }
        FsReader::Ext(reader) => dispatch(reader, ext::Family, args, run),
        FsReader::Fat(reader) => dispatch(reader, dos::Family, args, run),
        FsReader::ExFat(reader) => dispatch(reader, dos::Family, args, run),
        FsReader::Btrfs(reader) => dispatch(reader, btrfs::Family, args, run),
        FsReader::Apfs(reader) => dispatch(reader, apfs::Family, args, run),
        // A family the library compiled in and this command cannot read back. The binary
        // compiles in every family the library has, so nothing in this workspace reaches it.
        _ => Err(Error::UnsupportedFamily),
    };
    match ended {
        Ok(_) if copy.is_some() => Ok(Outcome::Deviated),
        ended => ended.map_err(|error| caps.explain(error)),
    }
}

/// Carry out the mode over what was deleted from `reader`'s volume, and say what of it is not
/// what its entries record.
///
/// A mode that reads the files' content reads what their clusters hold now. Where that is not a
/// file whole, or may be another's, the run ends as [`Outcome::Deviated`], strict or not: the
/// volume is sound and what was recovered from it is not to be taken as it stands.
fn recover<R>(reader: &mut R, args: ExtractArgs, run: Run) -> Result<Outcome, Error>
where
    R: deleted::Recovers<Node: Copy>,
{
    let mut view = deleted::Recovered::new(reader)?;
    // Before anything is said of the entries, so what is said is of those chosen.
    if let Some(paths) = &run.paths {
        deleted::Family.choose(&mut view, paths)?;
    }
    if writes_tree(&args.mode) {
        view.note_written();
    }
    view.note_unlisted();
    let partial = reads_content(&args.mode) && view.note_partial();
    let outcome = dispatch(view, deleted::Family, args, run)?;
    Ok(if partial { Outcome::Deviated } else { outcome })
}

/// Carry out the mode over `tree`, what no path reaches in a filesystem, as `family` describes
/// it, and say what of the filesystem's inodes is not in it.
///
/// On a format that keeps no checksum of a file's content, a mode that reads the files' content
/// ends as [`Outcome::Deviated`] where there is any, strict or not: nothing holds the content
/// to what it was, and what lost the files their names may have been written over it too.
fn unreached<T, D>(mut tree: T, family: D, args: ExtractArgs, run: Run) -> Result<Outcome, Error>
where
    T: FsTree + unreached::Counted,
    D: Describe<T>,
{
    let given = match &run.paths {
        Some(paths) => {
            let answers = family.choose(&mut tree, paths)?;
            answers.iter().any(Answer::is_held)
        }
        None => true,
    };
    let unchecked = unreached::note(&tree, given && reads_content(&args.mode));
    let outcome = dispatch(tree, family, args, run)?;
    Ok(if unchecked {
        Outcome::Deviated
    } else {
        outcome
    })
}

/// Whether `mode` reads a file's content, which a probe of the metadata leaves unread.
fn reads_content(mode: &ExtractMode) -> bool {
    writes_tree(mode)
        || matches!(
            mode,
            ExtractMode::Cat(_)
                | ExtractMode::List {
                    form: Listing::Bodyfile { md5: true },
                    ..
                }
        )
}

/// Whether `mode` writes the tree out or records it as one written out, a node to a path.
fn writes_tree(mode: &ExtractMode) -> bool {
    matches!(
        mode,
        ExtractMode::ToTar(_) | ExtractMode::ToDir { .. } | ExtractMode::Manifest(_)
    )
}

/// `--deleted` asked of a family whose deleted entries this tool does not read: every one but
/// FAT and exFAT, whose directory entry is a file's whole record and is what a deletion marks.
fn not_deleted(reader: &FsReader<File>) -> Error {
    let (family, reason) = match reader {
        FsReader::Ext(_) => (
            "ext",
            "an ext directory entry names an inode, which holds the file's record; deleted \
             entries are read on FAT and exFAT, whose directory entry is the record itself",
        ),
        FsReader::Btrfs(_) => (
            "btrfs",
            "a btrfs records a file in its trees, which are copied on write; deleted entries are \
             read on FAT and exFAT, whose directory entry is a file's whole record",
        ),
        FsReader::Apfs(_) => (
            "apfs",
            "an APFS volume records a file in its object trees, which are copied on write; \
             deleted entries are read on FAT and exFAT, whose directory entry is a file's whole \
             record",
        ),
        _ => (
            "this",
            "deleted entries are read on FAT and exFAT, whose directory entry is a file's whole \
             record",
        ),
    };
    Error::NotForFamily {
        option: "--deleted",
        family,
        reason,
    }
}

/// `--unreached` asked of a family whose files are not found apart from their names: FAT and
/// exFAT, whose directory entry is a file's whole record.
fn not_unreached(reader: &FsReader<File>) -> Error {
    let (family, reason) = match reader {
        FsReader::Fat(_) => (
            "fat",
            "a FAT directory entry is a file's whole record, so one that is lost leaves clusters \
             and nothing that says whose; --deleted reads the entries a deletion marked",
        ),
        FsReader::ExFat(_) => (
            "exfat",
            "an exFAT directory entry is a file's whole record, so one that is lost leaves \
             clusters and nothing that says whose; --deleted reads the entries a deletion marked",
        ),
        _ => (
            "this",
            "files are found apart from their names where each has an inode of its own, as on \
             ext, btrfs and APFS",
        ),
    };
    Error::NotForFamily {
        option: "--unreached",
        family,
        reason,
    }
}

/// How the image is read, as a report of what was read states it.
#[derive(Clone, Copy)]
struct How {
    /// Whether a strict read of the image was refused before this one began.
    lenient: bool,
    /// The copy of its superblock an ext filesystem was opened by, where `--superblock` named
    /// one.
    copy: Option<SuperblockCopy>,
}

/// What a run carries out its mode under, beside the arguments.
struct Run {
    /// The most the run writes as file content and attribute values, or reads as content.
    budget: u64,
    how: How,
    /// The manifest `--check-manifest` names, opened before the image was.
    recorded: Option<Recorded>,
    /// Where the filesystem is in the image.
    span: Span,
    /// The list `--bad-ranges` names, where one was given.
    bad: Option<BadList>,
    /// The list `--paths-from` names, where one was given.
    paths: Option<PathList>,
}

/// The files a run reads, which none of its destinations may be: the image, and the lists
/// `--bad-ranges` and `--paths-from` name.
fn files_read(args: &ExtractArgs) -> Result<Reads, Error> {
    let mut reads = Reads::file(&args.image)?;
    let paths = match &args.paths_from {
        Some(Stream::File(list)) => Some(list),
        Some(Stream::Std) | None => None,
    };
    for list in args.bad_ranges.iter().chain(paths) {
        reads = reads.and(Reads::file(list)?);
    }
    Ok(reads)
}

/// Ask of `reader` what `mode` will ask of it, but for a file's content, and write nothing:
/// every entry of a tree a mode writes or lists, one path's description, or the file a path
/// names. What the run would write is held to the budget `caps` names, and a file in an inode
/// that is not in use is refused under a strict `policy`.
fn probe(
    reader: &mut FsReader<File>,
    args: &ExtractArgs,
    paths: Option<&PathList>,
    caps: &Caps,
    policy: ReadPolicy,
) -> Result<(), Error> {
    if args.deleted {
        return match reader {
            FsReader::Fat(reader) => {
                let mut view = deleted::Recovered::new(reader)?;
                probe_with(&mut view, &deleted::Family, args, paths, caps, policy)
            }
            FsReader::ExFat(reader) => {
                let mut view = deleted::Recovered::new(reader)?;
                probe_with(&mut view, &deleted::Family, args, paths, caps, policy)
            }
            other => Err(not_deleted(other)),
        };
    }
    if args.unreached {
        return match reader {
            FsReader::Ext(reader) => {
                let mut tree = unreached::view(reader)?;
                probe_with(&mut tree, &unreached::Family, args, paths, caps, policy)
            }
            FsReader::Btrfs(reader) => {
                let mut tree = reader.unreached().map_err(crate::from_btrfs_read)?;
                let family = unreached::Named(btrfs::Family);
                probe_with(&mut tree, &family, args, paths, caps, policy)
            }
            FsReader::Apfs(reader) => {
                let mut tree = reader.unreached().map_err(crate::from_apfs_read)?;
                let family = unreached::Named(apfs::Family);
                probe_with(&mut tree, &family, args, paths, caps, policy)
            }
            other => Err(not_unreached(other)),
        };
    }
    match reader {
        FsReader::Ext(reader) => probe_with(reader, &ext::Family, args, paths, caps, policy),
        FsReader::Fat(reader) => probe_with(reader, &dos::Family, args, paths, caps, policy),
        FsReader::ExFat(reader) => probe_with(reader, &dos::Family, args, paths, caps, policy),
        FsReader::Btrfs(reader) => probe_with(reader, &btrfs::Family, args, paths, caps, policy),
        FsReader::Apfs(reader) => probe_with(reader, &apfs::Family, args, paths, caps, policy),
        _ => Err(Error::UnsupportedFamily),
    }
}

/// [`probe`], for one family's reader.
fn probe_with<R: FsTree, D: Describe<R>>(
    reader: &mut R,
    family: &D,
    args: &ExtractArgs,
    paths: Option<&PathList>,
    caps: &Caps,
    policy: ReadPolicy,
) -> Result<(), Error> {
    if let Some(paths) = paths {
        // A path that cannot be looked for is a place a strict read stops at.
        let answers = family.choose(reader, paths)?;
        let unread = answers.into_iter().find_map(Answer::into_unread);
        if let Some(error) = unread.filter(|_| policy == ReadPolicy::Strict) {
            return Err(error.into());
        }
    }
    let synthesis = &args.synthesis;
    match &args.mode {
        ExtractMode::ToTar(_) => {
            let mut nowhere = io::sink();
            let to: &mut dyn Write = &mut nowhere;
            let sink = ArchiveSink::new(to).synthesis(*synthesis);
            caps.hold(sink.survey(reader)?.declared_bytes())
        }
        ExtractMode::ToDir { .. } => {
            caps.hold(ferrosys::survey(reader, synthesis)?.declared_bytes())
        }
        // A manifest reads every file it records, and writes a line under every name.
        ExtractMode::Manifest(_) => {
            let mut nowhere = io::sink();
            let to: &mut dyn Write = &mut nowhere;
            let manifest = Manifest::new(to).digests(args.digests.iter().copied());
            caps.hold(manifest.declared_bytes(reader, synthesis)?)
        }
        // The listing itself, with nothing made of it. A body file holding MD5s reads each file
        // once, however many names it has, and each one's length is held to the cap on a file
        // and their sum to the budget. Any other reads no file. A JSON one writes every attribute, its name and its value and
        // what frames the two, under every name of the node that has it, and that is what is
        // held: counted as the listing writes it, and refused where it passes the budget.
        ExtractMode::List { form, inode } => {
            let json = *form == Listing::Json;
            let mut written = 0u64;
            let mut fields = String::new();
            let mut sums = (*form == Listing::Bodyfile { md5: true }).then(Sums::default);
            each_name(
                family,
                reader,
                synthesis,
                json,
                *inode,
                &mut |reader, node, entry| {
                    if let Some(sums) = &mut sums
                        && let Some((_, NodeKind::File { size })) = node
                        && sums.known(&entry).is_none()
                    {
                        reader.check_file_size(&entry.path, size)?;
                        sums.keep(&entry, String::new());
                        written = written.saturating_add(size);
                        return caps.hold_reached(written);
                    }
                    if entry.attrs.xattrs.is_empty() {
                        return Ok(());
                    }
                    fields.clear();
                    let mut o = Object::new(&mut fields);
                    xattr_fields(&mut o, &entry.attrs.xattrs);
                    o.end();
                    // The field as an object of its own. The listing writes it after the entry's
                    // other fields, with a comma before it where these are two braces.
                    let field = fields.len().saturating_sub(1) as u64;
                    written = written.saturating_add(field);
                    caps.hold_reached(written)
                },
            )
        }
        // The description itself, which is written only once it is whole.
        ExtractMode::Stat { target, .. } => {
            described_at(family, reader, target, synthesis).map(|_| ())
        }
        // Every record the search rests on, and none of the blocks it reads: it meets nothing in
        // those that a strict read refuses.
        ExtractMode::LostNames { .. } => family.lost_names(reader).map(|_| ()),
        ExtractMode::Cat(target) => match file_at(family, reader, target)?.free {
            Some(inode) if policy == ReadPolicy::Strict => Err(Error::InodeNotInUse(inode)),
            _ => Ok(()),
        },
    }
}

/// What `--stat` and `--stat-inode` report of the node they were asked for.
struct Report {
    /// Everything the node's record says, or none for a free inode that holds no record.
    entry: Option<Described>,
    /// The number and what the filesystem says of its use, for a node asked for by number in a
    /// family whose inodes are in use or free.
    inode: Option<(InodeId, Standing)>,
    /// What the record of a free inode names and the image does not give.
    not_read: Vec<NotRead>,
}

/// One thing the record of a free inode names, which the image does not give.
pub struct NotRead {
    /// What it is, as [`node_fields`] names the field that would hold it.
    pub field: &'static str,
    /// Why it does not read.
    pub reason: String,
}

/// Everything reported about the one node `target` names.
fn described_at<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    target: &Asked,
    synthesis: &Synthesis,
) -> Result<Report, Error> {
    Ok(match target {
        Asked::Path(path) => Report {
            entry: Some(family.one(reader, path, synthesis)?),
            inode: None,
            not_read: Vec::new(),
        },
        Asked::Inode(inode) => {
            let found = family.numbered(reader, *inode, "--stat-inode")?;
            let (entry, not_read) = match &found.node {
                None => (None, Vec::new()),
                Some(node) if found.is_free() => {
                    let (entry, not_read) = family.describe_free(reader, node)?;
                    (Some(entry), not_read)
                }
                Some(node) => (Some(family.describe(reader, Vec::new(), node)?), Vec::new()),
            };
            Report {
                entry,
                inode: found.standing.map(|standing| (*inode, standing)),
                not_read,
            }
        }
    })
}

/// Hand `visit` every name in the tree as [`Describe::each`] does, or each name that leads to
/// `inode` where one is given, which the filesystem is held to having first.
fn each_name<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    synthesis: &Synthesis,
    xattrs: bool,
    inode: Option<InodeId>,
    visit: &mut Visit<'_, R>,
) -> Result<(), Error> {
    let Some(inode) = inode else {
        return family.each(reader, synthesis, xattrs, visit);
    };
    let wanted = family.numbered(reader, inode, "--list-inode")?;
    // The root, which a walk begins at and no entry names, is what `/` leads to.
    if let (Some(node), Some(kind)) = (&wanted.node, wanted.kind)
        && family.is_root(reader, node)?
    {
        let entry = family.describe(reader, b"/".to_vec(), node)?;
        visit(reader, Some((node, kind)), entry)?;
    }
    let wanted = (Some(wanted.number), wanted.subvolume);
    family.each(reader, synthesis, xattrs, &mut |reader, node, entry| {
        if (entry.number, entry.subvolume) == wanted {
            visit(reader, node, entry)
        } else {
            Ok(())
        }
    })
}

/// The regular file `--cat` or `--cat-inode` names.
struct FoundFile<N> {
    node: N,
    /// Its length, held to the cap on one.
    size: u64,
    /// The inode it was asked for by, where the filesystem marks that free.
    free: Option<InodeId>,
}

/// The regular file `target` names, and its length, held to the cap on one.
///
/// A path is followed through a link in its last component as in any other: a path naming a
/// link and asked for its contents means the contents of what it names, which is what every
/// reader of a path does.
fn file_at<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    target: &Asked,
) -> Result<FoundFile<R::Node>, Error> {
    let (node, kind, free) = match target {
        Asked::Path(path) => {
            let found = reader.find(path)?;
            (found.node, Some(found.kind), None)
        }
        Asked::Inode(inode) => {
            let found = family.numbered(reader, *inode, "--cat-inode")?;
            let free = found.is_free().then_some(*inode);
            let Some(node) = found.node else {
                return Err(Error::InodeNotInUse(*inode));
            };
            (node, found.kind, free)
        }
    };
    let Some(NodeKind::File { size }) = kind else {
        return Err(Error::NotAFile(target.label()));
    };
    reader.check_file_size(&target.label(), size)?;
    Ok(FoundFile { node, size, free })
}

/// Whether `error` is a bound the run was held to: one a read reached, whichever bound it was,
/// or the budget the entries' declared bytes passed.
fn is_a_bound(error: &Error) -> bool {
    matches!(error, Error::PastBudget { .. })
        || matches!(
            through_the_tree(error),
            Some(ferrosys::TreeError::LimitExceeded { .. })
        )
}

/// Whether `error` is a read `bound` stopped, whichever surface it reached this command
/// through.
///
/// The ways out of an image carry the reader's verdict differently: `--cat` and `--stat`
/// name a path and get one family's own error, while a drained tree goes through the shared
/// extraction surface — as itself for `--list`, wrapped once by an archive, wrapped again by
/// a host tree. What the bound stopped is the same read in all of them.
fn stopped_by(error: &Error, bound: ferrosys::Bound) -> bool {
    matches!(
        through_the_tree(error),
        Some(ferrosys::TreeError::LimitExceeded { bound: stopped, .. }) if *stopped == bound
    )
}

/// The read's failure `error` carries, where a read through the shared surface is what stopped
/// the run.
fn through_the_tree(error: &Error) -> Option<&ferrosys::TreeError> {
    match error {
        // Every family's read a bound stopped, `--cat` and `--stat` included, reaches this
        // command through the shared classification, which says which bound it was.
        Error::Limit(source) | Error::Tree(source) => Some(source),
        Error::Archive(ferrosys::ArchiveError::Read(source)) => Some(source),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Error::Host(ferrosys::HostError::Read { source, .. }) => Some(source),
        _ => None,
    }
}

/// What one family answers that the extraction surface does not.
///
/// The modes that write a tree or one file's bytes are written once against
/// [`FsTree`](ferrosys::FsTree) and need none of this. The two that describe a node do:
/// describing one is a question each family answers out of its own structures, and it does not
/// belong on a trait whose whole point is what a *sink* calls. So it is an inherent method of
/// the same shape on each family and a small implementation of this here, which is the same
/// arrangement the library uses for a question only a concrete reader can answer.
pub trait Describe<R: FsTree> {
    /// Everything reported about one path. A path naming a symbolic link describes the link
    /// itself rather than its target, because a question about a path is a question about
    /// that path.
    fn one(&self, reader: &mut R, path: &[u8], synthesis: &Synthesis) -> Result<Described, Error>;

    /// Everything reported about `node`, a node [`numbered`](Self::numbered) found, at `path`,
    /// or at none where `path` is empty. A family that numbers no node has none to describe.
    fn describe(&self, reader: &mut R, path: Vec<u8>, node: &R::Node) -> Result<Described, Error> {
        let _ = (path, node);
        Err(numbers_no_file(reader.family(), "--stat-inode"))
    }

    /// Everything reported about `node`, whose inode is free, and what its record names that the
    /// image does not give. What such a record names is another file's by now or none's, so a
    /// fault met there is no fault of the filesystem's, and the record is reported without it.
    fn describe_free(
        &self,
        reader: &mut R,
        node: &R::Node,
    ) -> Result<(Described, Vec<NotRead>), Error> {
        Ok((self.describe(reader, Vec::new(), node)?, Vec::new()))
    }

    /// Whether `node` is the filesystem's root directory, which a listing gives no name.
    fn is_root(&self, reader: &mut R, node: &R::Node) -> Result<bool, Error> {
        let _ = (reader, node);
        Ok(false)
    }

    /// The node numbered `inode`, for `option`, which asked for it. What is read is the inode's
    /// own record, and none of what the record names. A family that numbers no node refuses the
    /// option, which is what this does unless a family answers.
    fn numbered(
        &self,
        reader: &mut R,
        inode: InodeId,
        option: &'static str,
    ) -> Result<Numbered<R::Node>, Error> {
        let _ = inode;
        Err(numbers_no_file(reader.family(), option))
    }

    /// Hold every walk of `reader` to the paths `list` holds, and say what each of them names.
    fn choose(&self, reader: &mut R, list: &PathList) -> Result<Vec<Answer>, Error> {
        let chosen = ferrosys::choose(reader, &list.paths)?;
        reader.keep_to(Some(chosen.part))?;
        Ok(chosen.paths.into_iter().map(Answer::of).collect())
    }

    /// Everything reported about the entry a walk reached at `path`: the node it leads to, and
    /// what the walk says that is.
    ///
    /// `xattrs` says whether its extended attributes are gathered. Only the JSON listing shows
    /// them, and reading a whole tree's attributes to print none of them is a read per name for
    /// nothing. A family whose format holds none has nothing to gather either way.
    fn listed(
        &self,
        reader: &mut R,
        path: Vec<u8>,
        node: (&R::Node, NodeKind),
        synthesis: &Synthesis,
        xattrs: bool,
    ) -> Result<Described, Error>;

    /// Everything [`listed`](Self::listed) reports about every name in the tree, each handed to
    /// `visit` as a walk reaches it, with the node it leads to.
    ///
    /// The walk is the one an extraction takes, so a listing shows what an extraction writes and
    /// passes over what it passes over. It yields the root first under the empty path, which is
    /// what a sink needs and what a listing does not: a listing lists names, and the root has
    /// none.
    fn each(
        &self,
        reader: &mut R,
        synthesis: &Synthesis,
        xattrs: bool,
        visit: &mut Visit<'_, R>,
    ) -> Result<(), Error> {
        reader.walk_tree::<Error, _>(|reader, entry| {
            if entry.path.is_empty() {
                return Ok(());
            }
            let node = (&entry.node, entry.kind);
            let described = self.listed(reader, entry.path, node, synthesis, xattrs)?;
            visit(reader, Some(node), described)
        })
    }

    /// The directory blocks no inode leads to, for the names in them. A family whose directories
    /// are not kept in blocks of their own refuses the option.
    fn lost_names<'r>(
        &self,
        reader: &'r mut R,
    ) -> Result<ferrosys::ext::LostNames<'r, File>, Error> {
        Err(Error::NotForFamily {
            option: "--lost-names",
            family: reader.family().as_str(),
            reason: "it looks for the directory blocks of an ext filesystem, which are whole \
                     without the directory's inode, and no other format keeps a directory's names \
                     in such blocks",
        })
    }

    /// Add to a manifest's line for `node` what is known of it beyond what the tree says:
    /// nothing, unless a family's nodes hold more than one of a live tree.
    fn record(&self, _reader: &R, _node: &R::Node, _o: &mut Object<'_>) {}

    /// Add to the end of a JSON listing what is true of it as a whole and of no one entry:
    /// nothing, unless a family's listing leaves something out.
    fn total(&self, _reader: &R, _o: &mut Object<'_>) {}
}

/// `option`, which names a node by number, asked of a family that numbers none.
fn numbers_no_file(family: Family, option: &'static str) -> Error {
    Error::NotForFamily {
        option,
        family: family.as_str(),
        reason: "the format numbers no file: a directory entry is the file's whole record",
    }
}

/// One inode, as a family finds it by its number.
pub struct Numbered<N> {
    /// The node, or none where the inode is free and its slot holds no record.
    pub node: Option<N>,
    /// What the node is, as [`Described::kind`] gives it.
    pub kind: Option<NodeKind>,
    /// Its number, as [`Described::number`] gives it.
    pub number: u64,
    /// The subvolume the number is one of, as [`Described::subvolume`] gives it.
    pub subvolume: Option<u64>,
    /// What the filesystem says of its use, in a family that keeps a record for an inode that
    /// is not in use. The trees of the others hold the inodes in use and none besides.
    pub standing: Option<Standing>,
}

impl<N> Numbered<N> {
    /// Whether the filesystem marks the inode free.
    fn is_free(&self) -> bool {
        matches!(self.standing, Some(Standing::Free { .. }))
    }
}

/// Whether an inode is in use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Standing {
    /// It is, by the filesystem's own account.
    InUse,
    /// It is free.
    Free {
        /// When the file that had it was deleted, in seconds since the epoch, where its record
        /// says.
        deleted: Option<u32>,
    },
}

/// What a listing does with each name: the reader, the node the name leads to and what an
/// extraction writes it as, and everything reported about it. A deleted file the volume does
/// not hold whole has no node, since what is left of it has no digest a listing can give.
pub type Visit<'v, R> = dyn FnMut(&mut R, Option<(&<R as FsTree>::Node, NodeKind)>, Described) -> Result<(), Error>
    + 'v;

/// The MD5 of each file a listing has read, for the files that have more than one name.
#[derive(Default)]
struct Sums(HashMap<(Option<u64>, u64), String>);

impl Sums {
    /// What tells the node `e` names from any other, where another name may lead to it.
    fn node(e: &Described) -> Option<(Option<u64>, u64)> {
        let shared = e.links.is_some_and(|links| links > 1);
        e.number
            .filter(|_| shared)
            .map(|number| (e.subvolume, number))
    }

    /// What was kept for the node `e` names, under an earlier name.
    fn known(&self, e: &Described) -> Option<&str> {
        self.0.get(&Self::node(e)?).map(String::as_str)
    }

    /// Keep `sum` for the node `e` names, where another name may lead to it.
    fn keep(&mut self, e: &Described, sum: String) {
        if let Some(node) = Self::node(e) {
            self.0.insert(node, sum);
        }
    }
}

/// The number `inode` gives a family that numbers its inodes once for the whole filesystem, and
/// a refusal of `option` where it names a subvolume.
fn in_one_numbering(
    inode: InodeId,
    option: &'static str,
    family: &'static str,
) -> Result<u64, Error> {
    if inode.subvolume.is_some() {
        return Err(Error::NotForFamily {
            option,
            family,
            reason: "SUBVOLUME:N names an inode of a btrfs, and here a number alone names one",
        });
    }
    Ok(inode.number)
}

/// How much of a stream of file bytes or archive members is gathered before it is
/// written: enough that the output is a write per stretch of it, rather than one per
/// member's header and per few kilobytes of each body.
const OUTPUT_BUFFER: usize = 1 << 20;

/// Carry out the mode the arguments asked for against one family's open reader, as `run`
/// says, and say what the read went on past.
fn dispatch<R, D>(
    mut reader: R,
    family: D,
    args: ExtractArgs,
    mut run: Run,
) -> Result<Outcome, Error>
where
    R: FsTree,
    D: Describe<R>,
{
    let image = args.image.clone();
    let lenient = run.how.lenient;
    let bad = run.bad.take();
    let answers = match &run.paths {
        Some(list) => {
            let answers = family.choose(&mut reader, list)?;
            paths::note(&answers);
            answers
        }
        None => Vec::new(),
    };
    let ended = carry_out(&mut reader, family, args, run, bad.as_ref(), &answers);
    // Said whether or not the run finished: what stopped it and what it had read past are
    // both about the image.
    let passed = reader.passed_deviations();
    note_passed(passed);
    if let Some(bad) = &bad {
        bad.note(passed);
    }
    ended?;
    let unread = answers.iter().any(Answer::is_unread);
    if !lenient && passed.is_empty() && !unread {
        return Ok(Outcome::Sound);
    }
    noteln!(
        "{}: {}: read in full past what --strict refuses, so what was written may not be what \
         the filesystem was given",
        crate::args::TOOL,
        render::path(&image)
    );
    Ok(Outcome::Deviated)
}

/// Name, on the standard error, an entry that was handed out by reading past a deviation.
///
/// What the read went past is named beside it, and what it made of it: zeros where the image
/// gives nothing, the bytes as they stand where they fail a check, and a copy that holds where
/// one copy is damaged and another is not. The line says what holds of every one of those.
fn note_damaged(path: &[u8]) {
    noteln!(
        "{}: {}: read on past what --strict refuses",
        crate::args::TOOL,
        render::printable(path)
    );
}

/// Name, on the standard error, each entry an extraction handed out by reading past a
/// deviation, and count the rest. The deviations themselves are named by where in the
/// filesystem each is, and this says which of the files written they touched.
///
/// An entry with content from a bad range is named with the parts of it that are, each of them
/// whose parts the report holds: the list is the caller's question, and this is its answer.
fn note_read_past(fidelity: &FidelityReport) {
    let bad: HashSet<&[u8]> = fidelity
        .bad_ranges()
        .iter()
        .map(|entry| entry.path.as_slice())
        .collect();
    let paths: Vec<&[u8]> = fidelity
        .read_past()
        .iter()
        .map(Vec::as_slice)
        .filter(|path| !bad.contains(path))
        .collect();
    let named = &paths[..paths.len().min(NAMED_DEVIATIONS)];
    note_each_damaged(
        named,
        paths.len() - named.len(),
        fidelity.has_more_read_past(),
    );
    bad_ranges::note_files(
        fidelity
            .bad_ranges()
            .iter()
            .map(|entry| bad_ranges::file_line(&entry.path, &entry.ranges)),
        fidelity.has_more_bad_ranges(),
    );
}

/// What `extract` says of a time by the clock's own doubt about it.
const fn doubt_note(doubt: ClockDoubt) -> &'static str {
    match doubt {
        ClockDoubt::Ambiguous => {
            "in doubt: the clock was put back and showed it twice, and it is read as the first"
        }
        ClockDoubt::Impossible => {
            "in doubt: the clock was put forward and never showed it, and it is read as though \
             the clock had not been"
        }
    }
}

/// Name, on the standard error, each entry with a time that a change of the clock `--clock-zone`
/// names leaves in doubt, with those times and why, and say so where there are `more`.
fn note_doubtful<'a>(named: impl Iterator<Item = (&'a [u8], &'a [DoubtfulTime])>, more: bool) {
    let tool = crate::args::TOOL;
    for (path, times) in named {
        for doubt in [ClockDoubt::Ambiguous, ClockDoubt::Impossible] {
            let of: Vec<Property> = times
                .iter()
                .filter(|time| time.doubt == doubt)
                .map(|time| time.property)
                .collect();
            if !of.is_empty() {
                noteln!(
                    "{tool}: {}: {} {}",
                    render::printable(path),
                    property_list(&of),
                    doubt_note(doubt)
                );
            }
        }
    }
    if more {
        noteln!("{tool}: and more entries with a time in doubt; a manifest names every one");
    }
}

/// [`note_doubtful`], of what an extraction wrote.
fn note_doubtful_times(fidelity: &FidelityReport) {
    note_doubtful(
        fidelity
            .doubtful_times()
            .iter()
            .map(|entry| (entry.path.as_slice(), entry.times.as_slice())),
        fidelity.has_more_doubtful_times(),
    );
}

/// Name each of `named` as [`note_damaged`] does, and count the `rest`, which are at least that
/// many where `at_least` says.
fn note_each_damaged(named: &[&[u8]], rest: usize, at_least: bool) {
    for path in named {
        note_damaged(path);
    }
    if rest > 0 {
        noteln!(
            "{}: and {}{rest} more entries written the same way",
            crate::args::TOOL,
            if at_least { "at least " } else { "" }
        );
    }
}

/// How many deviations, and how many entries, a run names one by one before it counts the
/// rest.
const NAMED_DEVIATIONS: usize = 16;

/// Name, on the standard error, each deviation the read went on past, and count the rest.
///
/// Each record in a bad range is named, however many there are: the list is this run's, so there
/// is nothing else to ask for the others.
fn note_passed(passed: &PassedDeviations) {
    let tool = crate::args::TOOL;
    for finding in passed.of_the_image().take(NAMED_DEVIATIONS) {
        noteln!("{tool}: read past {finding}");
    }
    let held = passed.of_the_image().count();
    let rest = held.saturating_sub(NAMED_DEVIATIONS);
    if rest > 0 {
        noteln!(
            "{tool}: and {}{rest} more; `{tool} inspect` reports every one the image holds",
            if held == PassedDeviations::MAX && passed.has_more() {
                "at least "
            } else {
                ""
            }
        );
    }
    for finding in passed.bad_records() {
        noteln!("{tool}: read past {finding}");
    }
    if passed.has_more_bad_records() {
        noteln!("{tool}: and more records read from bad ranges");
    }
}

/// What is said of an archive or a manifest: what of the tree it does not carry, what of it was
/// read past damage, and whose times are in doubt.
fn note_outcome(fidelity: &FidelityReport) {
    note!("{}", not_kept(fidelity));
    note_read_past(fidelity);
    note_doubtful_times(fidelity);
}

/// Carry out the mode, and write what it produces.
fn carry_out<R, D>(
    reader: &mut R,
    family: D,
    args: ExtractArgs,
    run: Run,
    bad: Option<&BadList>,
    answers: &[Answer],
) -> Result<(), Error>
where
    R: FsTree,
    D: Describe<R>,
{
    let Run {
        budget,
        how,
        recorded,
        span,
        bad: _,
        paths,
    } = run;
    let answers = paths.as_ref().map(|_| answers);
    match args.mode {
        ExtractMode::Cat(target) => {
            let FoundFile { node, size, free } = file_at(&family, reader, &target)?;
            let mut read = ContentRead::default();
            to_stdout(|out| {
                read = ferrosys::write_content(reader, &node, size, out)?;
                Ok(())
            })?;
            // The one file is all the run hands out, so whatever the reader went on past to
            // reach it, open it, or read it was gone past for this file.
            if !read.bad_ranges.is_empty() {
                noteln!(
                    "{}",
                    bad_ranges::file_line(&target.label(), &read.bad_ranges)
                );
            } else if !reader.passed_deviations().is_empty() {
                note_damaged(&target.label());
            }
            if let Some(inode) = free {
                noteln!("{}: {}", crate::args::TOOL, Error::InodeNotInUse(inode));
            }
            Ok(())
        }
        ExtractMode::Stat { target, json } => {
            let report = described_at(&family, reader, &target, &args.synthesis)?;
            let text = if json {
                let recorded = records_xattrs(reader.family());
                stat_json(&report, recorded, how, reader.passed_deviations())
            } else {
                stat_table(&report)
            };
            emit(text.as_bytes())
        }
        ExtractMode::List { form, inode } => {
            let mut names = 0u64;
            to_stdout(|out| {
                names = list(
                    &family,
                    reader,
                    &args.synthesis,
                    &Lines {
                        form,
                        inode,
                        answers,
                    },
                    how,
                    out,
                )?;
                Ok(())
            })?;
            if let Some(inode) = inode
                && names == 0
            {
                noteln!("{}: no name leads to inode {inode}", crate::args::TOOL);
            }
            Ok(())
        }
        ExtractMode::LostNames { json } => {
            let found = family.lost_names(reader)?;
            to_stdout(|out| lost_names::write(found, json, how, out))
        }
        ExtractMode::Manifest(ref request) => {
            let from = Recording {
                args: &args,
                span,
                how,
                budget,
                bad,
                paths: paths.as_ref().zip(answers),
            };
            record(&family, reader, &from, request, recorded)
        }
        ExtractMode::ToTar(Stream::Std) => {
            // The archive is the artifact, and it is the only thing on the standard
            // output: no summary and no count. The standard error names only what the
            // archive does not carry.
            let stdout = io::stdout();
            let fidelity = archive(
                reader,
                &mut stdout.lock(),
                STANDARD_OUTPUT,
                args.synthesis,
                budget,
            )?;
            note_outcome(&fidelity);
            Ok(())
        }
        ExtractMode::ToTar(Stream::File(ref path)) => {
            // The archive is written while the image is still being read, so an archive
            // written in place over the image would truncate what is left to read.
            let reads = files_read(&args)?;
            let mut dest = Destination::open(path, args.atomic, &reads)?;
            // A write that fails is the destination's, whichever file beside it took the bytes.
            let name = render::path(path);
            let fidelity = archive(reader, dest.file(), &name, args.synthesis, budget)?;
            dest.commit()?;
            note_outcome(&fidelity);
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

/// What a failure writing the standard output calls it.
const STANDARD_OUTPUT: &str = "standard output";

/// What a manifest of a read records beside the tree.
struct Recording<'a> {
    args: &'a ExtractArgs,
    span: Span,
    how: How,
    /// The most the run reads as content and writes as the tree's lines.
    budget: u64,
    /// The list `--bad-ranges` names, where one was given.
    bad: Option<&'a BadList>,
    /// The list `--paths-from` names, where one was given, and what each path of it names.
    paths: Option<(&'a PathList, &'a [Answer])>,
}

/// Record the tree `reader` holds in a manifest, and write it where `request` says or hold it to
/// `recorded`, the one `--check-manifest` named.
fn record<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    from: &Recording<'_>,
    request: &ManifestRequest,
    recorded: Option<Recorded>,
) -> Result<(), Error> {
    match (request, recorded) {
        (ManifestRequest::Write(Stream::Std), _) => write_manifest(
            family,
            reader,
            from,
            &mut io::stdout().lock(),
            STANDARD_OUTPUT,
        ),
        (ManifestRequest::Write(Stream::File(path)), _) => {
            // The image is refused again as the destination is opened, which is the answer that
            // holds: a manifest written over the image would destroy what it records.
            let reads = files_read(from.args)?;
            let mut dest = Destination::record(path, from.args.force, &reads)
                .map_err(crate::manifest::refused)?;
            write_manifest(family, reader, from, dest.file(), &render::path(path))?;
            dest.commit()
        }
        (ManifestRequest::Check(path), Some(mut recorded)) => {
            write_manifest(family, reader, from, &mut recorded, &render::path(path))?;
            crate::manifest::hold(recorded, path, "the image and what it holds")
        }
        (ManifestRequest::Check(_), None) => {
            unreachable!("the run opens the manifest it is held to before anything else")
        }
    }
}

/// Write the manifest of the tree `reader` holds to `out`, buffered, and flush it, naming what
/// the tree has that the image did not record and each entry the read went on past a deviation
/// for. A write `out` refuses is reported under `name`.
///
/// The lines: the arguments that asked for the read, the lists `--bad-ranges` and `--paths-from`
/// name, each path of the second that is not simply there, the bytes the filesystem is read from,
/// the tree, each file by the SHA-256 of what `--to-tar` writes of it and by the digests
/// `--digest` names, and how it was read, which is known once it has been. So a manifest names
/// a run's result whole, and what the image held is held to it without the image or its
/// contents being kept.
fn write_manifest<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    from: &Recording<'_>,
    out: &mut dyn Write,
    name: &str,
) -> Result<(), Error> {
    let args = from.args;
    let mut out = Watched::new(io::BufWriter::with_capacity(OUTPUT_BUFFER, out));
    let mut write = || -> Result<FidelityReport, Error> {
        let at_image = |e| Error::io(&args.image, e);
        let to: &mut dyn Write = &mut out;
        let mut manifest = Manifest::new(to)
            .digests(args.digests.iter().copied())
            .threads(args.threads)
            .budget(from.budget);
        crate::manifest::requested(&mut manifest, &args.arguments).map_err(at_image)?;
        // The argument is only the list's path, and what it says decides what the lines below
        // do.
        if let Some(bad) = from.bad {
            manifest
                .digest("bad_ranges", bad.bytes.as_slice())
                .map_err(at_image)?;
        }
        if let Some((list, answers)) = from.paths {
            manifest
                .digest("paths_from", list.bytes.as_slice())
                .map_err(at_image)?;
            for answer in paths::listed(answers) {
                manifest
                    .record(|o| {
                        let mut chosen = o.obj("chosen");
                        answer.fields(&mut chosen);
                        chosen.end();
                    })
                    .map_err(at_image)?;
            }
        }
        // The region `--offset` and `--length` or `--partition` name, and the whole image where
        // they name none.
        let len = filesystem_len(&args.image, from.span)?;
        let mut image = File::open(&args.image).map_err(at_image)?;
        image
            .seek(SeekFrom::Start(from.span.offset))
            .map_err(at_image)?;
        let tree = manifest
            .digest_while("image", image.take(len), |manifest| {
                manifest.tree_with(reader, &args.synthesis, |reader, node, o| {
                    family.record(reader, node, o);
                })
            })
            .map_err(at_image)?;
        let fidelity = tree?;
        manifest
            .record(|o| {
                let mut read = o.obj("read");
                how_read(&mut read, from.how, reader.passed_deviations());
                read.end();
            })
            .map_err(at_image)?;
        manifest.finish().map_err(at_image)?;
        Ok(fidelity)
    };
    let wrote = write();
    if let Some(source) = out.failed.take() {
        return Err(Error::Io {
            what: name.to_string(),
            source,
        });
    }
    let fidelity = wrote?;
    note_outcome(&fidelity);
    Ok(())
}

/// Write `reader`'s tree to `out` as an archive, buffered, and flush it. A write `out` refuses
/// is reported under `name`, as a failure of the destination and none of the image or of the
/// archive.
fn archive<R: FsTree>(
    reader: &mut R,
    out: &mut dyn Write,
    name: &str,
    synthesis: Synthesis,
    budget: u64,
) -> Result<FidelityReport, Error> {
    let mut out = Watched::new(io::BufWriter::with_capacity(OUTPUT_BUFFER, out));
    // By what it takes and not by its type, as the survey before it is, so each family's tree is
    // compiled into one archive and not into one for each kind of output.
    let to: &mut dyn Write = &mut out;
    let wrote = ArchiveSink::new(to)
        .synthesis(synthesis)
        .budget(budget)
        .write_tree(reader);
    let flushed = match &wrote {
        Ok(_) => out.flush(),
        Err(_) => Ok(()),
    };
    if let Some(source) = out.failed.take().or(flushed.err()) {
        return Err(Error::Io {
            what: name.to_string(),
            source,
        });
    }
    Ok(wrote?)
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
            what: STANDARD_OUTPUT.to_string(),
            source,
        });
    }
    wrote?;
    flushed.map_err(|source| Error::Io {
        what: STANDARD_OUTPUT.to_string(),
        source,
    })
}

/// What a listing is asked for.
struct Lines<'a> {
    form: Listing,
    /// The one inode to list the names of, where `--list-inode` names one.
    inode: Option<InodeId>,
    /// What each path of `--paths-from` came to, where it is given.
    answers: Option<&'a [Answer]>,
}

/// Write the listing to `out`, each name as the walk reaches it: a line per name for a person,
/// one JSON document for a machine, written an entry at a time, or a line per name of the body
/// file a timeline is built from. Answers how many names it listed.
///
/// A body file holding MD5s names, on the standard error, each file whose content was read by
/// going on past a deviation, and any body file names each entry with a time before 1970. Every
/// form names each entry with a time in doubt.
fn list<R: FsTree, D: Describe<R>>(
    family: &D,
    reader: &mut R,
    synthesis: &Synthesis,
    lines: &Lines<'_>,
    how: How,
    out: &mut dyn Write,
) -> Result<u64, Error> {
    let &Lines {
        form,
        inode,
        answers,
    } = lines;
    let written = |e: io::Error| Error::Io {
        what: STANDARD_OUTPUT.to_string(),
        source: e,
    };
    let json = form == Listing::Json;
    let mut document = json.then(|| crate::json::Streamed::new("entries"));
    if let Some(document) = &document {
        out.write_all(document.head().as_bytes()).map_err(written)?;
    }
    let recorded = records_xattrs(reader.family());
    let mut names = 0u64;
    let mut sums = (form == Listing::Bodyfile { md5: true }).then(Sums::default);
    let (mut damaged, mut more_damaged) = (Vec::new(), 0usize);
    let (mut from_bad, mut more_from_bad) = (Vec::new(), false);
    let (mut early, mut more_early) = (Vec::new(), 0usize);
    let (mut doubtful, mut more_doubtful) = (Vec::new(), false);
    each_name(
        family,
        reader,
        synthesis,
        json,
        inode,
        &mut |reader, node, e| {
            names += 1;
            if !e.attrs.doubtful_times.is_empty() {
                if doubtful.len() < FidelityReport::MAX_DOUBTFUL_TIMES {
                    doubtful.push((e.path.clone(), e.attrs.doubtful_times.clone()));
                } else {
                    more_doubtful = true;
                }
            }
            let mut md5 = None;
            if let Some(sums) = &mut sums
                && let Some((node, NodeKind::File { size })) = node
            {
                md5 = sums.known(&e).map(str::to_string);
                if md5.is_none() {
                    let mut digest = Digest::new(DigestAlgorithm::Md5);
                    let read = ferrosys::write_content(reader, node, size, &mut digest)?;
                    if !read.bad_ranges.is_empty() {
                        if from_bad.len() < FidelityReport::MAX_READ_PAST {
                            // The line, and not the ranges, of which a file may have many.
                            from_bad.push(bad_ranges::file_line(&e.path, &read.bad_ranges));
                        } else {
                            more_from_bad = true;
                        }
                    } else if read.read_past {
                        if damaged.len() < NAMED_DEVIATIONS {
                            damaged.push(e.path.clone());
                        } else {
                            more_damaged += 1;
                        }
                    }
                    let sum = ferrosys::hex(&digest.finish());
                    sums.keep(&e, sum.clone());
                    md5 = Some(sum);
                }
            }
            let text = match (&mut document, form) {
                (Some(document), _) => document.element(|j| list_entry(j, &e, recorded)),
                (None, Listing::Bodyfile { .. }) => {
                    let before = before_1970(&e);
                    if !before.is_empty() && early.len() < NAMED_DEVIATIONS {
                        early.push((e.path.clone(), before));
                    } else if !before.is_empty() {
                        more_early += 1;
                    }
                    body_line(&e, md5.as_deref())
                }
                (None, _) => list_row(&e),
            };
            out.write_all(text.as_bytes()).map_err(written)
        },
    )?;
    if let Some(document) = &document {
        // Last, since it is known once the walk is over.
        let tail = document.tail(|o| {
            how_read(o, how, reader.passed_deviations());
            family.total(reader, o);
            if let Some(answers) = answers {
                let mut chosen = o.arr("chosen");
                for answer in paths::listed(answers) {
                    let mut j = chosen.obj();
                    answer.fields(&mut j);
                    j.end();
                }
                chosen.end();
            }
        });
        out.write_all(tail.as_bytes()).map_err(written)?;
    }
    let damaged: Vec<&[u8]> = damaged.iter().map(Vec::as_slice).collect();
    note_each_damaged(&damaged, more_damaged, false);
    bad_ranges::note_files(from_bad.into_iter(), more_from_bad);
    note_early(&early, more_early);
    note_doubtful(
        doubtful.iter().map(|(path, times)| (&path[..], &times[..])),
        more_doubtful,
    );
    Ok(names)
}

/// Name, on the standard error, each entry of a body file with a time before 1970, given with
/// the names of those times, and count the `rest`.
///
/// The body file holds such a time as the image does, a negative number, and `mactime` leaves it
/// out of its timeline and says nothing (observed, The Sleuth Kit 4.12.1). An entry with no other
/// time is then missing from the timeline whole.
fn note_early(named: &[(Vec<u8>, Vec<&'static str>)], rest: usize) {
    let tool = crate::args::TOOL;
    for (path, times) in named {
        noteln!(
            "{tool}: {}: {} before 1970, which mactime leaves out of a timeline",
            render::printable(path),
            times.join(", ")
        );
    }
    if rest > 0 {
        noteln!("{tool}: and {rest} more entries with a time before 1970");
    }
}

/// How the filesystem was read, as each document this command emits states it: whether a
/// strict read was refused, how many deviations the read went on past, and whether it met more
/// than it counts. A filesystem read by a copy of its superblock has the copy named as well.
fn how_read(o: &mut Object<'_>, how: How, passed: &PassedDeviations) {
    if let Some(copy) = how.copy {
        let mut at = o.obj("superblock_copy");
        at.u64("offset", copy.offset);
        at.u64("group", u64::from(copy.group));
        at.end();
    }
    o.bool("lenient", how.lenient || !passed.is_empty());
    o.u64("deviations", passed.findings().len() as u64);
    o.bool("more_deviations", passed.has_more());
    for (key, met) in [
        ("bad_bytes", passed.bad_bytes()),
        ("spared_bytes", passed.spared_bytes()),
    ] {
        if !met.is_empty() {
            o.u64(key, met.bytes());
        }
    }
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
    note_read_past(&report.fidelity);
    note_doubtful_times(&report.fidelity);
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

/// One node's metadata as a person reads it: one field per line, attributes last. A free inode
/// that holds no record is its number and that it is free.
fn stat_table(report: &Report) -> String {
    let mut rows = render::Rows::summary();
    let mut line = |k: &str, v: String| rows.row(k, v);
    if let Some(e) = &report.entry {
        if !e.path.is_empty() {
            line("Path:", render::printable(&e.path));
        }
        if let Some(number) = e.number {
            line("Inode:", number.to_string());
        }
        if let Some(subvolume) = e.subvolume {
            line("Subvolume:", subvolume.to_string());
        }
    } else if let Some((inode, _)) = report.inode {
        line("Inode:", inode.to_string());
    }
    match report.inode {
        None => {}
        Some((_, Standing::InUse)) => line("In use:", "yes".to_string()),
        Some((_, Standing::Free { deleted })) => {
            line("In use:", "no".to_string());
            if let Some(deleted) = deleted {
                line("Deleted:", render::iso8601(i64::from(deleted)));
            }
        }
    }
    let Some(e) = &report.entry else {
        return rows.finish();
    };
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
    for NotRead { field, reason } in &report.not_read {
        line("Not read:", format!("{field}: {reason}"));
    }
    // Last, because it qualifies everything above it: whichever of those lines the image did
    // not record and this tool filled in from `--assume-owner` and `--assume-modes`.
    if !e.attrs.synthesized.is_empty() {
        line("Assumed:", property_list(&e.attrs.synthesized));
    }
    for DoubtfulTime {
        property, doubt, ..
    } in &e.attrs.doubtful_times
    {
        line(
            "Doubtful:",
            format!(
                "{}: {}",
                crate::parse::property_name(*property),
                doubt.as_str()
            ),
        );
    }
    rows.finish()
}

/// One node's metadata as a machine reads it, with its attributes where `recorded` says the
/// family records them.
fn stat_json(report: &Report, recorded: bool, how: How, passed: &PassedDeviations) -> String {
    crate::json::document(|o| {
        let mut j = o.obj("entry");
        match &report.entry {
            Some(e) => {
                let read = report.not_read.iter().all(|n| n.field != "xattrs");
                node_fields(&mut j, e, recorded && read);
            }
            None => {
                if let Some((inode, _)) = report.inode {
                    j.u64("inode", inode.number);
                }
            }
        }
        if let Some((_, standing)) = report.inode {
            j.bool("in_use", standing == Standing::InUse);
            if let Standing::Free {
                deleted: Some(deleted),
            } = standing
            {
                j.i64("dtime", i64::from(deleted));
            }
        }
        if !report.not_read.is_empty() {
            let mut a = j.arr("not_read");
            for NotRead { field, reason } in &report.not_read {
                let mut o = a.obj();
                o.str("field", field);
                o.str("reason", reason);
                o.end();
            }
            a.end();
        }
        j.end();
        how_read(o, how, passed);
    })
}

/// The fields a stat document gives a node: a listing's, and what a listing leaves out.
fn node_fields(j: &mut Object<'_>, e: &Described, recorded: bool) {
    entry_fields(j, e);
    if let Some(blocks) = e.blocks {
        j.u64("blocks", blocks);
    }
    if let Some(flags) = e.flags {
        j.u64("bsd_flags", u64::from(flags));
    }
    if let Some((major, minor)) = device_of(e.kind) {
        let mut d = j.obj("device");
        d.u64("major", u64::from(major));
        d.u64("minor", u64::from(minor));
        d.end();
    }
    if recorded {
        xattr_fields(j, &e.attrs.xattrs);
    }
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
    if let Some(gone) = &e.gone {
        s.push_str(&gone_note(gone, e.size));
    }
    if let Some(top) = &e.unreached {
        s.push_str(&unreached::row_note(top));
    }
    s.push('\n');
    s
}

/// What a listing row says of a deleted entry after its path: the slot it sits in, the clusters
/// it names and how many are free, whether the run is declared or presumed, the live name that
/// begins there, how much of the file's `size` bytes the volume holds, which other deleted entry
/// names those clusters, and what of the entry is known not to be what was there.
fn gone_note(gone: &deleted::Gone, size: u64) -> String {
    let mut s = format!(" (deleted: slot {}", gone.slot);
    match gone.run {
        Some(run) => {
            s.push_str(&format!(
                "; clusters {}-{}, {}, ",
                run.first,
                run.first + run.clusters - 1,
                if run.declared { "declared" } else { "presumed" },
            ));
            match run.free {
                Some(free) => s.push_str(&format!("{free} of {} free", run.clusters)),
                None => s.push_str(&format!("{} not known to be free", run.clusters)),
            }
        }
        None => s.push_str("; no clusters"),
    }
    if let Some(live) = &gone.live {
        s.push_str(&format!("; {} begins there", render::printable(live)));
    }
    if let Some(given) = gone.given.filter(|&given| given < size) {
        s.push_str(&format!("; {given} of {size} bytes held"));
    }
    if let Some(contents) = &gone.contents {
        s.push_str(&format!("; read as {}", render::printable(contents)));
    }
    if gone.cut {
        s.push_str("; may have held more");
    }
    if let Some(why) = gone.unread {
        s.push_str(&format!("; not read: {why}"));
    }
    if let Some(other) = &gone.shared {
        let other = render::printable(other);
        s.push_str(&format!("; {other} names some of these"));
    }
    if gone.first_byte_lost == Some(true) {
        s.push_str("; first byte lost");
    }
    if gone.name_end_seen == Some(false) {
        s.push_str("; name may go on");
    }
    if gone.intact == Some(false) {
        s.push_str("; set checksum fails");
    }
    s.push(')');
    s
}

/// One name as a line of the body file a timeline is built from:
/// `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`.
///
/// The hash is `md5` where one is given, and otherwise `0`, which is how the format says that
/// none was taken. A family that numbers no node has `0` for its inode. The mode is the type letter, a slash, and the mode as `ls` writes it, which
/// starts with the type letter again: the one type this tool has stands on both sides. A time
/// is whole seconds since the epoch, and `0` where the image records none: a birth time the
/// family does not keep, and a time the read filled in rather than read, which a body file has
/// no other way to say. The name is escaped as every name this tool prints is, with `|` named
/// as its byte as well, so a line holds the fields it says and a name can be read back from
/// it.
fn body_line(e: &Described, md5: Option<&str>) -> String {
    let meta = &e.attrs.meta;
    let [atime, mtime, ctime, crtime] = body_times(e).map(|(_, secs)| secs);
    let mode = render::mode(meta.mode | file_type_bits(e.kind));
    let kind = mode.chars().next().unwrap_or('?');
    let mut name = render::printable(&e.path).replace('|', "\\x7c");
    // A name that is not allocated, as a timeline marks one: what it held, then ` (deleted)`.
    if e.gone.is_some() {
        name.push_str(" (deleted)");
    }
    format!(
        "{}|{name}|{}|{kind}/{mode}|{}|{}|{}|{atime}|{mtime}|{ctime}|{crtime}\n",
        md5.unwrap_or("0"),
        e.number.unwrap_or(0),
        meta.uid,
        meta.gid,
        e.size,
    )
}

/// The four times a body file's line holds, in its order, each with the format's name for it: whole
/// seconds since the epoch, and `0` where the image records none.
fn body_times(e: &Described) -> [(&'static str, i64); 4] {
    let meta = &e.attrs.meta;
    [
        ("atime", Property::AccessTime, Some(meta.atime)),
        ("mtime", Property::ModificationTime, Some(meta.mtime)),
        ("ctime", Property::ChangeTime, Some(meta.ctime)),
        ("crtime", Property::BirthTime, meta.btime),
    ]
    .map(|(name, property, time)| {
        let recorded = time.filter(|_| !e.attrs.synthesized.contains(&property));
        (name, recorded.map_or(0, |t| t.secs))
    })
}

/// The names of `e`'s times that a body file holds as a number below zero.
fn before_1970(e: &Described) -> Vec<&'static str> {
    let early = body_times(e).into_iter().filter(|&(_, secs)| secs < 0);
    early.map(|(name, _)| name).collect()
}

/// One entry of the listing a machine reads: its attributes, empty or not, where `recorded`
/// says the family records them, and no `xattrs` field where it has no such thing.
fn list_entry(j: &mut Object<'_>, e: &Described, recorded: bool) {
    entry_fields(j, e);
    if recorded {
        xattr_fields(j, &e.attrs.xattrs);
    }
    if let Some(gone) = &e.gone {
        gone_fields(j, gone);
    }
    if let Some(top) = &e.unreached {
        unreached::fields(j, top);
    }
}

/// A deleted entry's `deleted` object: the slot it sits in, the deleted directory it was found
/// in by that directory's first cluster, the run it names, the bytes of a file the run gives, the
/// other names that lead there, and what of it is known not to be what was there. A listing and a
/// manifest carry the same one. A field a
/// family has no answer for is absent, and so is one whose answer is not known.
fn gone_fields(o: &mut Object<'_>, gone: &deleted::Gone) {
    let mut d = o.obj("deleted");
    d.u64("slot", u64::from(gone.slot));
    if let Some(first) = gone.directory {
        d.u64("deleted_directory", u64::from(first));
    }
    if let Some(run) = gone.run {
        let mut r = d.obj("run");
        r.u64("first", u64::from(run.first));
        r.u64("clusters", u64::from(run.clusters));
        r.bool("declared", run.declared);
        if let Some(free) = run.free {
            r.u64("free", u64::from(free));
        }
        if let Some(live) = &gone.live {
            r.bytes("live", live);
        }
        r.end();
    }
    if let Some(recorded) = gone.recorded {
        d.u64("recorded", recorded);
    }
    if let Some(given) = gone.given {
        d.u64("bytes", given);
    }
    if gone.partial {
        d.bool("partial", true);
    }
    if let Some(contents) = &gone.contents {
        d.bytes("read_as", contents);
    }
    if gone.cut {
        d.bool("cut", true);
    }
    if let Some(why) = gone.unread {
        d.str("unread", why.as_str());
    }
    if let Some(other) = &gone.shared {
        d.bytes("shared_with", other);
    }
    if let Some(lost) = gone.first_byte_lost {
        d.bool("first_byte_lost", lost);
    }
    if let Some(seen) = gone.name_end_seen {
        d.bool("name_end_seen", seen);
    }
    if let Some(intact) = gone.intact {
        d.bool("intact", intact);
    }
    d.end();
}

/// Whether `family` records extended attributes: what decides whether a document's entry says
/// what a node's are, empty or not, or says nothing of them.
fn records_xattrs(family: Family) -> bool {
    match family {
        Family::Fat | Family::ExFat => false,
        Family::Ext | Family::Btrfs | Family::Apfs => true,
        // A family this build of the tool does not know records what its reader says.
        _ => true,
    }
}

/// The fields a listing and a stat agree on, written once so the two documents cannot drift.
///
/// A field a family has no answer for is absent rather than null or zero: a FAT volume has no
/// inode numbers and no link counts, and reporting either would be this tool answering a
/// question the format never asked.
fn entry_fields(o: &mut Object<'_>, e: &Described) {
    if !e.path.is_empty() {
        o.bytes("path", &e.path);
    }
    if let Some(number) = e.number {
        o.u64("inode", number);
    }
    if let Some(subvolume) = e.subvolume {
        o.u64("subvolume", subvolume);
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
    if let Some(created) = e.attrs.meta.btime {
        time(o, "crtime", created);
    }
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
    // Only where a clock was named, and a time falls at a change of it.
    if !e.attrs.doubtful_times.is_empty() {
        let mut d = o.obj("doubtful_times");
        for time in &e.attrs.doubtful_times {
            d.str(
                crate::parse::property_name(time.property),
                time.doubt.as_str(),
            );
        }
        d.end();
    }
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
    kind.map_or(0, |kind| kind.mode_type())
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
            out.push_str(&document.element(|j| list_entry(j, e, true)));
        }
        out.push_str(&document.tail(|o| how_read(o, STRICT, &PassedDeviations::new())));
        out
    }

    /// The listing a person reads, of `entries`, as `--list` streams it.
    fn list_table(entries: &[Described]) -> String {
        entries.iter().map(list_row).collect()
    }

    /// What a stat reports of `entry`, asked for by its path.
    fn by_path(entry: Described) -> Report {
        Report {
            entry: Some(entry),
            inode: None,
            not_read: Vec::new(),
        }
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
            subvolume: None,
            links: None,
            target: None,
            blocks: None,
            flags: None,
            gone: None,
            unreached: None,
        }
    }

    /// A strict read by the first superblock.
    const STRICT: super::How = super::How {
        lenient: false,
        copy: None,
    };

    #[test]
    fn a_body_line_holds_the_fields_a_timeline_reads_and_nothing_the_image_did_not() {
        let mut e = described(NodeKind::File { size: 9 });
        e.path = b"/dir/a|b\nc\xffd".to_vec();
        e.number = Some(12);
        let meta = &mut e.attrs.meta;
        meta.mode = 0o4755;
        meta.uid = 1000;
        meta.gid = 100;
        meta.atime = Timestamp::from_secs(1_700_000_001);
        meta.mtime = Timestamp::from_secs(1_700_000_002);
        meta.ctime = Timestamp::from_secs(1_700_000_003);
        meta.btime = Some(Timestamp::from_secs(-86_400));
        // The name's separator, its newline and its byte that is not text are each one escape,
        // so the line is eleven fields and the name can be read back out of it.
        assert_eq!(
            body_line(&e, None),
            "0|/dir/a\\x7cb\\x0ac\\xffd|12|-/-rwsr-xr-x|1000|100|9|1700000001|1700000002|\
             1700000003|-86400\n"
        );
        assert_eq!(body_line(&e, None).trim_end().split('|').count(), 11);
        assert_eq!(before_1970(&e), ["crtime"]);

        // A time the read filled in, a birth time not kept, and a node the family numbers
        // not: each is the format's zero, and the times the image does hold stand.
        e.attrs.synthesized = vec![Property::ChangeTime, Property::Ownership];
        e.attrs.meta.btime = None;
        e.number = None;
        e.path = b"/f".to_vec();
        assert_eq!(
            body_line(&e, None),
            "0|/f|0|-/-rwsr-xr-x|1000|100|9|1700000001|1700000002|0|0\n"
        );
        // A time the read filled in is none the image holds, whatever it was filled with.
        e.attrs.meta.ctime = Timestamp::from_secs(-1);
        assert!(before_1970(&e).is_empty());

        // The type letter stands on both sides of the slash.
        let mut d = described(NodeKind::Directory);
        d.attrs.meta.mode = 0o755;
        assert!(body_line(&d, None).starts_with("0|/etc/hostname|0|d/drwxr-xr-x|"));
        let l = described(NodeKind::Symlink);
        assert!(body_line(&l, None).starts_with("0|/etc/hostname|0|l/lrw-r--r--|"));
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
    fn attributes_are_stated_where_the_family_records_them_and_absent_where_it_has_none() {
        // A family that records extended attributes says what a node's are, none included, in
        // a listing as in a stat. One that has no such thing says nothing of them.
        let e = described(NodeKind::File { size: 9 });
        let sound = PassedDeviations::new();
        let entry = |recorded| {
            let mut document = crate::json::Streamed::new("entries");
            document.element(|j| list_entry(j, &e, recorded))
        };
        assert!(entry(true).contains("\"xattrs\":[]"), "{}", entry(true));
        assert!(!entry(false).contains("xattrs"), "{}", entry(false));
        let e = by_path(e);
        assert!(stat_json(&e, true, STRICT, &sound).contains("\"xattrs\":[]"));
        assert!(!stat_json(&e, false, STRICT, &sound).contains("xattrs"));
        for family in [Family::Fat, Family::ExFat] {
            assert!(!records_xattrs(family));
        }
        for family in [Family::Ext, Family::Btrfs, Family::Apfs] {
            assert!(records_xattrs(family));
        }
    }

    #[test]
    fn a_nodes_bsd_flags_are_reported_where_it_records_any() {
        let mut e = by_path(described(NodeKind::Directory));
        assert!(!stat_table(&e).contains("BSD flags:"));
        let sound = PassedDeviations::new();
        assert!(!stat_json(&e, true, STRICT, &sound).contains("bsd_flags"));
        e.entry.as_mut().expect("an entry").flags = Some(0x8000);
        let table = stat_table(&e);
        assert!(
            table
                .lines()
                .any(|l| l.starts_with("BSD flags:") && l.ends_with(" 0x00008000")),
            "{table}"
        );
        assert!(stat_json(&e, true, STRICT, &sound).contains("\"bsd_flags\":32768"));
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
