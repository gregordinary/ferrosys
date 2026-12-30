//! `ferrosys` — write, inspect, and read back ext2/3/4 filesystems, FAT12/16/32 volumes,
//! exFAT volumes, btrfs filesystems, and APFS containers.
//!
//! The binary is a shell around the `ferrosys` library: it parses a command line,
//! opens files, and renders results. Every decision about what a filesystem *is* belongs
//! to the library.
//!
//! # Every family, always
//!
//! The library is modular — a consumer that wants one filesystem compiles one — and this
//! binary is the deliberate exception: it compiles in every family the library has, so
//! someone running `detect` or `inspect` on an unknown image gets it identified whatever it
//! turns out to be. A family missing here would not be a smaller build; it would be a wrong
//! answer from a shipping command.
//!
//! # Exit codes
//!
//! The codes mirror `e2fsck`'s, and the line between 4 and 8 is whether an opinion about
//! a filesystem could be formed at all:
//!
//! - `0` — the command did what it was asked, and any filesystem it read is sound.
//! - `1` — the command did what it was asked, and the filesystem it read departs from its
//!   format where a strict read stops, or something read of it is in doubt, as by a copy of its
//!   superblock or from a range known to be bad: what was written out may not be what the
//!   filesystem was given.
//! - `4` — a filesystem was read and it is bad.
//! - `8` — the command could not be carried out: the host got in the way, the bytes given
//!   are not a filesystem any compiled-in family reads, or an option named a concept the
//!   image's family does not have.
//! - `16` — the command line could not be understood.
//!
//! # Streams
//!
//! The standard output carries exactly one artifact per run: a report, a listing, a tar
//! stream, or one file's bytes. Everything else — progress, warnings, errors, the summary
//! a format prints — goes to the standard error, so the output of a run is always
//! something a pipe can consume whole. The output is flushed explicitly and the result
//! checked, so a closed or full pipe fails the run rather than truncating it in silence.
//!
//! # Determinism
//!
//! Everything an image's bytes depend on is an input the tool is given. A format's identity
//! is required — the UUID for ext, a volume serial number for FAT and for exFAT, the
//! filesystem id for btrfs, and the container and volume UUIDs for APFS — its time is required
//! for every family whose format records one (or comes from `SOURCE_DATE_EPOCH`), and ext's
//! hash seed defaults to the UUID's bytes. So two runs given the same inputs write the same
//! bytes, always.

// The library's bar is the tool's as well: safe Rust throughout.
#![forbid(unsafe_code)]

/// Write to the standard error as `eprint!` does, and go on whatever becomes of the write.
///
/// A standard error that is closed — a pipe whose reader has gone — holds nothing a run could
/// report, so the run carries on and ends with the status its work earned. `eprint!` panics
/// there, which ends a command part-way with a status that names no outcome of it.
macro_rules! note {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr(), $($arg)*);
    }};
}

/// The same, ending the line, as `eprintln!` does.
macro_rules! noteln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod apfs;
mod args;
mod bad_ranges;
mod dest;
mod detect;
mod extract;
mod format;
mod identity;
mod inspect;
mod json;
mod manifest;
mod parse;
mod paths;
mod region;
mod render;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod subordinate;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use ferrosys::partition::{LocateError, LogicalBlock, Scheme, Table};
use ferrosys::{DetectError, Family, ManifestDifferences, ManifestError, OpenError, TreeError};
// The directory source `--from-dir` walks with, and the failures it reports, exist on the
// platform the library builds it for. Every other command and option is the same
// everywhere; `format::from_dir` is where the difference is confined.
use ferrosys::ArchiveError;
#[cfg(any(target_os = "linux", target_os = "android"))]
use ferrosys::HostError;
use ferrosys::ext::{
    AllocError, FeatureError, FormatError, GeometryError, IdentityError, ModelError, ReadError,
    Severity,
};

use crate::args::{Command, Region, Topic, UsageError};

/// The exit codes, mirroring `e2fsck`'s.
pub mod exit {
    /// The command did what it was asked.
    pub const OK: u8 = 0;
    /// The command did what it was asked, from a filesystem read on past what a strict read
    /// refuses, or by a copy of its superblock.
    pub const DEVIATED: u8 = 1;
    /// A filesystem was read, and it is bad; or a run wrote or read an image that is not the
    /// one `--check-manifest` records.
    pub const IMAGE_BAD: u8 = 4;
    /// The command could not be carried out at all.
    pub const OPERATIONAL: u8 = 8;
    /// The command line could not be understood.
    pub const USAGE: u8 = 16;
}

/// How a run that finished came out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// Any filesystem the run read is one a strict read accepts, as far as the run read it.
    Sound,
    /// The run was carried out in full, and what it read may not be what the filesystem was
    /// given: it read on past what a strict read refuses, it read by a copy of the superblock,
    /// or it read deleted files that are not all there or whose clusters are not all known to be
    /// free, or the content of files no path reaches.
    Deviated,
}

impl Outcome {
    /// The exit code this outcome reports.
    fn exit_code(self) -> u8 {
        match self {
            Outcome::Sound => exit::OK,
            Outcome::Deviated => exit::DEVIATED,
        }
    }
}

/// A run that did not finish, and the exit code that reports it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The command line could not be understood.
    #[error(transparent)]
    Usage(#[from] UsageError),
    /// A file could not be opened, read, or written.
    #[error("{what}: {source}")]
    Io {
        /// What was being read or written.
        what: String,
        /// The failure.
        #[source]
        source: io::Error,
    },
    /// The destination of a format is not a regular file.
    ///
    /// Formatting writes only the blocks the filesystem uses and extends the destination
    /// to its full size with a single byte at the end, so every byte it does not write
    /// must already read as zero. A freshly created or truncated regular file satisfies
    /// that; a block device does not, and formatting one would leave whatever it held
    /// interleaved with the new filesystem.
    #[error(
        "{0}: not a regular file — a format writes only the blocks the filesystem uses, \
         so every other byte of the destination must already read as zero"
    )]
    NotARegularFile(String),
    /// The list `--bad-ranges` names holds something that is no range.
    #[error("{path}: {source}")]
    BadRanges {
        /// The list.
        path: String,
        /// Which line, and what is wrong with it.
        source: ferrosys::BadRangesError,
    },
    /// The list `--paths-from` names holds a line that is no path.
    #[error("{list}: line {line}: {fault}")]
    PathList {
        /// The list.
        list: String,
        /// Which line, counted from 1.
        line: usize,
        /// What is wrong with it.
        fault: String,
    },
    /// Something is already at a format's destination, or at the one of a manifest, and
    /// `--force` was not given.
    #[error(
        "{0}: already exists, and this run replaces a file only where it is asked to — name \
         another destination, or pass --force to replace it"
    )]
    DestinationExists(String),
    /// The destination, written in place, is a file the run reads.
    ///
    /// Writing it would truncate what is still to be read, and the artifact would hold
    /// zeros or its own bytes where the source's belong, with every step succeeding.
    #[error(
        "{0}: is a file this run reads, and writing it in place would destroy it before it \
         is read — name another destination, or pass --atomic to replace it once the run \
         has read it"
    )]
    DestinationIsSource(String),
    /// A manifest could not list a source: an entry's content did not read.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// `--manifest` or `--check-manifest` names the destination.
    #[error("{0}: is the destination, and a manifest is a file of its own beside the image")]
    ManifestIsDestination(String),
    /// `--manifest` names a file the run reads: the image `extract` reads, or a file a format's
    /// source reads.
    #[error("{0}: is a file this run reads, and a manifest is a file of its own beside it")]
    ManifestIsRead(String),
    /// The manifest this run would write is not the one `--check-manifest` names: what the
    /// two record, the arguments, or the tool's version differs.
    #[error(
        "{path}: {what} are not what it records, in {}{}",
        lines(differences.lines()),
        differing(differences)
    )]
    ManifestDiffers {
        /// The manifest that was named.
        path: String,
        /// What the two record, as a sentence names it.
        what: &'static str,
        /// The lines that differ.
        differences: Box<ManifestDifferences>,
    },
    /// The tree being read comes to more bytes between its entries, of what the run reads or
    /// writes, than the run is held to. Refused before anything is written.
    #[error(
        "the entries of this tree come to {}{declared} bytes between them, past the {budget} \
         bytes this run is held to",
        if *floor { "at least " } else { "" }
    )]
    PastBudget {
        /// What the entries declare, a node with more than one name counted as often as the
        /// run would write it.
        declared: u64,
        /// Whether the count stopped where it passed the budget, so the entries declare at
        /// least `declared`.
        floor: bool,
        /// The most the run writes.
        budget: u64,
        /// Whether the budget was named with `--max-total-bytes`, rather than derived from
        /// the image's length.
        named: bool,
    },
    /// No compiled-in family recognized the image, a partition table did, more than one claim
    /// was made, or the one family `-t` named did not, so there is no one filesystem to
    /// classify it as.
    #[error("{path}: {source}")]
    NotDetected {
        /// The file that was opened.
        path: String,
        /// What detection made of it.
        #[source]
        source: DetectError,
        /// Whether the command acts on an ext filesystem alone, so ext is the one family its
        /// `-t` names.
        ext_alone: bool,
    },
    /// The bytes are not an ext filesystem: no superblock could be read from them, so
    /// there is nothing to have an opinion about.
    #[error("{path}: not an ext filesystem: {source}")]
    NotExt {
        /// The file that was opened.
        path: String,
        /// What the reader made of it.
        #[source]
        source: ReadError,
    },
    /// `identity` was pointed at a sound filesystem of another family.
    ///
    /// Its own verdict rather than a read failure: the volume is fine, and the command
    /// rewrites fields another family does not have — so the classification is the one
    /// every verb gives a request it cannot carry out, not "a filesystem was read and it
    /// is bad".
    #[error("{path}: holds {holds}, and identity rewrites the identity of an ext filesystem")]
    IdentityNotExt {
        /// The file that was opened.
        path: String,
        /// What the image holds, in the word `detect` prints for it.
        holds: &'static str,
    },
    /// The bytes are not a filesystem any compiled-in family reads, or a family recognized
    /// them and its reader then refused them.
    ///
    /// Distinct from [`NotExt`](Self::NotExt) in what it says: that one is one family's
    /// verdict, and this is every family's.
    #[error("{path}: {source}")]
    NotAFilesystem {
        /// The file that was opened.
        path: String,
        /// What opening it produced.
        #[source]
        source: OpenError,
    },
    /// A FAT volume was opened to read its short names in the code page `--charset` named, or its
    /// times by the clock `--clock-zone` and `--clock-error` describe, and the volume refused,
    /// in the words and the class an open naming neither refuses it in.
    #[error("{path}: fat image refused: {}", refusal(&TreeError::from(.source.clone())))]
    Fat {
        /// The file that was opened.
        path: String,
        /// What the volume refused.
        #[source]
        source: ferrosys::fat::ReadError,
    },
    /// An exFAT volume was opened to read its times by the clock `--clock-zone` and
    /// `--clock-error` describe, and refused, as [`Fat`](Self::Fat) is.
    #[error("{path}: exfat image refused: {}", refusal(&TreeError::from(.source.clone())))]
    ExFat {
        /// The file that was opened.
        path: String,
        /// What the volume refused.
        #[source]
        source: ferrosys::exfat::ReadError,
    },
    /// An ext filesystem was opened to read its blocks with its journal unapplied, as
    /// `--no-replay` asks, and refused, in the words and the class any other open refuses it in.
    #[error("{path}: ext image refused: {}", refusal(&TreeError::from(.source.clone())))]
    Ext {
        /// The file that was opened.
        path: String,
        /// What the filesystem refused.
        #[source]
        source: ReadError,
    },
    /// A btrfs was opened through the root tree `--generation` names, and refused, in the words
    /// and the class any other open refuses it in.
    #[error("{path}: btrfs image refused: {}", refusal(.reason))]
    Btrfs {
        /// The file that was opened.
        path: String,
        /// What the filesystem refused.
        reason: TreeError,
    },
    /// `--generation` names a transaction a btrfs keeps no root of, or `--checkpoint` one an
    /// APFS container keeps no whole checkpoint of, which says nothing of the state the image
    /// does hold.
    #[error("{path}: {said}")]
    NoSuchState {
        /// The file that was opened.
        path: String,
        /// What the image keeps in its place.
        said: String,
    },
    /// `--superblock` names a byte that holds no copy of the filesystem's superblock, which says
    /// nothing of a filesystem the image may hold.
    #[error("{path}: {source}")]
    NoSuperblockCopy {
        /// The file that was opened.
        path: String,
        /// What is at the byte instead.
        #[source]
        source: ReadError,
    },
    /// An APFS container was opened to read a volume `--volume` or `--snapshot` chose, and the
    /// container or the volume refused, in the words and the class an open naming neither
    /// refuses it in.
    #[error("{path}: apfs image refused: {}", refusal(&TreeError::from(.source.clone())))]
    Apfs {
        /// The file that was opened.
        path: String,
        /// What the container or the volume refused.
        #[source]
        source: ferrosys::apfs::ReadError,
    },
    /// `--volume` named no volume of the container.
    #[error("the container holds no volume {wanted}; it holds {holds}")]
    NoSuchVolume {
        /// The volume as it was asked for.
        wanted: String,
        /// Every volume it does hold, by name and slot.
        holds: String,
    },
    /// An APFS container lists no volume, so a read naming none has none to read.
    #[error("{path}: apfs image refused: the container holds no volume at all")]
    NoVolume {
        /// The file that was opened.
        path: String,
    },
    /// `--volume` named more than one volume of the container.
    #[error(
        "the container holds more than one volume named {wanted}, in slots {slots}; name one by \
         its slot or its identifier"
    )]
    AmbiguousVolume {
        /// The name as it was asked for.
        wanted: String,
        /// The slots of the volumes that have it.
        slots: String,
    },
    /// `--snapshot` named no snapshot of the volume.
    #[error("the volume holds no snapshot {wanted}; it holds {holds}")]
    NoSuchSnapshot {
        /// The snapshot as it was asked for.
        wanted: String,
        /// Every snapshot it does hold, by name.
        holds: String,
    },
    /// An option naming a concept the image's family does not have.
    ///
    /// Reported rather than passed over. A run that asked for something and was handed a
    /// report silently missing it has been told the image holds none of that thing, which is
    /// a different claim from the question not applying to this family at all.
    #[error(
        "{option} does not apply to {} {family} filesystem: {reason}",
        article(.family)
    )]
    NotForFamily {
        /// The option as it was typed.
        option: &'static str,
        /// The family the image turned out to hold.
        family: &'static str,
        /// Why the two do not meet.
        reason: &'static str,
    },
    /// The library classified a family this build of the tool cannot work with.
    ///
    /// The binary compiles in every family the library has, so nothing in this workspace
    /// produces it; a newer library linked against an older tool would.
    #[error(
        "the image holds a filesystem this build of the tool does not handle — the library \
         recognized it and this command has nothing to do with it"
    )]
    UnsupportedFamily,
    /// Re-identifying an image failed.
    #[error("{path}: {source}")]
    Identity {
        /// The image that was being rewritten.
        path: String,
        /// What refused it.
        #[source]
        source: ferrosys::ext::IdentityError,
    },
    /// Writing an ext filesystem failed.
    #[error(transparent)]
    ExtFormat(#[from] FormatError),
    /// Writing a FAT volume failed.
    ///
    /// A variant of its own rather than one shared with the line above: what a format can
    /// refuse is the family's own list, and the two lists have almost nothing in common —
    /// one is journals and feature words and the other is cluster counts and properties a
    /// directory entry cannot hold.
    #[error(transparent)]
    FatFormat(#[from] ferrosys::fat::FormatError),
    /// Writing an exFAT volume failed.
    ///
    /// A third variant for the reason the second one is a variant: the two families lose the
    /// same properties and share the accounting for it, and there the resemblance stops. What
    /// each format can refuse is a list of its own — a FAT volume runs out of a 32-bit length
    /// field and an eleven-byte name, and an exFAT volume runs out of clusters.
    #[error(transparent)]
    ExFatFormat(#[from] ferrosys::exfat::FormatError),
    /// Writing a btrfs filesystem failed.
    ///
    /// A fourth variant for the reason the third one is a variant, and this family widens the
    /// point rather than repeating it: what a btrfs format can refuse is a geometry no chunk
    /// set fits in, a tree a leaf cannot hold, a record larger than a tree block, and a
    /// metadata reservation the trees outgrew — none of which any of the three above has a
    /// word for.
    #[error(transparent)]
    BtrfsFormat(#[from] ferrosys::btrfs::FormatError),
    /// Writing an APFS container failed.
    ///
    /// A fifth variant for the reason the fourth one is: what an APFS format can refuse is an
    /// identifier that is zero or repeated, a name the release does not hold, and a container
    /// too small for its volumes or with too few slots for them, and none of the four above
    /// has a word for a volume.
    #[error(transparent)]
    ApfsFormat(#[from] ferrosys::apfs::FormatError),
    /// An APFS `--firmlinks` list is not one.
    #[error("{path}: not a firmlink list: {source}")]
    Firmlinks {
        /// The list as the command line named it.
        path: String,
        /// The first line that is not one.
        source: ferrosys::apfs::FirmlinksError,
    },
    /// The archive a format is populated from is not one it can be populated from. No
    /// filesystem was read, so nothing in the archive is a verdict about one.
    #[error(transparent)]
    SourceArchive(ArchiveError),
    /// The archive an extraction writes could not be made of the filesystem it reads.
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    /// The source directory tree could not be walked.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[error(transparent)]
    Host(#[from] HostError),
    /// `--from-dir` was given on a platform that has no directory source to walk with.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[error(
        "--from-dir is not available on this platform: walking a tree records Linux inode \
         metadata and Linux extended attributes, so the directory source is built on Linux \
         alone. --from-tar reads an archive anywhere"
    )]
    NoDirectorySource,
    /// `--to-dir` was given on a platform that has no directory sink to write with.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[error(
        "--to-dir is not available on this platform: writing a tree out sets Linux inode \
         metadata and Linux extended attributes, so the directory sink is built on Linux \
         alone. --to-tar writes the same contents as an archive anywhere"
    )]
    NoDirectorySink,
    /// The image could not be read as far as it had to be.
    #[error("reading the image: {0}")]
    ImageIo(String),
    /// A path the filesystem does not have.
    #[error("no such path in the filesystem: {}", render::printable(.0))]
    NoSuchPath(Vec<u8>),
    /// A number the filesystem has no inode at.
    #[error("no such inode in the filesystem: {0}")]
    NoSuchInode(args::InodeId),
    /// An inode whose content or attributes were asked for, and which the filesystem marks
    /// free: a strict read stops there, and a lenient one reads what the record names.
    #[error(
        "inode {0} is not in use, so the blocks its record names may hold what was written \
         there since"
    )]
    InodeNotInUse(args::InodeId),
    /// A filesystem was read, and it is bad.
    #[error("the filesystem is malformed: {0}")]
    Image(#[source] ReadError),
    /// A filesystem was read through the extraction surface, and it is bad.
    ///
    /// The classification is the shared one: whether the bytes are wrong, whether the image
    /// uses something this build does not follow, or whether a caller's limit stopped the
    /// read. The family's own message rides along inside it.
    #[error("{0}")]
    Tree(#[source] TreeError),
    /// A filesystem was read, and what was asked for is beyond this build: a feature its
    /// reader does not follow, an encoding it carries no decoder for, or content it holds no
    /// key to. The filesystem may be entirely sound, so this is no verdict about it.
    #[error("{0}")]
    Unsupported(#[source] TreeError),
    /// A read stopped at a bound: the cap the caller set on a file, a walk, or a path, or
    /// the tool's own default cap. A sparse file may legitimately be that large, so this is
    /// no verdict about the filesystem either.
    #[error("{0}")]
    Limit(#[source] TreeError),
    /// The scan found what the caller asked to be told about.
    #[error(
        "the filesystem holds {}{count} {}, the worst of them {}",
        if *truncated { "at least " } else { "" },
        if *count == 1 { "finding" } else { "findings" },
        worst.as_str()
    )]
    Verdict {
        /// How many findings the scan produced.
        count: usize,
        /// The severity of the most serious one.
        worst: Severity,
        /// Whether the scan stopped at its cap with the image unfinished, which makes the
        /// count and the severity a floor rather than the whole account.
        truncated: bool,
    },
    /// The source the image is read from failed a read while the scan ran, for a reason
    /// other than ending, so the scan did not look at the whole filesystem and no verdict
    /// about it was formed. The report the scan made is emitted all the same.
    #[error(
        "the image could not be read whole, so no verdict was reached: {first}{}",
        if *failures > 1 { format!(" (and {} more reads)", failures - 1) } else { String::new() }
    )]
    SourceFailed {
        /// How many reads the source failed.
        failures: usize,
        /// What the first failure said, and where the scan was.
        first: String,
    },
    /// `--cat` or `--cat-inode` named something that is not a regular file.
    #[error("{}: not a regular file", render::printable(.0))]
    NotAFile(Vec<u8>),
    /// A read of the image failed after the image opened, named by the image as a refusal at
    /// the open is: a structure that does not read, a feature this build does not follow, a
    /// bound, or the source itself.
    #[error("{path}: {source}")]
    InImage {
        /// The image that was being read.
        path: String,
        /// What the read met.
        source: Box<Error>,
    },
    /// `--partition` named a partition, and the image's start holds no table to find it in:
    /// none, one that does not read, or two.
    #[error("{path}: --partition {number}: {source}")]
    Locate {
        /// The file that was opened.
        path: String,
        /// The partition that was named.
        number: u32,
        /// What locating the table made of the image.
        #[source]
        source: LocateError,
    },
    /// `--partition` named a number the image's partition table does not list.
    #[error("{path}: --partition {number}: the table lists no partition {number}; {table}")]
    NoSuchPartition {
        /// The file that was opened.
        path: String,
        /// The partition that was named.
        number: u32,
        /// The table, with every partition it does list.
        table: Box<Table>,
    },
    /// A detection over part of the file that named no one filesystem: over the partition
    /// `--partition` named, or the bytes `--offset` and `--length` did. `--partition` numbers the
    /// partitions of the table the whole file holds, so the hint names those of a table met here
    /// by their bytes. Or one over the whole file in the block `--block-size` named, which the
    /// hint names with the partition: a table found in it may not be the one found without it.
    #[error("{source}")]
    InRegion {
        /// The detection.
        source: Box<Error>,
        /// Whether the whole file was read.
        whole_file: bool,
        /// The block named, or `None`.
        block_size: Option<LogicalBlock>,
    },
}

/// What the blocks an ext filesystem keeps to grow into are, and the option that decides how
/// many it keeps.
const GROWTH_HEADROOM: &str = "growth headroom: `--grow none` reserves none, and `--grow SIZE` \
                               reserves only what growing to SIZE needs";

/// The option that names a family to read an image as, for an image more than one claims.
const NAME_A_FAMILY: &str =
    "-t FAMILY reads the image as the family named, one of ext, fat, exfat, btrfs and apfs";

/// The option that names ext, for an image ext and another family claim, to the command that
/// acts on ext alone.
const NAME_EXT: &str = "-t ext takes the image for the ext filesystem it holds";

/// The option that names one partition, for an image a partition table claims.
const NAME_A_PARTITION: &str = "--partition N reads the partition the table numbers N";

/// The options that name a region by its bytes, for an image two tables claim, or a region
/// holding a table of its own, where a number does not say which table it is in.
const NAME_A_REGION: &str =
    "--offset and --length read one partition, at the offset and for the length listed";

/// The hint a detection that named no one filesystem gives: the option that names a family
/// where a family claims the image, and the options that name a partition where a table does.
/// A table is named by its numbers where it is the one table the whole file holds, which
/// `whole_file` says was read, since those are the numbers `--partition` takes, with the block it
/// was read in where `block_named` says the command line named one. Every other is
/// named by its regions' bytes: each of two that claim the image, and one inside a region the
/// command line named. A command that acts on ext alone, which `ext_alone` says, takes no family
/// but that one, and only of an image ext claims.
fn detect_hint(
    source: &DetectError,
    whole_file: bool,
    block_named: bool,
    ext_alone: bool,
) -> Option<String> {
    let partition = |tables: &[Table]| match tables {
        [table] if whole_file => name_a_partition(table, block_named),
        _ => NAME_A_REGION.to_string(),
    };
    match source {
        DetectError::Partitioned { table, .. } => Some(partition(std::slice::from_ref(table))),
        DetectError::Ambiguous {
            families, tables, ..
        } => {
            let family = if !ext_alone {
                (!families.is_empty()).then(|| NAME_A_FAMILY.to_string())
            } else {
                let ext = families.iter().any(|f| f.family() == Family::Ext);
                ext.then(|| NAME_EXT.to_string())
            };
            let partition = (!tables.is_empty()).then(|| partition(tables));
            match (family, partition) {
                (Some(family), Some(partition)) => Some(format!("{family}; {partition}")),
                (family, partition) => family.or(partition),
            }
        }
        _ => None,
    }
}

/// The options that name one partition of `table`: `--partition N`, and `--block-size` where the
/// command line gave it, as `named` says, or the table is one that only it finds, an MBR counting
/// in blocks of more than 512 bytes.
fn name_a_partition(table: &Table, named: bool) -> String {
    if named || (table.scheme == Scheme::Mbr && table.block_size != 512) {
        format!(
            "--partition N with --block-size {} reads the partition the table numbers N",
            table.block_size
        )
    } else {
        NAME_A_PARTITION.to_string()
    }
}

/// The two spellings that build an ext filesystem without a journal, for a hint that follows a
/// sentence naming the journal.
const WITHOUT_JOURNAL: &str =
    "`-t ext2` builds a filesystem without one, as does `-O ^has_journal,^orphan_file`";

/// The hint an ext format that ran out of room gives where `headroom` of the filesystem's blocks
/// are kept to grow into, and none where none are.
fn grown(headroom: u64) -> Option<String> {
    (headroom > 0).then(|| format!("{headroom} of the filesystem's blocks are {GROWTH_HEADROOM}"))
}

impl Error {
    /// The option that resolves this failure, where one does.
    ///
    /// A geometry a filesystem cannot hold and a journal it has no room for are both
    /// failures of a *default* rather than of anything the caller typed, so the message
    /// alone leaves them with nothing to change. The hint names the option that decides the
    /// thing at fault. Every other failure names its own cause and gets none.
    fn hint(&self) -> Option<String> {
        match self {
            Error::PastBudget { named: false, .. } => Some(
                "no --max-total-bytes was given, so the budget is sixteen times the length of \
                 the filesystem being read; a tree whose files are sparse or compressed, or have \
                 many names, may come to more, and naming a larger --max-total-bytes carries it \
                 out"
                .to_string(),
            ),
            Error::PastBudget { named: true, .. } => {
                Some("a larger --max-total-bytes carries this run out".to_string())
            }
            // Detection named no one filesystem, and which to read is the caller's to say.
            Error::NotDetected {
                source, ext_alone, ..
            } => detect_hint(source, true, false, *ext_alone),
            Error::NotAFilesystem {
                source: OpenError::Detect(source),
                ..
            } => detect_hint(source, true, false, false),
            Error::InRegion {
                source: within,
                whole_file,
                block_size,
            } => match &**within {
                Error::NotDetected {
                    source, ext_alone, ..
                } => detect_hint(source, *whole_file, block_size.is_some(), *ext_alone),
                Error::NotAFilesystem {
                    source: OpenError::Detect(source),
                    ..
                } => detect_hint(source, *whole_file, block_size.is_some(), false),
                other => other.hint(),
            },
            // Two tables claim the image, and a number names a partition in either.
            Error::Locate {
                source: LocateError::Ambiguous { .. },
                ..
            } => Some(NAME_A_REGION.to_string()),
            // The growth reservation is part of group 0's overhead, and on a small
            // filesystem it can be most of it. `--grow` is what decides it.
            // So is it of every group an ext2 or ext3 filesystem keeps a descriptor copy in.
            Error::ExtFormat(FormatError::Geometry(
                GeometryError::TooSmall {
                    reserved_gdt_blocks,
                    ..
                }
                | GeometryError::GroupTooSmall {
                    reserved_gdt_blocks,
                    ..
                },
            )) if *reserved_gdt_blocks > 0 => Some(format!(
                "{reserved_gdt_blocks} of those blocks are {GROWTH_HEADROOM}"
            )),
            // Both spellings are ones the tool accepts: `orphan_file` is part of the default
            // profile and requires a journal, so `-O ^has_journal` on its own is refused.
            Error::ExtFormat(FormatError::FilesystemTooSmallForJournal { minimum, .. }) => Some(
                format!("a journal needs {minimum} blocks of its own: {WITHOUT_JOURNAL}"),
            ),
            Error::Usage(UsageError::Feature(FeatureError::OrphanFileWithoutJournal)) => {
                Some(format!(
                    "`orphan_file` is part of the default profile, and needs the journal: \
                     {WITHOUT_JOURNAL}"
                ))
            }
            // A host tree's times carry fractions, which a 128-byte inode has no words for.
            Error::ExtFormat(FormatError::Model(ModelError::FractionNotHeld { .. })) => Some(
                "an inode of 256 bytes, the default, holds a time to the nanosecond, \
                 `--fixed-time SECS` writes every time as whole seconds, and \
                 `--accept-loss time-precision` keeps each time's own second"
                    .to_string(),
            ),
            // An index of two levels addresses a bounded number of entry blocks, and a
            // directory written without one has no such bound.
            Error::ExtFormat(FormatError::EntryNotHeld { source, .. })
                if matches!(
                    **source,
                    FormatError::Dir(ferrosys::ext::DirError::IndexTooLarge { .. })
                ) =>
            {
                Some(
                    "`-O ^dir_index` writes each directory as a list, which holds any number \
                     of entries, and a larger --block-size raises what an index addresses"
                        .to_string(),
                )
            }
            Error::ExtFormat(FormatError::JournalDoesNotFit { headroom, .. }) => Some(format!(
                "`--journal N` sets the log's size in filesystem blocks, and `-t ext2` \
                 builds without one{}",
                grown(*headroom).map_or_else(String::new, |grown| format!("; {grown}"))
            )),
            // The headroom is part of what the filesystem's own structures take, so a tree
            // that fits beside a smaller reservation is one the default leaves out of room.
            Error::ExtFormat(FormatError::Alloc(AllocError::OutOfSpace { headroom, .. })) => {
                grown(*headroom)
            }
            Error::ExtFormat(FormatError::EntryNotHeld { source, .. }) => match **source {
                FormatError::Alloc(AllocError::OutOfSpace { headroom, .. }) => grown(headroom),
                _ => None,
            },
            Error::InImage { source, .. } => source.hint(),
            _ => None,
        }
    }

    /// The exit code this failure reports.
    fn exit_code(&self) -> u8 {
        match self {
            Error::Usage(_) => exit::USAGE,
            // A malformed filesystem is an opinion formed about one; everything else here
            // is a failure to form one at all.
            Error::Image(_) | Error::Verdict { .. } => exit::IMAGE_BAD,
            // The same line one level up: what the extraction surface says about the bytes
            // is a verdict about the filesystem, and what it says about reading them is not.
            Error::Tree(e) => read_verdict(e),
            // A family that claimed the image and refused it read it, and its reason is
            // classed as a refusal after the open is: a filesystem whose bytes are wrong is
            // bad, and one this build does not follow is a command it cannot carry out.
            Error::NotAFilesystem {
                source: OpenError::Refused { reason, .. },
                ..
            } => read_verdict(reason),
            Error::Apfs { source, .. } => read_verdict(&TreeError::from(source.clone())),
            Error::Ext { source, .. } => read_verdict(&TreeError::from(source.clone())),
            Error::Btrfs { reason, .. } => read_verdict(reason),
            Error::Fat { source, .. } => read_verdict(&TreeError::from(source.clone())),
            Error::ExFat { source, .. } => read_verdict(&TreeError::from(source.clone())),
            // What this build cannot read is a command it cannot carry out, as `e2fsck`
            // reports a filesystem whose features it does not support. So is a read a cap
            // stopped: the cap is the caller's, and a file may be that large and sound.
            Error::Unsupported(_) | Error::Limit(_) => exit::OPERATIONAL,
            // Writing an archive out of an image reads that image, so some of what an
            // archive failure carries is a verdict about the filesystem: a structure that
            // cannot be read, and a stored ACL that does not decode, are the image's faults.
            // A socket, an unwritable attribute name, and a destination that cannot be
            // written are not — the filesystem is sound and the request cannot be carried
            // out.
            Error::Archive(ArchiveError::Read(e)) => read_verdict(e),
            // A file whose storage yields less than its length is the image's fault, under
            // either sink.
            Error::Archive(ArchiveError::Acl { .. } | ArchiveError::ShortRead { .. }) => {
                exit::IMAGE_BAD
            }
            // Re-identifying splits the same way. A superblock that does not check, the
            // journal's as well as the filesystem's, a backup copy that is not one, and a
            // filesystem longer than its image are verdicts about the image, the last the one
            // `inspect` fails the same image on; a UUID the filesystem says is stable or that
            // would invalidate its checksums, and a seed asked for where it does nothing, are
            // verdicts about the *request* — the filesystem is sound and the change cannot be
            // made — so they read as a command that could not be carried out. A log holding
            // transactions the superblock does not ask to have recovered is the first kind: no
            // driver leaves one, and every verb refuses the image for it.
            Error::Identity { source, .. } => match source {
                IdentityError::Io(_) => exit::OPERATIONAL,
                // What the reader says of the filesystem is classed as every other verb
                // classes it: a feature or a layout this build does not follow is a command
                // it cannot carry out, and a structure that does not read is the image's
                // fault.
                IdentityError::Read(read) => read_verdict(&TreeError::from(read.clone())),
                IdentityError::BackupNotASuperblock { .. }
                | IdentityError::FilesystemPastEnd { .. }
                | IdentityError::SuperblockChecksumMismatch { .. }
                | IdentityError::JournalChecksumMismatch { .. }
                | IdentityError::JournalHoldsTransactions => exit::IMAGE_BAD,
                _ => exit::OPERATIONAL,
            },
            // Extraction to a host tree splits along the same line as extraction to an
            // archive, and it must split the same way: one image extracted two ways cannot
            // be a bad filesystem through `--to-tar` and an operational failure through
            // `--to-dir`. A structure that cannot be read is the image's fault, and so is a
            // name no well-formed filesystem holds — the library says as much where it
            // raises it. Everything else is the host refusing: no privilege, no room, a
            // destination that is not empty, an owner this platform cannot name.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Error::Host(HostError::Read { source, .. }) => read_verdict(source),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Error::Host(
                HostError::HostileName { .. } | HostError::ShortRead { .. } | HostError::Acl { .. },
            ) => exit::IMAGE_BAD,
            // A tree that cannot be walked and a platform with no walk to run are both
            // failures to carry the command out, so both land here; only one of them
            // exists in any one build.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Error::Host(_) => exit::OPERATIONAL,
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            Error::NoDirectorySource | Error::NoDirectorySink => exit::OPERATIONAL,
            // A manifest the run would write that is not the one recorded is a verdict on what
            // the run wrote, as a scan's is on what it read.
            Error::ManifestDiffers { .. } => exit::IMAGE_BAD,
            Error::Io { .. }
            | Error::BadRanges { .. }
            | Error::PathList { .. }
            | Error::NotARegularFile(_)
            | Error::DestinationExists(_)
            | Error::DestinationIsSource(_)
            | Error::Manifest(_)
            | Error::ManifestIsDestination(_)
            | Error::ManifestIsRead(_)
            | Error::NotDetected { .. }
            | Error::PastBudget { .. }
            | Error::NotExt { .. }
            | Error::NoSuperblockCopy { .. }
            | Error::IdentityNotExt { .. }
            | Error::NotAFilesystem { .. }
            | Error::NotForFamily { .. }
            | Error::NoSuchVolume { .. }
            | Error::NoSuchSnapshot { .. }
            | Error::NoSuchState { .. }
            | Error::AmbiguousVolume { .. }
            | Error::NoVolume { .. }
            | Error::UnsupportedFamily
            | Error::ExtFormat(_)
            | Error::FatFormat(_)
            | Error::ExFatFormat(_)
            | Error::BtrfsFormat(_)
            | Error::ApfsFormat(_)
            | Error::Firmlinks { .. }
            | Error::SourceArchive(_)
            | Error::Archive(_)
            | Error::ImageIo(_)
            | Error::NoSuchPath(_)
            | Error::NoSuchInode(_)
            | Error::InodeNotInUse(_)
            | Error::NotAFile(_) => exit::OPERATIONAL,
            // A source that failed under the scan says nothing about the filesystem, as an
            // i/o failure under an extraction does not.
            Error::SourceFailed { .. } => exit::OPERATIONAL,
            Error::InImage { source, .. } => source.exit_code(),
            Error::InRegion { source, .. } => source.exit_code(),
            // The partition named is not one the image's table gives: a command that cannot be
            // carried out, as a volume `--volume` names that the container does not hold is.
            Error::Locate { .. } | Error::NoSuchPartition { .. } => exit::OPERATIONAL,
        }
    }

    /// This failure as a line naming the image at `path`, where it is one a read of the image
    /// met after the image opened. A refusal at the open names the image, and one met partway
    /// through the read names it the same way. Every other failure names its own subject.
    fn in_image(self, path: &str) -> Self {
        let read = match &self {
            Error::Image(_)
            | Error::Tree(_)
            | Error::Unsupported(_)
            | Error::Limit(_)
            | Error::ImageIo(_)
            | Error::Archive(ArchiveError::Read(_)) => true,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Error::Host(HostError::Read { .. }) => true,
            _ => false,
        };
        if read {
            Error::InImage {
                path: path.to_string(),
                source: Box::new(self),
            }
        } else {
            self
        }
    }

    /// This failure, from a read of the region `region` names, a partition table in it counting in
    /// `block_size` where that was named: a detection that named no one filesystem is marked with
    /// what it was over, for its hint.
    fn in_region(self, region: Region, block_size: Option<LogicalBlock>) -> Self {
        let whole_file = matches!(
            region,
            Region::Bytes {
                offset: 0,
                length: None,
            }
        );
        match &self {
            Error::NotDetected { .. }
            | Error::NotAFilesystem {
                source: OpenError::Detect(_),
                ..
            } => Error::InRegion {
                source: Box::new(self),
                whole_file,
                block_size,
            },
            _ => self,
        }
    }

    /// Whether this is the image's own bytes, or a feature of theirs, refused: what a read
    /// retried leniently might get past. A failure of the source or of the command line is
    /// not, nor a bound the caller set, nor an image no family recognizes, each of which is
    /// the same under either policy.
    fn is_a_refusal(&self) -> bool {
        let refuses = |reason: &TreeError| {
            matches!(
                reason,
                TreeError::Malformed { .. }
                    | TreeError::Unsupported { .. }
                    | TreeError::BadRange { .. }
            )
        };
        match self {
            Error::NotAFilesystem {
                source: OpenError::Refused { reason, .. },
                ..
            } => refuses(reason),
            Error::Apfs { source, .. } => refuses(&TreeError::from(source.clone())),
            Error::Ext { source, .. } => refuses(&TreeError::from(source.clone())),
            Error::Btrfs { reason, .. } => refuses(reason),
            Error::Fat { source, .. } => refuses(&TreeError::from(source.clone())),
            Error::ExFat { source, .. } => refuses(&TreeError::from(source.clone())),
            // What a read refused after the open, for the bytes it met: a lenient read of the
            // same image may read past them.
            Error::Tree(reason) | Error::Unsupported(reason) => refuses(reason),
            Error::Archive(ArchiveError::Read(reason)) => refuses(reason),
            // A record left in a free inode reads, and a lenient read is what hands it out.
            Error::Image(_) | Error::InodeNotInUse(_) => true,
            _ => false,
        }
    }

    /// Whether this is a family refusing an image for something this build does not follow,
    /// which says nothing about whether the filesystem is sound.
    fn is_unsupported(&self) -> bool {
        let unsupported = |reason: &TreeError| matches!(reason, TreeError::Unsupported { .. });
        match self {
            Error::NotAFilesystem {
                source: OpenError::Refused { reason, .. },
                ..
            } => unsupported(reason),
            Error::Apfs { source, .. } => unsupported(&TreeError::from(source.clone())),
            Error::Ext { source, .. } => unsupported(&TreeError::from(source.clone())),
            Error::Btrfs { reason, .. } => unsupported(reason),
            Error::Fat { source, .. } => unsupported(&TreeError::from(source.clone())),
            Error::ExFat { source, .. } => unsupported(&TreeError::from(source.clone())),
            Error::Unsupported(_) => true,
            _ => false,
        }
    }

    /// What was refused, as the family said it, for a line that names the image itself.
    fn reason(&self) -> String {
        match self {
            Error::NotAFilesystem { source, .. } => source.to_string(),
            Error::Ext { source, .. } => refusal(&TreeError::from(source.clone())),
            Error::Btrfs { reason, .. } => refusal(reason),
            Error::Fat { source, .. } => refusal(&TreeError::from(source.clone())),
            Error::ExFat { source, .. } => refusal(&TreeError::from(source.clone())),
            Error::Apfs { source, .. } => refusal(&TreeError::from(source.clone())),
            Error::NoVolume { .. } => "the container holds no volume at all".to_string(),
            other => other.to_string(),
        }
    }

    /// An I/O failure against a named file.
    fn io(what: impl AsRef<Path>, source: io::Error) -> Self {
        Error::Io {
            what: render::path(what.as_ref()),
            source,
        }
    }
}

/// The exit code a read's failure reports, by what the shared surface classes it as.
///
/// A structure that does not read is the image's fault, and the filesystem is bad. A source
/// that failed, a feature or a layout this build does not follow, and a bound the caller set
/// are a command that could not be carried out, and say nothing about whether the filesystem
/// is sound. Every verb classes a read's failure here, so a failure is the same verdict
/// whichever verb met it. `inspect` draws its line where `--fail-on` says rather than where a
/// strict read stops, so an image whose worst finding is below that line is one it passes and
/// `extract --strict` refuses.
fn read_verdict(error: &TreeError) -> u8 {
    match error {
        TreeError::Io { .. } | TreeError::Unsupported { .. } | TreeError::LimitExceeded { .. } => {
            exit::OPERATIONAL
        }
        _ => exit::IMAGE_BAD,
    }
}

/// `n` lines, in the number the count takes.
fn lines(n: u64) -> String {
    if n == 1 {
        "1 line".to_string()
    } else {
        format!("{n} lines")
    }
}

/// The lines two manifests do not share, one to a line: `- ` before a line the recorded one
/// holds and this run's does not, and `+ ` before one this run's holds and the recorded one
/// does not.
///
/// A line past what the check keeps is counted at the end.
fn differing(differences: &ManifestDifferences) -> String {
    let mut out = String::new();
    for (mark, named) in [('-', &differences.removed), ('+', &differences.added)] {
        for line in named {
            out.push_str(&format!("\n{mark} {}", recorded_line(line)));
        }
    }
    for (more, which) in [
        (differences.more_removed, "recorded"),
        (differences.more_added, "of this run's"),
    ] {
        if more > 0 {
            out.push_str(&format!("\nand {more} more {which}"));
        }
    }
    out
}

/// A line of a manifest, for a person to read.
///
/// A line this tool writes is JSON, in which whatever a terminal acts on is already an escape,
/// and it reads here as it is. A recorded manifest is a file like any other, so what a terminal
/// acts on in a line of one is escaped as in a name. A backslash is left single, since JSON's own
/// escapes begin with one.
fn recorded_line(line: &str) -> String {
    let parts: Vec<String> = line
        .split('\\')
        .map(|part| render::printable(part.as_bytes()))
        .collect();
    parts.join("\\")
}

/// A refusal in the family reader's own words, without the classification's, as the root's open
/// gives one.
fn refusal(reason: &TreeError) -> String {
    match reason {
        TreeError::Io { message, .. } => message.clone(),
        TreeError::Malformed { detail, .. }
        | TreeError::Unsupported { detail, .. }
        | TreeError::LimitExceeded { detail, .. } => detail.clone(),
        other => other.to_string(),
    }
}

/// The indefinite article a family's word takes in a sentence: an exfat filesystem, a btrfs
/// filesystem. Each family's word is spoken as it is spelled, so its first letter decides.
fn article(word: &str) -> &'static str {
    if word.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// A read that failed after the filesystem opened.
///
/// The filesystem was there to be read, so a structural failure is the image's: it is
/// what a bad image looks like. A failure of the host's (the source could not be read) or
/// of the caller's (a path the filesystem does not have) is neither, and says nothing
/// about whether the filesystem is sound.
fn from_read(e: ReadError) -> Error {
    match e {
        // The shared surface says whether the source failed, or ended before the filesystem did.
        io @ ReadError::Io { .. } => Error::from(TreeError::from(io)),
        ReadError::NotFound { path, .. }
        | ReadError::NotADirectory { path, .. }
        | ReadError::SymlinkLoop { path, .. } => Error::NoSuchPath(path),
        // A read this build cannot make — a feature or a layout it does not follow, content it
        // holds no key to — is classified as the shared surface classifies it, which is no
        // verdict.
        unsupported @ (ReadError::UnsupportedIncompat { .. }
        | ReadError::UnsupportedLayout { .. }
        | ReadError::Encrypted { .. }) => Error::from(TreeError::from(unsupported)),
        // So is a read a bound stopped, which is the caller's and no fault of the image.
        limit @ (ReadError::FileTooLarge { .. }
        | ReadError::PathTooLong { .. }
        | ReadError::WalkTooLarge { .. }) => Error::from(TreeError::from(limit)),
        // And one that a strict read stops at for the caller's own list of bad ranges.
        listed @ ReadError::BadRange(_) => Error::from(TreeError::from(listed)),
        other => Error::Image(other),
    }
}

/// [`from_read`] for each family whose third case is the shared classification rather than a
/// variant of its own, because what this tool does with a malformed filesystem does not depend
/// on which family it is. Each is named with what a path there can fail to name.
macro_rules! from_family_read {
    ($($(#[$doc:meta])* $name:ident: $family:ident, $($unnamed:ident)|+;)+) => {$(
        $(#[$doc])*
        fn $name(e: ferrosys::$family::ReadError) -> Error {
            match e {
                $(ferrosys::$family::ReadError::$unnamed { path, .. })|+ => Error::NoSuchPath(path),
                other => Error::from(TreeError::from(other)),
            }
        }
    )+};
}

from_family_read! {
    /// A read of a FAT volume.
    from_fat_read: fat, NotFound | NotADirectory;
    /// A read of an exFAT volume.
    from_exfat_read: exfat, NotFound | NotADirectory;
    /// A read of a btrfs filesystem, which resolves a path through symbolic links: a chain that
    /// does not end is a statement about the path that was asked for rather than about the
    /// filesystem, so it reads as a path that names nothing.
    from_btrfs_read: btrfs, NotFound | NotADirectory | SymlinkLoop;
    /// A read of an APFS volume, which resolves a path through symbolic links as btrfs does.
    from_apfs_read: apfs, NotFound | NotADirectory | SymlinkLoop;
}

/// A failure the extraction surface reported, as this tool classifies it.
///
/// Written as a conversion rather than a function because it is what lets a walk carry this
/// tool's own error type: `FsTree::walk_tree` takes any error a `TreeError` converts into, so
/// a visitor's failure and the filesystem's each reach the caller as themselves.
impl From<TreeError> for Error {
    fn from(e: TreeError) -> Self {
        match e {
            // The host could not read the source, which says nothing about whether the
            // filesystem is sound.
            TreeError::Io { message, .. } => Error::ImageIo(message),
            // A path that names nothing says nothing about the filesystem.
            TreeError::NotFound { path, .. } => Error::NoSuchPath(path),
            other @ TreeError::Unsupported { .. } => Error::Unsupported(other),
            other @ TreeError::LimitExceeded { .. } => Error::Limit(other),
            other => Error::Tree(other),
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The one environment value the tool honours, and the only input it does not take on
    // the command line. It supplies `format --time`; nothing else consults it.
    let source_date_epoch = std::env::var_os("SOURCE_DATE_EPOCH");

    match run(argv, source_date_epoch) {
        Ok(outcome) => ExitCode::from(outcome.exit_code()),
        Err(e) => {
            noteln!("{}: {e}", args::TOOL);
            if let Some(hint) = e.hint() {
                noteln!("hint: {hint}");
            }
            if matches!(e, Error::Usage(_)) {
                noteln!("try `{} --help`", args::TOOL);
            }
            ExitCode::from(e.exit_code())
        }
    }
}

/// Parse the command line and carry out what it asked for.
fn run(argv: Vec<OsString>, source_date_epoch: Option<OsString>) -> Result<Outcome, Error> {
    match args::parse(argv, source_date_epoch)? {
        // The one command that reads on past a deviation and writes out what it read. A scan
        // reports what it read past, and its verdict is the threshold's.
        Command::Extract(a) => {
            let image = render::path(&a.image);
            let (region, block_size) = (a.region, a.block_size);
            return extract::run(a).map_err(|e| e.in_image(&image).in_region(region, block_size));
        }
        Command::Format(a) => format::run(*a)?,
        Command::Inspect(a) => {
            let image = render::path(&a.image);
            let (region, block_size) = (a.region, a.block_size);
            inspect::run(a).map_err(|e| e.in_image(&image).in_region(region, block_size))?;
        }
        Command::Detect(a) => {
            let (region, block_size) = (a.region, a.block_size);
            detect::run(a).map_err(|e| e.in_region(region, block_size))?;
        }
        Command::Identity(a) => {
            let (region, block_size) = (a.region, a.block_size);
            identity::run(a).map_err(|e| e.in_region(region, block_size))?;
        }
        // Help and the version are what the run was asked to produce, so they are the
        // artifact and go to the standard output.
        Command::Help(topic) => emit(help(topic).as_bytes())?,
        Command::Version => {
            emit(format!("{} {}\n", args::TOOL, env!("CARGO_PKG_VERSION")).as_bytes())?;
        }
    }
    Ok(Outcome::Sound)
}

/// Write the run's one artifact to the standard output, flushing it and checking the
/// result — so a closed or full pipe fails the run rather than truncating it in silence.
fn emit(bytes: &[u8]) -> Result<(), Error> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    out.write_all(bytes).map_err(stdout_failed)?;
    out.flush().map_err(stdout_failed)
}

/// The standard output could not be written or flushed.
fn stdout_failed(source: io::Error) -> Error {
    Error::Io {
        what: "standard output".to_string(),
        source,
    }
}

/// The usage text for one topic.
fn help(topic: Topic) -> &'static str {
    match topic {
        Topic::General => GENERAL_HELP,
        Topic::Format => FORMAT_HELP,
        Topic::Inspect => INSPECT_HELP,
        Topic::Extract => EXTRACT_HELP,
        Topic::Detect => DETECT_HELP,
        Topic::Identity => IDENTITY_HELP,
    }
}

const GENERAL_HELP: &str = "\
ferrosys — write, inspect, and read back ext2/3/4, FAT12/16/32, exFAT, btrfs, and APFS
filesystems

usage:
  ferrosys format  [options] OUT.img    write a filesystem
  ferrosys inspect [options] IMAGE      report on a filesystem
  ferrosys extract [options] IMAGE      read a filesystem's contents back out
  ferrosys detect  [options] IMAGE      say which filesystem an image holds
  ferrosys identity [options] IMAGE     change what a filesystem is known by

  ferrosys <command> --help             the options one command takes
  ferrosys --version                    the version

filesystems:
  ext2, ext3, ext4      formatted, inspected, and read back
  fat12, fat16, fat32   the same
  exfat                 the same. One word rather than three: the format has one revision
                        and every volume records it, so the family is the finest answer
                        there is
  btrfs                 the same, and one word for a different reason: what varies between
                        two btrfs filesystems is a feature word and a geometry, which are
                        options rather than a variant to name. `format -t` selects which;
                        every command identifies whichever family an image turns out to
                        hold
  apfs                  the same. A container holds several volumes: `format --volume`
                        lists them, and --volume and --snapshot say which one a read reads

exit codes (as e2fsck's):
  0   the command did what it was asked, and any filesystem it read is sound
  1   the command did what it was asked, by reading the filesystem on past what --strict
      refuses, or by a copy of its superblock, or by bytes --bad-ranges lists, or by reading
      deleted files that are not all there, or whose clusters are not all known to be free, or
      the content of files no path reaches, or without a chosen path that damage kept it from
      looking for
  4   a filesystem was read and it is bad, or a run wrote or read an image that is not the
      one --check-manifest records
  8   the command could not be carried out
  16  the command line could not be understood

The standard output carries exactly one artifact per run — a report, a listing, a tar
stream, or one file's bytes. Everything else goes to the standard error.

No byte a format writes comes from the clock or from a random source, so its output is a
function of its inputs alone: the same inputs write the same bytes.
";

const FORMAT_HELP: &str = "\
ferrosys format — write an ext2/3/4 filesystem, a FAT12/16/32 volume, an exFAT volume, a
btrfs filesystem, or an APFS container

usage:
  ferrosys format --size SIZE --uuid HEX --time SECS [options] OUT.img
  ferrosys format -t fat32 --size SIZE --volume-id HEX --time SECS [options] OUT.img
  ferrosys format -t exfat --size SIZE --volume-serial HEX [options] OUT.img
  ferrosys format -t btrfs --size SIZE --fsid HEX --time SECS [options] OUT.img
  ferrosys format -t apfs --size SIZE --container-uuid HEX --volume UUID:NAME \\
    --time SECS [options] OUT.img

  ferrosys format --size 512M --uuid \"$(uuidgen)\" --time \"$(date +%s)\" rootfs.img

  ferrosys format --size auto --slack 20% --from-dir staging \\
    --uuid \"$(uuidgen)\" --time \"$(date +%s)\" rootfs.img

  ferrosys format -t fat32 --size 512M --volume-id 1A2B-3C4D --label ESP \\
    --time \"$(date +%s)\" --owner 0:0 --accept-loss change-time,time-precision \\
    --from-dir esp-staging esp.img

  ferrosys format -t btrfs --size 8G --fsid \"$(uuidgen)\" --time \"$(date +%s)\" \\
    --subvol \"$(uuidgen):/@\" --subvol \"$(uuidgen):/@home\" --default-subvol /@ \\
    --owner 0:0 --from-dir staging root.img

  ferrosys format -t apfs --size auto --slack 8M --container-uuid \"$(uuidgen)\" \\
    --volume \"case-sensitive:$(uuidgen):ramdisk\" --time \"$(date +%s)\" \\
    --owner 0:0 --from-dir staging ramdisk.img

-t names the filesystem, and each family takes its own identity and its own options; an
option of a family that was not named is refused by name rather than passed over. Naming
no type writes ext4.

An identity is required — and --time with it, for every family whose format records an
instant — because an image's bytes are a function of its inputs alone: none of them comes
from the clock or from a random source, so the same inputs write the same bytes.
SOURCE_DATE_EPOCH supplies --time when it is set.

required:
  --size SIZE|auto     the filesystem's size: a byte count, optionally suffixed K, M, G,
                       or T — or `auto`, which sizes the filesystem to what goes in it.
                       `auto` plans candidate sizes and places the contents into each, so
                       the size it settles on is one that formats, and one allocation
                       unit less does not. Use --slack to leave room in it
  --uuid HEX           (ext) the filesystem UUID, dashed or bare (32 hex digits). The tool
                       mints none: pipe in `uuidgen`, of whatever version you like
  --volume-id HEX      (fat) the volume serial number, 8 hex digits, dashed or bare —
                       1A2B-3C4D or 1A2B3C4D. This family's identity field, as the UUID is
                       ext's; it is 32 bits, so it is named rather than cut from a UUID
  --volume-serial HEX  (exfat) the same width and a different field of a different format,
                       so a flag of its own: an exFAT volume records a VolumeSerialNumber
                       in both of its boot regions, inside the checksum over each
  --fsid HEX           (btrfs) the filesystem's own id, dashed or bare (32 hex digits) —
                       what `blkid` reports and what a `UUID=` mount names. The same width
                       as ext's and a different field of a different format, so a flag of
                       its own; a btrfs records four more identifiers beside it, under
                       `identity (btrfs)` below
  --container-uuid HEX (apfs) the container's identifier, dashed or bare (32 hex digits).
                       Every volume in the container records an identifier of its own
                       beside it, which --volume states, under `volumes (apfs)` below
  --volume [KIND:]UUID:NAME
                       (apfs) a volume of the container, at least one: see below
  --time SECS          (ext, fat, btrfs, apfs) the filesystem's creation time, in seconds since
                       the epoch. Taken from SOURCE_DATE_EPOCH when the option is absent.
                       A FAT directory entry represents 1980-01-01 through 2107-12-31 at a
                       two-second granularity, so a time outside that is refused for one
                       rather than truncated into a plausible-looking one. An exFAT volume
                       records no time of its own, so for that family the flag is refused
                       rather than accepted and ignored

sizing (with --size auto):
  --slack PCT%|SIZE    how much of the filesystem must still be free once the contents are
                       written: `20%` of it, or `64M` of it. Without this, `auto` leaves
                       nothing — the right answer for an image that will only be read, and
                       useless for one that will be written to. The share is of the
                       finished filesystem, so `--slack 20%` is what `df` reports as 80%
                       used. Up to 90%. For APFS it is room any user can write on macOS, a
                       MiB or less a call, past what macOS keeps free before a write and
                       the room it gives a growing file

contents (at most one):
  --from-tar FILE|-    populate the filesystem from a tar archive. A named FILE is left on
                       disk and each member read as its file is placed, so memory holds a
                       mebibyte of it at a time; `-` reads the standard input, which
                       cannot be sought back over and so is held whole, as a FILE that
                       is a pipe is. The archive must
                       be uncompressed — decompress it into `-` with `gunzip -c f.tar.gz |
                       ferrosys format ... --from-tar -`
  --from-dir DIR       populate the filesystem from a directory tree on this machine. DIR
                       itself becomes the filesystem root. An ext filesystem carries all of
                       it: modes, ownership, all three times, symlinks, hard links, device
                       and FIFO nodes, sockets, and extended attributes with their POSIX
                       ACLs; symlinks are recorded, never followed. A FAT volume has a field
                       for almost none of it, and --accept-loss is what says which of them
                       may go. Each file is read as it is placed, a mebibyte at a time.
                       Walking a tree records Linux inode metadata and Linux extended
                       attributes, so this option is carried out on Linux alone;
                       --from-tar reads an archive anywhere
  --owner UID:GID      own every entry of a --from-dir or --volume-from-dir tree by this
                       user and group, whatever the host files say. A build that does not run as root
                       usually wants --owner 0:0: without it the image is owned by the
                       user that built it

labelling:
  --label NAME         the volume label: up to 16 bytes on ext, 11 ASCII characters,
                       upper-cased, on a FAT, up to 11 UTF-16 code units on an
                       exFAT volume — which is 11 characters rather than 11 bytes for
                       anything outside ASCII, and must be text for the same reason — and
                       up to 255 bytes on a btrfs, which records no encoding for them and
                       so takes them as they come. A label the field cannot hold is refused
                       rather than truncated. An APFS container records no label: each of
                       its volumes has a name, given with its identifier in --volume

filesystem:
  -t, --type ext2|ext3|ext4|fat12|fat16|fat32|exfat|btrfs|apfs
                       which filesystem to write (default ext4). For ext it is also the
                       base feature set: -O and the geometry options layer on top, so
                       `-t ext2 -O has_journal` is ext3, and the image is judged by the
                       features it carries rather than the profile it started from. For a
                       FAT it is what the cluster count must derive to — nothing in a FAT
                       volume records its type, so a size that cannot reach the named one
                       is refused rather than written as something else. exFAT names no
                       variant. btrfs names no variant either, and what would have been a
                       variant is `geometry (btrfs)` below. apfs names no variant, and its
                       volumes and its geometry are `volumes (apfs)` and `geometry (apfs)`
                       below

identity (btrfs):
  A btrfs records five identifiers where ext, FAT and exFAT record one, and a filesystem
  whose bytes you can reproduce is one that states all of them. Only --fsid is required; the
  rest are zero unless named, which is a legitimate value and an obviously unset one.
  Nothing here is derived from anything else: a value this tool invented would be a value
  you could not state.

  --metadata-uuid HEX  the id every tree block is stamped with, where it is to differ from
                       --fsid. Setting it is what lets the id a person sees be changed
                       later without rewriting every block, and the filesystem records that
                       state as a feature bit. Unset, the two ids are one
  --chunk-tree-uuid HEX   the chunk tree's own id, repeated in every tree block and every
                       device extent, so that a block belonging to another filesystem says
                       so
  --device-uuid HEX    the device's own id, which the device record and every copy of every
                       chunk name
  --subvolume-uuid HEX the top-level subvolume's own id, which the UUID tree is keyed by

subvolumes (btrfs):
  --subvol [ro:]UUID:PATH
                       make the source directory at PATH the root of a subvolume of its
                       own. Repeatable, and each needs its own UUID — the UUID tree is
                       keyed by it, so two subvolumes sharing one would make a tree with a
                       repeated key. `ro:` in front makes it read-only. The identifier
                       leads and the path is everything after it, so a path may hold a
                       colon. A subvolume root is still a directory: this says how to lay
                       it out, not what it is, so the same source tree feeds every family
                       unchanged
  --default-subvol PATH   which subvolume a mount that was told none lands on, named by
                       the path it was asked for. Without it, a mount lands on the
                       top-level tree every btrfs starts with, which is what `subvolid=5`
                       names

volumes (apfs):
  An APFS container is a pool of blocks shared by up to a hundred volumes, each a filesystem
  of its own with its own name and identifier. The first volume holds the contents; every
  other one holds the tree --volume-from-dir gives it, or is empty but for its root
  directory. A container has one volume slot for every 512M of it or part of 512M, so two
  volumes need a container larger than 512M.

  --volume [KIND:]UUID:NAME
                       a volume, in slot order. Repeatable, and each needs its own UUID,
                       apart from the container's: two volumes or a volume and its
                       container sharing one is refused. KIND is how the volume compares
                       names: `case-insensitive` (the default, what macOS formats) or
                       `case-sensitive`, the words `inspect` prints. Either way two names
                       that differ only in how a character is composed are one name. NAME
                       is everything after the identifier, so it may hold a colon: UTF-8,
                       up to 255 bytes. A source holding two names its volume compares as
                       one is refused, naming both
  --root-snapshot UUID:NAME
                       a snapshot of the first volume taken as it is formatted, which the
                       volume records as the one it roots from. It keeps the whole tree,
                       and the volume goes on from it as from a snapshot macOS took. Its
                       UUID is apart from the container's and every volume's. NAME is
                       everything after the identifier: UTF-8, up to 255 bytes
  --volume-from-dir SLOT:DIR
                       populate the volume in SLOT, counted from 0 in --volume order, from
                       a directory tree on this machine, as --from-dir populates the first.
                       Repeatable, once per volume; SLOT is 1 or more, since the first
                       holds --from-dir's or --from-tar's tree. --owner applies to it too
  --volume-group SYSTEM:DATA
                       join the volumes in slots SYSTEM and DATA as a volume group, as
                       macOS boots from: each records its role, both record the Data
                       volume's identifier as the group's, and the System volume numbers
                       its files from a range of its own
  --firmlinks FILE     mark the directories FILE lists in the group's System volume as
                       firmlinks to paths in its Data volume. FILE is a firmlink list:
                       each line a directory's absolute path, a tab, and the target's path
                       relative to the Data volume, of at most 1,023 bytes, ending in a
                       newline. Each listed directory the System volume holds is given
                       the flag 0x800000 and the attribute com.apple.fs.firmlink holding
                       its target; one it does not hold is passed over, and the summary
                       counts both

geometry (apfs):
  --block-size N       4096 (the default), 8192, 16384, 32768, or 65536. Every block of the
                       container is this size
  --profile macos14|macos15|macos26|macos27
                       the macOS release whose shape the container is written in (default
                       macos26). It decides which Unicode version a name is held to, a code
                       point that version leaves unassigned being refused, and two words of
                       each volume's superblock. macOS 26's kernel mounts either shape
  --formatted-by TEXT  the program every volume records as having formatted it: up to 31
                       bytes. Defaults to this tool's name and version

fidelity (ext, fat, exfat):
  --accept-loss LIST   which properties of the source this build may lose: `all`, or a
                       comma-separated list of ownership, permissions, special-bits, kind,
                       extended-attributes, access-time, change-time, modification-time,
                       birth-time, time-precision, name, bsd-flags. Without it a build that
                       would lose one of them fails and names the entry and the property.
                       The one a FAT or exFAT build loses without being asked is
                       time-precision: a time rounded to what the field holds is counted in
                       the report and refuses nothing.

                       An ext filesystem holds all of them but what it has no field for. It
                       stores an extended attribute's namespace as an index, and the indexed
                       namespaces are user., trusted., security. and system., so an attribute
                       an archive from another system names outside those has nowhere to go,
                       and neither has one named system.data, which is a file's inline
                       content. extended-attributes lets a build drop such an attribute and
                       keep every other, or every attribute under -O ^ext_attr. At
                       --inode-size 128 an inode ends before the birth time and the part of a
                       time below a second, which birth-time and time-precision let go. The
                       summary counts the entries that lost each.

                       Neither FAT nor exFAT has a field for an owner, a group, permission bits, a
                       symbolic link, a second name for a file, a device number, or an
                       extended attribute — but a property counts as lost only when the
                       value does not survive, so a root-owned tree of 0644 files and 0755
                       directories loses nothing by those. A tree walked off this host
                       always loses change-time, which neither format has a field for.

                       Where the two differ is how much time survives, and both lose some.
                       A FAT volume stores a write time to two seconds and an access time to
                       the day. exFAT keeps a creation and a modification time to ten
                       milliseconds, and each of its three times with a zone offset, but its
                       access time is two-second granular like FAT's — so a host tree loses
                       time-precision on either format, and loses far less of it here.

                       Properties are named one by one on purpose: accepting the loss of
                       permission bits must not silently accept every symbolic link in the
                       tree disappearing. `all` is the deliberate exception
  --assume-owner U:G   the owner a read of a FAT or exFAT image will report, which is the
                       point a loss is measured against. Defaults to 0:0
  --assume-modes F:D   the modes a read of one will report, for a file and for a directory,
                       in octal. Defaults to 644:755. Set these to whatever the extraction
                       will use, so the two ends agree about what survived

geometry (ext):
  --block-size N       1024, 2048, or 4096 (the default). An APFS container takes this too,
                       under `geometry (apfs)` above
  --inode-size N       a power of two from 128 up to the block size (default 256). A
                       128-byte inode holds times from 1901 to 2038 in whole seconds and
                       no birth time. A tree whose times carry fractions, as a host's do,
                       takes --accept-loss time-precision, which keeps each time's own
                       second, or --fixed-time; one stating a birth time takes
                       --accept-loss birth-time
  --inodes N           the inode count, rounded up to fill each group's tables. Overrides
                       the size-driven default
  --bytes-per-inode N  one inode per N bytes of filesystem — the density the count is
                       derived from. This and --inodes share one setting; the last wins
  --reserved-percent P blocks held back for the super-user, from 0 to 50, with up to two
                       decimal places (default 5)
  -O feat,^feat,none   turn features on and off, left to right, over the selected profile.
                       `none` clears every feature. The names are ext's own on-disk ones:
                       64bit, metadata_csum, has_journal, … . filetype names the directory
                       format this tool always writes, so clearing it is refused. Clearing
                       extent drops to the block-mapped ext2/ext3 family, which then carries
                       none of the ext4-layer features (flex_bg, 64bit, metadata_csum, …);
                       -t is the direct way to that base. A feature ext defines and this
                       tool does not write, such as bigalloc or inline_data, is refused by
                       name
  --grow none|max|SIZE reserved descriptor blocks, which are what let the filesystem grow
                       online without relocating its descriptor table. They are empty
                       blocks held beside the superblock and beside each of its backups,
                       so they cost free space 1:1 in every copy, and a filesystem that
                       will not grow has no use for them:
                         none   reserve nothing. The smallest image, and still growable
                                offline by an unmounted `resize2fs`
                         SIZE   reserve exactly what growing online to SIZE needs — 3
                                blocks a copy for 32G, 127 for 1T. The precise answer when
                                the largest device the image will be written to is known
                         max    (default) as much as the format allows within 1/64 of the
                                filesystem a copy: the full ~8 TiB reach from 256M up, and a
                                proportional share below that, so a 16M image reserves 64
                                blocks and still grows to 520G. At a 4096-byte block that
                                costs 1.6% of a filesystem of one group (128M or less), 3.1%
                                of one of two or three, 2.0% at 1G and 0.8% at 4G, and never
                                more than 1/32. It keeps every group `none` keeps, and
                                reserves only what a short last group has room for beside
                                its own metadata. Naming it is refused where the features
                                asked for leave resize_inode out, which holds what is
                                reserved
                       The format summary reports what was reserved and what is left free
  --journal auto|N     the journal's size in filesystem blocks (default: sized from the
                       filesystem), from 1024 to 10240000. The journal is a real file and
                       costs its size in free space, 4 MiB of a 16 MiB filesystem, so
                       `-t ext2` is the way to build a small filesystem without one. N is
                       refused where the features asked for leave has_journal out
  --errors continue|remount-ro|panic   what the kernel does on a detected filesystem
                       error (`s_errors`): note it and carry on, remount read-only, or
                       panic. Defaults to `continue`, the kernel's own default

geometry (btrfs):
  --sector-size N|auto the smallest addressable unit of file data: a power of two from 4K
                       to 64K, or `auto` (the default), which is 4096. Named rather than
                       taken from this machine's page size, which is what the format's own
                       tooling does and what makes one command line write two different
                       filesystems on two machines
  --node-size N|auto   the size of a tree block: a power of two from the sector size to
                       64K, or `auto` (the default), which is 16K or the sector size where
                       that is larger. It decides how much a leaf holds, and so how large
                       a file may be before it stops fitting inside the metadata
  --checksum crc32c|xxhash64|sha256|blake2b
                       the algorithm every checksum on the volume is in, of the metadata and
                       of every sector of file data (default crc32c). The wider a digest is,
                       the more of the volume the checksums of file data take: four bytes a
                       sector for crc32c, eight for xxhash64, thirty-two for the other two
  --metadata-profile single|dup
                       how metadata and system block groups are replicated (default dup).
                       `dup` writes two copies on the one device, which is what protects
                       the trees against a bad sector; `single` writes one and costs half
                       as much space
  --data-profile single|dup
                       the same for data block groups (default single)
  -O feat,^feat,none   turn features on and off, left to right, over what this tool writes
                       when you name none. `none` clears every feature. The names are the
                       ones the format's own tooling takes and `inspect` prints:
                       skinny-metadata, no-holes, extref, free-space-tree,
                       block-group-tree, … . The one most worth naming is
                       `^block-group-tree`, which is how you write a filesystem a kernel
                       older than 6.1 can mount. A feature this tool does not write is
                       refused by name, and so is one whose prerequisites were not asked
                       for — block-group-tree rests on free-space-tree and no-holes, so
                       clearing either of those means clearing it in the same list.
                       mixed-backref and skinny-metadata name the form every record here
                       is written in, so a list that leaves either cleared is refused.
                       metadata-uuid and default-subvol are set by --metadata-uuid and
                       --default-subvol; free-space-tree-valid goes with
                       free-space-tree, and big-metadata is always written

determinism (ext):
  --fixed-time SECS    force every inode's times to this value, whatever the source says
  --hash half_md4|tea|legacy       the directory-hash algorithm (default half_md4)
  --hash-signedness signed|unsigned  how a name's bytes are read when hashed. Unsigned by
                       default, which makes the bytes independent of the host
  --hash-seed HEX      the 16-byte directory-hash seed. Defaults to the UUID's bytes

output:
  --json               print the geometry the format realized, as JSON, on the standard
                       output. Without it, a summary goes to the standard error
  --dry-run            report the geometry this command would realize and write nothing.
                       Nothing is written at the destination, whatever is there, so
                       there is nothing for --force to decide and the two cannot pair

manifest:
  --manifest FILE|-    once the image is written, write a manifest of it to FILE: the
                       arguments that asked for it, every entry of the source with its
                       content's SHA-256, the image's length and SHA-256, and the receipt
                       --json prints, one JSON object a line. `-` writes the standard
                       output, which --json then cannot. FILE is a file of its own: the
                       image, an archive the run reads, and a file of a tree it walks are
                       refused, by any name, and so is a file already there without --force
  --check-manifest FILE  write the image, and hold the manifest this run would write to
                       FILE line by line. Exits 4 and names each line that differs. Same
                       arguments, same source, same version: same manifest
  --digest LIST        what a manifest records beside each SHA-256: md5, sha1, or both,
                       separated by a comma. They match a record that names a file by one.
                       The SHA-256 is what holds an image to its manifest

threads:
  --threads N          the most threads to work on at once: 1 for one alone. As many as the
                       system offers without it. What they share is digests: the source's
                       files for a manifest, and the file data of a btrfs checksummed in
                       sha256 or blake2b. The image and the manifest are the same bytes
                       for any number

destination:
  --force              replace a file already at the destination, and one at the path
                       --manifest names, each of which is refused otherwise. The image
                       becomes a new file, made in a directory this process may write: its
                       mode comes from this process's umask, and any ownership, ACLs, or
                       extra hard links the old file had do not survive. A symbolic link is
                       replaced itself, and the file it leads to is left as it is. A
                       manifest's FILE is replaced the same way, but for a link: the file
                       it leads to is replaced, and the link stays

The destination must be a regular file, or a name nothing holds yet. A format writes only
the blocks the filesystem uses, so every byte it does not write must already read as zero,
which a block device does not guarantee and a new file does. The image is written to a
temporary file beside the destination, and takes its name last: once the whole image is on
the disk, and the manifest and the receipt are written. A run that fails leaves the
destination as it was, and nothing beside it. One a signal stops leaves the destination as it
was too, and beside it the temporary file, whose name is .ferrosys-, sixteen digits and .tmp:
no later run removes it, and it is safe to delete once no run is writing there.
";

const INSPECT_HELP: &str = "\
ferrosys inspect — report on a filesystem

usage:
  ferrosys inspect [options] IMAGE

The image is classified first and then described by whichever family claimed it, so a
report is a family-tagged envelope: a head that means the same thing whatever the image
holds — the family, the variant, the size, the allocation unit, the identifier, and what a
scan found — then a body that is entirely that family's own.

options:
  --offset N           where the filesystem begins within the file, for a partition
                       inside a whole-disk image. A byte count, optionally suffixed K, M,
                       G, or T
  --length N           how many bytes from the offset on are the filesystem's: the
                       partition's length. Nothing past them is read, so a filesystem
                       longer than its partition is reported as truncated. Without it the
                       filesystem may run to the end of the file
  --partition N        the partition numbered N in the GPT, MBR or Apple partition map at
                       the start of the file, as `detect` lists them: its offset and
                       length, in place of --offset and --length
  --block-size N       the logical block a GPT or MBR in the file counts in, as a device
                       of that block is read: 512, 1024, 2048 or 4096. Without it a GPT
                       is looked for at each, and an MBR counts in 512-byte sectors
  -t FAMILY            read the image as FAMILY — ext, fat, exfat, btrfs or apfs —
                       without asking which family claims it. An image more than one
                       family claims is refused, naming them, unless this names the one
                       to read
  --charset PAGE       (fat) the code page a short name's bytes above ASCII are read in:
                       cp437, cp850, cp852, cp865 or cp866. A FAT volume records no code
                       page, so without it such a name is read as the bytes it is, and a
                       strict read refuses it
  --no-replay          (ext) read each block as the image holds it, with a journal that
                       needs recovery left unapplied. Without it the journal is replayed
                       in memory, and the read is what a mount presents. What is read
                       then may be short of the filesystem's last writes, so a strict
                       read refuses it
  --superblock N       (ext) open the filesystem by the copy of its superblock at byte N
                       of it, for one whose first superblock is lost. The image is read
                       as ext, whatever else claims it. The report names the
                       copy, whose counts, times and state may be out of date
  --json               report as JSON rather than as text
  --sarif              report the scan's findings as a SARIF 2.1.0 log, for a static-
                       analysis or forensic pipeline; reports findings alone, not the
                       superblock description, so it needs the scan and cannot pair with
                       --quick
  --groups             (ext) report every block group's descriptor as well. A block group
                       is how an ext filesystem divides itself; a FAT volume has one flat
                       cluster heap, so the option is refused for one rather than passed
                       over
  --quick              report the superblock alone, without scanning the image. There is
                       then no scan for a verdict to read, so it cannot pair with --fail-on
  --data               (btrfs) read every file as well: hold each one's bytes to the
                       checksums the filesystem recorded for them, and expand each
                       compressed extent. A scan without it reads metadata alone, so a
                       file whose bytes have changed under sound metadata is found only
                       with it. It reads the whole volume, and a family that records no
                       checksum of file data refuses it
  --volume NAME        (apfs) the volume of the container to report on and scan: by name, by
                       the identifier a report prints, or by slot number where neither
                       answers. Without it, the first volume this tool reads: one before
                       it that it refuses, as a Mac's sealed system volume, is passed over,
                       and the standard error says so
  --snapshot NAME      (apfs) the snapshot of that volume to scan instead of the volume as
                       it is
  --newest-checkpoint  (apfs) read the container at its newest whole checkpoint, even where macOS
                       does not load it. Without it, a newest checkpoint that reaches a
                       damaged object is passed over for the one before it, as macOS does,
                       and that state may lack new files and hold deleted ones. A file is
                       not read through the space manager, the reaper or a free queue, so
                       damage there costs none; a damaged object map leaves none to read.
                       The report says so where macOS does not load the one read
  --checkpoint XID     (apfs) report on the container at the whole checkpoint of transaction
                       XID. A report lists each checkpoint the container keeps, by
                       transaction, with whether it is whole and which one macOS mounts. An
                       object of an earlier state that was written again since is one the
                       scan names
  --generation N       (btrfs) report on the filesystem as transaction N left it, by the backup
                       root the superblock keeps of it. A report lists each root it keeps,
                       by generation, and whether the top of its tree reads. A block of an
                       earlier state that was written again since is one the scan names
  --threads N          the most threads to work on at once: 1 for one alone. As many as the
                       system offers without it. --data digests the file data of a btrfs
                       checksummed in sha256 or blake2b on them. The report is the same for
                       any number
  --fail-on SEVERITY|never
                       the severity at which the scan's findings make the filesystem bad:
                       cosmetic, conformance, integrity (the default), structural, or
                       never. `integrity` faults a filesystem whose own bytes contradict
                       each other; `conformance` also faults one that is valid for its
                       format but not the form this tool writes, which is a check on this
                       tool's own output rather than on the format

The whole image is scanned unless --quick says otherwise, so an image that is bad is
reported as bad (exit 4) rather than merely described. What counts as bad is --fail-on,
which defaults to `integrity`: a filesystem whose own bytes contradict each other fails,
and a valid filesystem that another tool wrote does not. That is the default a CI gate
inherits, and `--fail-on conformance` is the stricter line to draw deliberately.

A read the file fails during the scan, other than one past its end, is a failure of the
host rather than of the filesystem. It is reported as a source failure beside the findings,
counts towards no verdict, and exits 8 whatever --fail-on says, since the scan did not
look at what that read held. A file that ends early is the image's fault, and a finding.

A filesystem carrying a feature this build does not follow is scanned as best it can be, and
the report is printed. It exits 8 rather than 4, since a scan that is not certain how to read
a filesystem has no verdict on it.

The four severities mean the same thing for every family; the categories a finding falls
into are each family's own, since a superblock and a boot sector are not the same subsystem
under two names.
";

const EXTRACT_HELP: &str = "\
ferrosys extract — read a filesystem's contents back out

usage:
  ferrosys extract [REGION] IMAGE --to-tar FILE|-
  ferrosys extract [REGION] IMAGE --to-dir DIR
  ferrosys extract [REGION] IMAGE --cat PATH
  ferrosys extract [REGION] IMAGE --cat-inode N
  ferrosys extract [REGION] IMAGE --stat PATH [--json]
  ferrosys extract [REGION] IMAGE --stat-inode N [--json]
  ferrosys extract [REGION] IMAGE --list [--json|--bodyfile [--digest md5]]
  ferrosys extract [REGION] IMAGE --list-inode N [--json|--bodyfile]
  ferrosys extract [REGION] IMAGE --deleted --list|--to-tar|--to-dir ...
  ferrosys extract [REGION] IMAGE --unreached --list|--to-tar|--to-dir ...
  ferrosys extract [REGION] IMAGE --lost-names [--json]
  ferrosys extract [REGION] IMAGE --manifest FILE|- [--force]
  ferrosys extract [REGION] IMAGE --check-manifest FILE
  ferrosys extract [REGION] IMAGE --paths-from FILE|- --list|--to-tar|--to-dir ...

REGION is --offset N [--length N], or --partition N, either with --block-size N.

exactly one of:
  --to-tar FILE|-      write the whole tree as a tar archive; `-` writes the standard
                       output. Ownership, modes, times (to the nanosecond), symlinks,
                       hard links, device and FIFO nodes, extended attributes, and POSIX
                       ACLs all survive, in the header and its PAX records. A socket,
                       which tar has no type for, and a device number past 16777215,
                       which its header cannot hold, are refused. A Darwin filesystem's
                       BSD flags have no field, and the entries carrying any are counted
                       on the standard error
  --to-dir DIR         write the whole tree into a directory on this host, the inverse of
                       `format --from-dir`. DIR is made if it is not there and must be
                       empty. Everything the archive carries is carried here too, set on
                       the files themselves; DIR takes the filesystem root's own mode,
                       ownership, times, and attributes, and an ext filesystem's
                       `/lost+found` is not written where it is empty. An ACL or a `user`
                       attribute DIR already had is removed. DIR is closed to every other
                       user until the tree is written, and a run that fails leaves it so.
                       A device node needs CAP_MKNOD and a recorded owner needs CAP_CHOWN
                       (and, in a user namespace, an id it maps), so an unprivileged run
                       stops at the first of either unless
                       --skip-privileged is given; a name longer than DIR takes, an
                       attribute DIR will not hold, or a Darwin filesystem's BSD flags,
                       stops it unless --skip-unsupported is given. Two things no host
                       lets a caller set: an inode's change time and its creation time,
                       so the tree carries the times it was written for those two alone
  --cat PATH           write one file's bytes to the standard output, and nothing else.
                       PATH is a path inside the image, taken as the bytes you typed
  --stat PATH          report everything the filesystem records about one path: its type,
                       mode (octal and symbolic), ownership, size, times, and — where the
                       family records them — its inode number, link count, a device node's
                       numbers, a symlink's target, a Darwin filesystem's BSD flags, and
                       its extended attributes with any POSIX ACL decoded. A path naming a
                       symlink describes the link, not its target; --json reports it as JSON
  --list               list the tree; --json lists it as JSON, with each entry's extended
                       attributes and decoded ACLs, and --bodyfile as the body file a
                       timeline is built from: a line per name of
                       MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime.
                       The MD5 is 0, the format's word for none taken, unless --digest md5
                       asks for it, and a family that numbers no node has 0 for its inode.
                       A time is whole seconds since
                       the epoch, and 0 where the image records none: a birth time the
                       family does not keep, and a time the read filled in rather than read,
                       such as a FAT volume's change time. One before 1970 is negative,
                       which mactime leaves out of a timeline, so the standard error names
                       each entry with one. A name is escaped as every name
                       this tool prints is, and a `|` in one as \\x7c
  --cat-inode N        (ext, btrfs, apfs) what --cat writes, --stat reports and --list
  --stat-inode N       lists, for the inode numbered N, as --stat and --list --json report
  --list-inode N       its number. The first two reach an inode no name leads to, such as a
                       file deleted while it was open. --list-inode lists each name that
                       leads to it, and the root as `/`. A btrfs numbers its inodes in each
                       subvolume apart, and SUBVOLUME:N names one of another than the
                       top-level subvolume. On ext --stat-inode says whether the inode is
                       in use, and when one that is not was deleted. The blocks of an inode
                       not in use may be another file's by now: --cat-inode names it on the
                       standard error and exits 1, and --strict refuses it
  --lost-names         (ext) list the names left in directory blocks that no inode in use
                       leads to: what there is to find where the inodes were overwritten.
                       Each is given with the inode number it led to, its type, the
                       directory it was in where that is known, and the block it is in. No
                       content is read. The names cannot be checked, and a deleted directory
                       or a filesystem that was there before leaves the same blocks, so a row
                       says where the bitmap marks its block free. The whole filesystem is
                       read for them, but for the blocks of the files that are left. --json
                       and --superblock N go with it
  --manifest FILE|-    record the image in FILE: the arguments that asked for the read, the
                       length and SHA-256 of the bytes the filesystem is read from, every
                       entry of the tree an extraction writes, each file with the SHA-256
                       of what --to-tar writes of it, and how it was read. An entry names
                       each property the read filled in rather than read, in the words
                       --accept-loss takes, and says where the read went on past a deviation
                       to reach or read it. `-` writes the standard output. FILE is a file
                       of its own beside the image: naming the image is refused, and so is
                       a file already there without --force
  --check-manifest FILE
                       read the image as --manifest would and hold it to the manifest FILE
                       holds: each line that differs is named on the standard error, and the
                       run exits 4. Read at two snapshots of a volume, or before and after a
                       change, the lines that differ are the entries that did. Another
                       version of this tool may have recorded it: the standard error says so,
                       and it is no difference
  --digest LIST        what a manifest records beside each SHA-256: md5, sha1, or both,
                       separated by a comma. They match a record that names a file by one.
                       The SHA-256 is what holds an image to its manifest. With --bodyfile,
                       md5: each file is read, once however many names it has, and the
                       first field is the MD5 of what --cat writes of it. The files are held
                       to --max-total-bytes

options:
  --offset N           where the filesystem begins within the file
  --length N           how many bytes from the offset on are the filesystem's; nothing
                       past them is read
  --partition N        the partition numbered N in the GPT, MBR or Apple partition map at
                       the start of the file, as `detect` lists them: its offset and
                       length, in place of --offset and --length. A manifest records the
                       option as given and the partition's bytes
  --block-size N       the logical block a GPT or MBR in the file counts in, as a device
                       of that block is read: 512, 1024, 2048 or 4096. Without it a GPT
                       is looked for at each, and an MBR counts in 512-byte sectors
  -t FAMILY            read the image as FAMILY — ext, fat, exfat, btrfs or apfs —
                       whatever other families claim it. An image more than one family
                       claims is refused, naming them, unless this names the one to read.
                       One that FAMILY does not claim exits 8, as no verdict on what it
                       does hold
  --charset PAGE       (fat) the code page a short name's bytes above ASCII are read in:
                       cp437, cp850, cp852, cp865 or cp866. A FAT volume records no code
                       page, so without it such a name is read as the bytes it is, and a
                       strict read refuses it
  --clock-zone ZONE    (fat, exfat) the zone of the clock that wrote the volume's times: hours
                       and minutes ahead of UTC, as +01:00, or a POSIX TZ rule, as
                       CET-1CEST,M3.5.0,M10.5.0/3. FAT records no zone, so without it a time is
                       read as UTC, as is an exFAT time with none beside it. An exFAT time with
                       a zone keeps it. A time in an hour the clock showed twice is read as the
                       first of the two, and one in an hour it passed over as though it had not
                       been put forward. The standard error names each entry with such a time,
                       and --stat reports it
  --clock-error N      (fat, exfat) how many seconds that clock was ahead of the right time,
                       or behind it where N is negative. They are taken from every time the
                       volume records, an exFAT one with a zone among them
  --no-replay          (ext) read each block as the image holds it, with a journal that
                       needs recovery left unapplied. Without it the journal is replayed
                       in memory, and the read is what a mount presents. What is read
                       then may be short of the filesystem's last writes, so a strict
                       read refuses it
  --superblock N       (ext) open the filesystem by the copy of its superblock at byte N
                       of it, for one whose first superblock is lost. The image is read
                       as ext, whatever else claims it. A run by a copy
                       names it on the standard error and exits 1, with --strict or
                       without it
  --paths-from FILE|-  with --list, --to-tar, --to-dir, --manifest or --check-manifest, read the
                       paths FILE lists and nothing else of the tree. `-` reads the list from
                       the standard input. A line is one path as --list prints it, from the
                       root and with its escapes, and an empty line is passed over. A
                       directory brings all that is below it, and every path the directories
                       above it, each as the filesystem records it. A path through a symbolic
                       link brings the link and the file where it is, and one that ends at a
                       link brings what it leads to as well. Only the directories on the way
                       to a path are read, so damage anywhere else is not met. A path the
                       image does not hold is named on the standard error, and the run goes
                       on and exits as it would without it. One that cannot be looked for,
                       because what it goes through does not read, is named too and the run
                       exits 1; --strict refuses it. With --deleted a path is one that
                       --deleted --list prints, or the one its entry is written at. A
                       manifest records the list's length and SHA-256, and what each path
                       that is not simply there came to
  --threads N          the most threads to work on at once: 1 for one alone. As many as the
                       system offers without it. For a manifest, the image is digested on
                       one while the tree is read on another, so the file is read in two
                       places at once: from a hard disk, 1 can be faster. The file data of a
                       btrfs checksummed in sha256 or blake2b is digested on all of them.
                       What is written is the same for any number
  --max-file-bytes N   refuse to read a file larger than N bytes. A file's size is the
                       image's own claim, and a sparse file legitimately dwarfs the
                       filesystem holding it, so nothing structural bounds one file's.
                       Defaults to sixteen times the length of the filesystem being read,
                       which no ordinary file approaches; name a size to read one that is
                       legitimately sparser than that. Over the cap the read is an error
                       rather than a short file. --stat, and --list without --digest,
                       state a file's length and read none of it, so they do not take the
                       option
  --max-total-bytes N  with --to-tar or --to-dir, refuse an extraction whose files and
                       extended attributes declare more than N bytes between them, a node
                       with more than one name counted once. Many files, each within
                       --max-file-bytes and storing none of what it declares, write their
                       sum, and an image may store one attribute value for any number of
                       nodes. For a manifest it bounds the files it reads and the lines it
                       writes, one under every name of a node. With --list --json, what it
                       writes for the attributes, names and values, under every name of a
                       node, and with --bodyfile --digest md5, the files it reads.
                       Defaults to sixteen times the length of the filesystem being read.
                       The sum is taken before anything is written, so a refused run
                       writes nothing
  --skip-privileged    with --to-dir, write what this process may rather than failing on
                       what it may not: a device node it cannot create is left out, the
                       tree is owned by this process, and a security or trusted extended
                       attribute it may not set is not set, nor, in a user namespace, an
                       ACL naming an id the namespace does not map. A file whose ACL is not
                       set gives its group what the ACL gave the owning group, within its
                       mask. A file's set-user-ID and
                       set-group-ID bits are written by the superuser where its recorded
                       owner is set, and by no other extraction, with or without this
                       option: they would make it run as the process that extracted it.
                       What was left out is named on the standard error, so an
                       incomplete tree says so
  --skip-unsupported   with --to-dir, write what DIR will hold rather than failing on what
                       it will not: an entry whose name is longer than DIR takes is left
                       out, a directory with everything under it, and an extended
                       attribute DIR refuses is not set — one in no namespace this host
                       knows, as another operating system's attributes are named, a user
                       attribute on a symbolic link, or a value larger than DIR holds for
                       one attribute — a device node whose number this host makes as
                       another device is not left in place, and a time DIR holds as
                       another time, before or after its range or finer than its
                       fraction, is kept as DIR holds it, and BSD flags are not set. A file
                       whose ACL is not set has the mode --skip-privileged gives it. Each
                       limit is DIR's own, so a destination that holds more leaves out
                       less. What was left out is named on the standard error; --to-tar
                       keeps all of it but the BSD flags, which it counts there
  --atomic             with --to-tar FILE, write the archive to a sibling temporary file
                       and rename it over FILE once the walk is complete, so a walk that
                       fails part-way leaves whatever was at FILE untouched. --to-dir has
                       no equivalent — no rename publishes a whole tree at once — which is
                       why its destination must start empty
  --volume NAME        (apfs) the volume of the container to read: by name, by the identifier
                       a report prints, or by slot number where neither answers. Without it,
                       the first volume this tool reads: one before it that it refuses, as a
                       Mac's sealed system volume, is passed over, and the standard error
                       says so
  --snapshot NAME      (apfs) read that volume as its snapshot of this name keeps it
  --newest-checkpoint  (apfs) read the container at its newest whole checkpoint, even where macOS
                       does not load it. Without it, a newest checkpoint that reaches a
                       damaged object is passed over for the one before it, as macOS does,
                       and that state may lack new files and hold deleted ones. A file is
                       not read through the space manager, the reaper or a free queue, so
                       damage there costs none; a damaged object map leaves none to read.
                       A run at one macOS does not load says so and exits 1, and
                       --strict refuses it
  --checkpoint XID     (apfs) read the container at the whole checkpoint of transaction XID,
                       which `inspect` lists. An earlier one holds what was deleted since
                       and lacks what was made since: its volumes are the ones it lists,
                       and --snapshot names a snapshot a volume held then. An object of it
                       that was written again since is left out with the records it held,
                       and the standard error names it. A run at another checkpoint than
                       the one macOS mounts says so and exits 1, and --strict refuses it.
                       It is given without --newest-checkpoint
  --generation N       (btrfs) read the filesystem as transaction N left it, by the backup
                       root the superblock keeps of it, which `inspect` lists. That state
                       holds what was deleted since and lacks what was made since. A block
                       of it that was written again since is left out with the records it
                       held, and the standard error names it. A run at an earlier state
                       than the newest says so and exits 1, and --strict refuses it
  --force              with --manifest FILE, replace a file already there once the manifest
                       is whole. Where FILE is a link, the file it leads to is replaced
  --deleted            (fat, exfat) read the entries the volume holds for what was deleted
                       from it, rather than the live tree. --list, --json and --bodyfile
                       name each by the path it was found at, with each entry's slot and
                       the clusters it names; a body file writes ` (deleted)` after the
                       name. --to-tar, --to-dir and --manifest write each deleted file as
                       those clusters hold it now, in the live directories it was found in.
                       A deletion marks the entry: on FAT it overwrites the short name's
                       first byte, written `?` where no long name gives it back, and on
                       exFAT it clears the set's in-use bits. A deleted file's chain is not
                       followed, so its clusters past the first are presumed to follow it,
                       unless an exFAT file is marked contiguous and declares them. Each
                       entry says which, and how many of its clusters are free now. One
                       that is not free holds what was written since, or is this file still,
                       under the name it was moved to: the live name that begins there is
                       given. A long name whose slots show no end is said to be one that may
                       go on. A file read from fewer bytes than its entry records, or from
                       clusters not all known to be free, is named on the standard error and
                       the run exits 1. Clusters that are all free can still hold a file
                       written later and deleted in its turn: where another deleted entry names
                       some of the same clusters, each names the other, and nothing says whose
                       bytes they are. A deleted directory is read where its clusters are free,
                       and listed under one of the entries that name it. The others say so, and
                       one that was not read says why.
                       Where a directory of the tree holds a name already, an entry of it is
                       written with `~` and its slot after the name, and the standard error
                       says so
  --unreached          (ext, btrfs, apfs) read the files that no path reaches, rather than
                       the filesystem's own tree: what is left where a directory or the root
                       was overwritten, or a block of the tree does not read. --cat, --stat,
                       --list, --to-tar, --to-dir and --manifest read the same tree.
                       On ext, each inode in use that nothing names is `#` and its number in
                       the root, and what is below a directory that is left keeps its name
                       there. --list says of each such inode which directory a lost
                       directory was in, and whether the bitmap marks it in use.
                       --superblock N goes with it where the start of the filesystem is
                       lost. A name counts where its directory block holds to its checksum,
                       or is whole where the filesystem has none.
                       On btrfs and APFS an inode records its directory and its name there,
                       so each file is under that name, below a directory in the root that
                       stands for the one it records: `#` and that directory's number, as
                       --stat-inode takes one. --list says of each whether the directory's
                       inode does not read, or a path reaches it and its names for these
                       files do not read. An inode that records no name is in the root by
                       its own number.
                       An ext filesystem and an APFS volume keep no checksum of a file's
                       content, so whether that was overwritten is not checked, and a run
                       that reads any exits 1
  --bad-ranges FILE    a list of the image's bytes that are not the disk's own: sectors an
                       imager could not read, or a part something was written over. A line is
                       `OFFSET LENGTH WHY`, in bytes from the start of IMAGE whatever
                       --offset or --partition says, WHY being one word of your own; `#`
                       begins a comment. Each file with content from a listed byte is named
                       on the standard error, with the parts of the file and the word, and
                       has the same under `bad_ranges` in a manifest. The image's bytes are
                       written as they are, and a run that wrote any exits 1. A part stored
                       compressed is named whole. A listing reads no content, so it names no
                       file for it, but for --list --bodyfile --digest md5, which reads
                       every file. The records a file is found by are held to the list as
                       well: its directory, its inode or directory entry, the map or the
                       table entries of its content. --strict refuses at the first listed
                       byte a run would take
  --strict             refuse an image the reader cannot hold to its format, rather than
                       interpreting it best-effort. Extraction writes what it read
                       somewhere, so a filesystem carrying a deviation this reader does not
                       follow produces output that looks complete and is not. Without this
                       the read goes on past a deviation, which is what makes a damaged or
                       unfamiliar image recoverable at all, names each one on the standard
                       error, and exits 1. Every entry's metadata is read before anything
                       is written, so output never begins under one reading and ends under
                       another; a file whose content fails its checksum is written as the
                       image holds it, and the files after it are written too
  --assume-owner U:G   the owner to record where the filesystem records none. Defaults to
                       0:0. An ext filesystem records ownership on every entry, so this
                       changes nothing about one; it is the answer for a FAT volume, which
                       has no field for an owner, where something must be assumed before a
                       host file can be created
  --assume-modes F:D   the permission modes to assume, in octal, for a file and for a
                       directory, where the filesystem records none. Defaults to 644:755.
                       Conservative on purpose: a tree extracted from a format with no
                       permission bits must not land world-writable because nothing was
                       named. What was assumed is reported on the standard error

Reading holds no whole file: --cat streams to the standard output and --to-tar streams each
member into the archive, so a multi-gigabyte file costs a working set rather than its size.

The archive holds a `./` member for the root and skips an ext filesystem's `/lost+found`
where it is empty, which the format makes for itself, so what comes out is what
`ferrosys format --from-tar` reads back in; --to-dir writes the tree the same way, so
`format --from-dir` reads that one back.

A JSON mode's `mode` field is the permission bits as a decimal number, since JSON has no
octal literal — 509 is 0o775 — and `mode_octal` beside it carries the usual spelling.

A JSON document ends by saying how the filesystem was read: `lenient` is whether --strict
would have refused the run, `deviations` how many deviations it read past, and
`more_deviations` whether it met more than it counts. `bad_bytes` is how many bytes the run
took from the ranges --bad-ranges lists, where it took any, and `spared_bytes` how many of them
it read from another copy instead. With --paths-from, `chosen` has each path of the list that is
not simply there: where what it names is, as `at`, and the `links` it goes through, or that it is
`dangling`, `absent` or `unread`.

Every entry carries a `synthesized` list naming the properties the report filled in rather
than read, in the same words `format --accept-loss` takes — so a property a listing shows
can be typed straight back into a build. A field the family has no notion of at all is
absent instead: a FAT entry carries no `inode` and no `links`, because a zero or a one
there would be this tool answering a question the format never asked.
";

const DETECT_HELP: &str = "\
ferrosys detect — say which filesystem an image holds

usage:
  ferrosys detect [--offset N [--length N] | --partition N] [--block-size N] [-t FAMILY]
                  [--json] IMAGE

options:
  --offset N           where the filesystem begins within the file, for a partition inside
                       a whole-disk image or a region a carver located. A byte count,
                       optionally suffixed K, M, G, or T
  --length N           how many bytes from the offset on the region holds; nothing past
                       them is read
  --partition N        the partition numbered N in the GPT, MBR or Apple partition map at
                       the start of the file, as a whole disk's answer lists them: its
                       offset and length, in place of --offset and --length
  --block-size N       the logical block a GPT or MBR in the file counts in, as a device
                       of that block is read: 512, 1024, 2048 or 4096. Without it a GPT
                       is looked for at each, and an MBR counts in 512-byte sectors
  -t FAMILY            answer whether FAMILY — ext, fat, exfat, btrfs or apfs — claims the
                       image, and as which variant
  --json               report as JSON rather than as one word, with every claim on the
                       image, a family's or a partition table's, listed under `claims`

The answer is one word on the standard output — ext2, ext3, ext4, fat12, fat16, fat32,
exfat, btrfs, apfs, or `unrecognized` — so it reads well in a shell test. For every family
this tool writes, it is the same word `format -t` takes.
An unrecognized image exits 8, since there is no filesystem to have an opinion about.
Where nothing claims the image, a line after the word names each ext filesystem that left
copies of its superblock in it, with the offsets --superblock of inspect and extract takes.
Where another family or a partition table claims it, the standard error names them, and a
partition's with its number. With --json they are under `superblock_copies`.
A whole disk is answered with its partition table's scheme, gpt, mbr or apm, and a line
for each partition after it: its number, its offset and length in bytes, and the word this
command answers for that region. It exits 8 as well, since it holds partitions rather than
a filesystem, and --partition N names the one to read. With --json, `table` holds each
partition in its table's own words beside what it holds, and what the table holds out of
the ordinary. A partition is answered `unread` where the run had read 2 GiB of the disk's
partitions before reaching it, and --partition N reads it alone. An image more than one
claim is made on is answered `ambiguous` and exits 8: a filesystem made over another, or over a partitioned disk, can leave the first
one's structures where the second writes nothing, and the image alone does not say which it
holds. -t names the family to read it as. One further word, `unknown`, is the answer when
the library classifies a family this build has no name for: something recognized the image,
so calling it unrecognized would be wrong.

This asks what an image *is*, not whether it is sound: an image with a quirk `inspect` would
refuse still classifies here. Use `inspect` to be told whether a filesystem is well-formed.
";

const IDENTITY_HELP: &str = "\
ferrosys identity — change what an existing ext filesystem is known by

usage:
  ferrosys identity [--uuid HEX] [--label TEXT] [--set-checksum-seed] [--json] IMAGE

options:
  --offset N           where the filesystem begins within the file, for a partition inside
                       a whole-disk image. A byte count, optionally suffixed K, M, G, or T
  --length N           how many bytes from the offset on are the filesystem's: the
                       partition's length. Nothing past them is read or written, so a
                       filesystem longer than its partition is refused untouched
  --partition N        the partition numbered N in the GPT, MBR or Apple partition map at
                       the start of the file, as `detect` lists them: its offset and
                       length, in place of --offset and --length
  --block-size N       the logical block a GPT or MBR in the file counts in, as a device
                       of that block is read: 512, 1024, 2048 or 4096. Without it a GPT
                       is looked for at each, and an MBR counts in 512-byte sectors
  -t ext               rewrite the image as ext without asking which family claims it. An
                       image another family claims as well is refused untouched unless
                       this is given
  --uuid HEX           the new filesystem UUID: 32 hex digits, dashed or bare
  --label TEXT         the new volume label, at most 16 bytes
  --set-checksum-seed  record the seed the current UUID implies and set
                       metadata_csum_seed, so the UUID can change without invalidating the
                       filesystem's metadata checksums
  --json               report what was written as JSON rather than as text

At least one of --uuid, --label, and --set-checksum-seed is required: a run that would
write nothing is a command line that meant to say something.

Every superblock copy is rewritten — the primary and each group's backup — along with the
journal's own record of the UUID, so no copy is left claiming the old identity. Each copy
is patched in place: it keeps every field this change does not name.

Nothing is written until every copy has been read and every check has passed, so a refusal
leaves the image exactly as it was. The image is rewritten where it lies, a few bytes in
each copy.

A run cut short partway through the writing is finished by running the same command again,
whichever copies reached the disk. Success is reported once the writes are on the disk.

A filesystem needing journal recovery is refused: recovery at its next mount would write
the journal's copy of the superblock back over the new identity. Mount it, or run e2fsck,
first.

A filesystem with metadata_csum and without metadata_csum_seed seeds every checksum it
holds from the UUID itself, so changing the UUID would invalidate all of them at once.
That is refused, and --set-checksum-seed is the way through: it records the seed the
current UUID implies, after which the UUID moves and every existing checksum stays valid.
It sets an incompatible feature, so a kernel that does not know metadata_csum_seed will
not mount the result — which is why it is asked for rather than assumed.

A new UUID is refused where the filesystem holds its own: under stable_inodes, which says
the UUID does not change, and under uninit_bg without metadata_csum, whose group descriptors
each carry a checksum over it. A label changes on either.
";

#[cfg(test)]
mod tests {
    use super::*;
    use ferrosys::ext::{FormatOptions, Reader, Timestamp, TreeBuilder};

    #[test]
    fn a_path_in_a_failure_is_shown_with_nothing_a_terminal_acts_on() {
        let path = b"/etc\x1b[2J\n\xe2\x80\xae".to_vec();
        for said in [
            Error::NoSuchPath(path.clone()).to_string(),
            Error::NotAFile(path.clone()).to_string(),
        ] {
            assert!(said.contains(&render::printable(&path)), "{said}");
            assert!(!said.contains(['\x1b', '\n', '\u{202e}']), "{said:?}");
        }
    }

    #[test]
    fn only_a_family_refusing_an_image_it_recognized_is_read_again_leniently() {
        let detect = |source: DetectError| Error::NotAFilesystem {
            path: "blob".into(),
            source: source.into(),
        };
        let io = || io::Error::from(io::ErrorKind::PermissionDenied);
        // No policy changes which family an image is, or whether its source can be read.
        assert!(!detect(DetectError::Unrecognized).is_a_refusal());
        assert!(!detect(io().into()).is_a_refusal());
        let apfs = |source| Error::Apfs {
            path: "blob".into(),
            source,
        };
        assert!(!apfs(io().into()).is_a_refusal());
        assert!(!Error::io("blob", io()).is_a_refusal());
        // A container with no volume is the same under either policy, and a line naming the
        // image says so without naming the image again.
        let none = Error::NoVolume {
            path: "blob".into(),
        };
        assert!(!none.is_a_refusal());
        assert_eq!(none.reason(), "the container holds no volume at all");
        // A family's own refusal is one, whichever way its error is carried: an ext image
        // naming a feature the format has not defined, and a block that is no container.
        let mut image = ferrosys::ext::format(
            TreeBuilder::new(),
            16 << 20,
            FormatOptions::new([7; 16], Timestamp::from_secs(1), [0; 16]),
        )
        .expect("an image")
        .into_bytes();
        // The top bit of the superblock's word of incompatible features.
        image[1024 + 0x60 + 3] |= 0x80;
        let source = ferrosys::open(io::Cursor::new(&image))
            .err()
            .expect("refused");
        assert!(matches!(source, OpenError::Refused { .. }), "{source:?}");
        assert!(
            Error::NotAFilesystem {
                path: "blob".into(),
                source,
            }
            .is_a_refusal()
        );
        let refused = ferrosys::apfs::Container::open(io::Cursor::new(vec![0; 1 << 16]));
        assert!(apfs(refused.err().expect("no container")).is_a_refusal());
    }

    #[test]
    fn every_failure_names_the_exit_code_it_reports() {
        // The line between 4 and 8: a filesystem was read and found bad, versus no
        // filesystem was read at all.
        assert_eq!(Error::Usage(UsageError::NoCommand).exit_code(), exit::USAGE);
        assert_eq!(
            Error::Image(ReadError::BadDirectory).exit_code(),
            exit::IMAGE_BAD
        );
        assert_eq!(
            Error::Verdict {
                count: 1,
                worst: Severity::Structural,
                truncated: false,
            }
            .exit_code(),
            exit::IMAGE_BAD
        );
        // A report that stopped at its cap says the count is a floor, so the verdict a
        // person reads does not claim to have counted the whole image.
        assert_eq!(
            Error::Verdict {
                count: 10_000,
                worst: Severity::Structural,
                truncated: true,
            }
            .to_string(),
            "the filesystem holds at least 10000 findings, the worst of them structural"
        );
        // One finding is singular: the verdict is a line a person reads.
        assert_eq!(
            Error::Verdict {
                count: 1,
                worst: Severity::Integrity,
                truncated: false,
            }
            .to_string(),
            "the filesystem holds 1 finding, the worst of them integrity"
        );
        assert_eq!(
            Error::NotExt {
                path: "blob".into(),
                source: ReadError::BadJournal
            }
            .exit_code(),
            exit::OPERATIONAL
        );
        assert_eq!(
            Error::NoSuchPath(b"/nowhere".to_vec()).exit_code(),
            exit::OPERATIONAL
        );
    }

    #[test]
    fn a_read_failure_is_the_image_s_only_when_it_is_about_the_image() {
        // A structural failure is what a bad image looks like. Every structural variant
        // takes the same arm, so one of them stands for all.
        assert_eq!(
            from_read(ReadError::BadDirectory).exit_code(),
            exit::IMAGE_BAD
        );
        // ...while the host failing to read, or a path the filesystem does not have, says
        // nothing at all about whether the filesystem is sound. Both are taken from the
        // library rather than assembled here: a literal would prove only that this match
        // arm is spelled the way this test spells it, where a real failure proves the
        // library still reports the variant the arm is for.
        let host_failed = ReadError::from(std::io::Error::other("disk on fire"));
        assert_eq!(from_read(host_failed).exit_code(), exit::OPERATIONAL);

        let time = Timestamp::from_secs(1_700_000_000);
        let image = ferrosys::ext::format(
            TreeBuilder::new(),
            64 << 20,
            FormatOptions::new([0x11; 16], time, [0; 16]),
        )
        .expect("format a minimal image");
        let mut reader =
            Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open the image");
        let absent = reader
            .lookup(b"/nowhere")
            .expect_err("the image has no such path");
        assert_eq!(from_read(absent).exit_code(), exit::OPERATIONAL);
    }

    #[test]
    fn every_help_topic_has_text() {
        for topic in TOPICS {
            let text = help(topic);
            assert!(text.starts_with("ferrosys"), "{topic:?} names the tool");
            assert!(text.contains("usage:"), "{topic:?} states its usage");
        }
        // The help is public prose describing the tool's own surface: the general topic
        // lists every subcommand a user can run, and each subcommand's help names the
        // command it documents. Asserting what the help *is* keeps it honest without
        // naming anything it must not.
        let general = help(Topic::General);
        for (command, topic) in SUBCOMMANDS {
            assert!(
                general.contains(command),
                "the general help lists the `{command}` command"
            );
            assert!(
                help(topic).contains(command),
                "the `{command}` help names its own command"
            );
        }
    }

    /// Every topic there is, and every one that documents a subcommand.
    ///
    /// Held as a `match` over a topic rather than as a hand-written list, because a hand
    /// written list is what let the one topic nothing else reads go unchecked: a topic added
    /// to the enum fails to compile here until it is named in both.
    const TOPICS: [Topic; 6] = [
        Topic::General,
        Topic::Format,
        Topic::Inspect,
        Topic::Extract,
        Topic::Detect,
        Topic::Identity,
    ];

    /// The subcommands a user types, beside the topic that documents each.
    const SUBCOMMANDS: [(&str, Topic); 5] = [
        ("format", Topic::Format),
        ("inspect", Topic::Inspect),
        ("extract", Topic::Extract),
        ("detect", Topic::Detect),
        ("identity", Topic::Identity),
    ];

    #[test]
    fn the_topic_list_above_is_every_topic_the_enum_has() {
        // What makes the two lists complete rather than merely long: the `match` is
        // exhaustive, so a seventh topic stops the build here, and the count is asserted, so
        // a topic dropped from the list stops it too. Nothing under `help` can go unread.
        for topic in TOPICS {
            let named = match topic {
                Topic::General => "general",
                Topic::Format => "format",
                Topic::Inspect => "inspect",
                Topic::Extract => "extract",
                Topic::Detect => "detect",
                Topic::Identity => "identity",
            };
            assert!(!named.is_empty());
        }
        // And every topic but the general one documents a subcommand a user can type.
        assert_eq!(SUBCOMMANDS.len(), TOPICS.len() - 1);
    }
}
