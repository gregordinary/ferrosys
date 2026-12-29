//! Image detection: read an image and report which filesystem family it holds.
//!
//! [`detect`] reads an image's on-disk identity and returns the [`Filesystem`] family it
//! advertises, matched against the backends this build compiles in. It is the crate's
//! family-agnostic entry point, above whichever family answers it. To read an image's
//! contents, open the matching family's reader directly.
//!
//! Every compiled-in family is asked, and [`detect_all`] answers with each one that claims
//! the image. A filesystem formatted over another can leave the first one's structures where
//! the second writes nothing, so two claims are a source that does not say on its own which
//! filesystem it holds: [`detect`] refuses it as [`DetectError::Ambiguous`], naming both, and
//! the caller names the family to read, which [`detect_as`] asks alone. A medium that held a
//! btrfs and was formatted as exFAT is one such source (observed, with the pinned
//! `mkfs.exfat` at every size tried): the btrfs superblock at 64 KiB outlives the format, and
//! each filesystem's own checker accepts the image.
//!
//! # A whole disk
//!
//! A region may hold a partition table where a filesystem would be: a whole disk, whose
//! filesystems are in its partitions. The table is asked as every family is, by
//! [`partition::locate_with`](crate::partition::locate_with) over the same region, and a table
//! that reads is a claim beside the families'. Where it is the only one, [`detect`] answers
//! [`DetectError::Partitioned`], carrying the table, and each partition's offset and length are
//! the region to detect its filesystem in. Where a family or a second table claims the region as
//! well, the answer is [`DetectError::Ambiguous`], naming every claim. A btrfs superblock written
//! before a disk was partitioned can outlive the table written in front of it, and then the
//! region holds the structures of two things, and the caller says which it reads.
//!
//! A filesystem formatted over a whole partitioned disk can leave the GPT's backup header in the
//! last block, with its own boot sector where the protective MBR was. A GPT read with no MBR in
//! sector 0 (an anomaly of kind [`SectorZero`](crate::partition::AnomalyKind::SectorZero)) is
//! therefore no claim where a family claims the region, and the filesystem is the answer. Where
//! no family claims it, the GPT does, so a disk whose first sectors were zeroed is still
//! answered with its partitions.
//!
//! A table's structures that refuse to read claim nothing here, and
//! [`partition::locate_with`](crate::partition::locate_with) says what they are and why.
//!
//! Detection is deliberately more forgiving than reading. A classifier answers "what is
//! this", and an image that is recognizably ext but not conformant is still ext — so a
//! quirk that a strict read refuses is not allowed to turn into "unrecognized", which
//! would be the one answer that is certainly wrong.
//!
//! # The order families are listed in
//!
//! The list is hardcoded and short, but the *rule* that orders it is written down so a
//! family inserts itself mechanically rather than by argument:
//!
//! - **Tier 1** is a family whose images carry a distinctive multi-byte magic at a fixed
//!   offset.
//! - **Tier 2** is a family whose magic is weak enough to collide with something else, or
//!   that has none at all. Such a family is classified only by checking a whole header for
//!   internal consistency, and it is listed after every tier-1 family.
//!
//! The order is the order claims are listed in and nothing more: every family is asked, so
//! no claim stands in for another, and a false positive in either tier is a second claim
//! that refuses the image rather than one that silently names it.

use std::io::{Read, Seek};

use crate::io::ReadSeek;

/// The filesystem family an image holds, as [`detect`] classifies it.
///
/// This is the family-agnostic result of detection. Each variant names one family and
/// carries that family's own sub-classification.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Filesystem {
    /// An ext filesystem, labeled by the [`Profile`](crate::ext::Profile) its feature
    /// words classify to — ext2, ext3, or ext4.
    #[cfg(feature = "ext")]
    Ext(crate::feature::Profile),
    /// A FAT filesystem, labeled by the [`FatType`](crate::fat::FatType) its cluster count
    /// derives to — FAT12, FAT16, or FAT32. Nothing in a FAT image records which of the
    /// three it is, so this is computed rather than read.
    #[cfg(feature = "fat")]
    Fat(crate::fat::FatType),
    /// An exFAT filesystem.
    ///
    /// The variant carries nothing because the family has nothing to sub-classify: there is
    /// one revision of the format, a volume records it, and every volume in circulation
    /// records the same one. Where the other two families compute a label the image does not
    /// hold, this one has no label to compute.
    #[cfg(feature = "exfat")]
    ExFat,
    /// A btrfs filesystem.
    ///
    /// The variant carries nothing, because the family has nothing to sub-classify. Everything
    /// that varies between two btrfs filesystems — which features are on, how large a node is,
    /// how many subvolumes there are — is a property read out of the superblock rather than a
    /// label detection could compute from it.
    #[cfg(feature = "btrfs")]
    Btrfs,
    /// An APFS container.
    ///
    /// The variant carries nothing, because what varies between two containers — how many
    /// volumes they hold, what each is called, which features each carries — is read out of
    /// the container rather than a label detection could compute from its first block.
    #[cfg(feature = "apfs")]
    Apfs,
}

#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
impl Filesystem {
    /// The family this classification is of.
    #[must_use]
    pub const fn family(self) -> crate::finding::Family {
        match self {
            #[cfg(feature = "ext")]
            Filesystem::Ext(_) => crate::finding::Family::Ext,
            #[cfg(feature = "fat")]
            Filesystem::Fat(_) => crate::finding::Family::Fat,
            #[cfg(feature = "exfat")]
            Filesystem::ExFat => crate::finding::Family::ExFat,
            #[cfg(feature = "btrfs")]
            Filesystem::Btrfs => crate::finding::Family::Btrfs,
            #[cfg(feature = "apfs")]
            Filesystem::Apfs => crate::finding::Family::Apfs,
        }
    }
}

impl Filesystem {
    /// The word this classification is named by: the finer one where the family has one —
    /// `ext4`, `fat32` — and the family's own otherwise. A build with no family has no
    /// classification to name.
    fn word(self) -> &'static str {
        match self {
            #[cfg(feature = "ext")]
            Filesystem::Ext(profile) => profile.as_str(),
            #[cfg(feature = "fat")]
            Filesystem::Fat(fat_type) => fat_type.as_str(),
            #[cfg(any(feature = "exfat", feature = "btrfs", feature = "apfs"))]
            other => other.family().as_str(),
        }
    }
}

/// Where to look for a filesystem, and anything else detection needs to be told.
///
/// Every input to [`detect_with`] is a field here rather than a parameter, so an input
/// detection grows arrives as a field a caller may ignore.
///
/// ```
/// # use ferrosys::DetectOptions;
/// // The filesystem in a 16 MiB partition that begins one mebibyte into a whole-disk image.
/// let options = DetectOptions::new().base(1 << 20).len(16 << 20);
/// # let _ = options;
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct DetectOptions {
    /// Byte offset within the source at which the filesystem begins — zero for a bare
    /// image, the partition's start for one inside a disk image, and wherever a carver
    /// located a candidate region.
    ///
    /// Offset is a first-class concept everywhere a filesystem is read, and it is one here
    /// for the same reason: the question detection answers is "what is at this location",
    /// which a classifier fixed to the start of its source cannot be asked.
    pub base: u64,
    /// How many bytes from [`base`](Self::base) on the region holds, or `None` for every byte
    /// to the source's end — the same region
    /// [`OpenOptions::len`](crate::OpenOptions::len) names to a reader.
    ///
    /// Detection reads through the region alone: the source ends at the region's end, so no
    /// byte past it is read as the filesystem's.
    pub len: Option<u64>,
    /// The logical block a GPT or an MBR in the region counts in, or `None` to look for a GPT
    /// under each [`LogicalBlock`](crate::partition::LogicalBlock) and count an MBR in 512-byte
    /// sectors. A filesystem records its own block, so no family reads this.
    pub block_size: Option<crate::partition::LogicalBlock>,
}

impl DetectOptions {
    /// Detect at the start of the source.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base: 0,
            len: None,
            block_size: None,
        }
    }

    /// Detect a filesystem that begins `base` bytes into the source.
    #[must_use]
    pub const fn base(mut self, base: u64) -> Self {
        self.base = base;
        self
    }

    /// Detect a filesystem within the `len` bytes from its [`base`](Self::base) on.
    #[must_use]
    pub const fn len(mut self, len: u64) -> Self {
        self.len = Some(len);
        self
    }

    /// Read a GPT or an MBR in the region in `block`-byte logical blocks, as a device of that
    /// block is read.
    #[must_use]
    pub const fn block_size(mut self, block: crate::partition::LogicalBlock) -> Self {
        self.block_size = Some(block);
        self
    }
}

/// A failure detecting the filesystem in an image.
///
/// Detection answers which family an image holds, not what a specific family's reader
/// makes of it, so its failures are a classifier's: the source could not be read, or it
/// holds no one filesystem — nothing claims it, a partition table does, or more than one
/// claim is made. A family's own reader reports the detail behind an unrecognized image.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DetectError {
    /// The source could not be read or sought.
    /// Carried as [`TreeError::Io`](crate::TreeError::Io) describes, which is where the rule
    /// this crate records an i/o failure by is written out: the kind beside the message, so a
    /// caller tells a truncated image from an environment failure without matching on text.
    #[error("i/o error: {message}")]
    #[non_exhaustive]
    Io {
        /// How the underlying [`std::io::Error`] classified itself.
        kind: std::io::ErrorKind,
        /// The error rendered as text, for a message a person reads.
        message: String,
    },
    /// The source is not a filesystem any family this build compiles in recognizes.
    ///
    /// The message names each family the build leaves out with the Cargo feature that compiles
    /// it, so a build that recognizes no image of a family it was never given says how to get
    /// one that does.
    #[error(
        "unrecognized filesystem: no compiled-in family claims this image{}",
        FamiliesLeftOut
    )]
    Unrecognized,
    /// The image is a whole disk: a partition table claims it, and no compiled-in family does.
    ///
    /// The table is what [`partition::locate_with`](crate::partition::locate_with) reads over
    /// the same region. Each of its partitions is a region of its own, and the filesystem in one
    /// is detected or opened with [`DetectOptions::base`] and [`DetectOptions::len`] set to the
    /// partition's offset and length.
    #[error(
        "a partition table claims this image, and no filesystem does; {}",
        .table
    )]
    #[non_exhaustive]
    Partitioned {
        /// The table, with every partition it lists.
        table: crate::partition::Table,
    },
    /// More than one claim is made: by two families, by a family and a partition table, or by
    /// two tables, each finding its own structures where it looks for them, so the source alone
    /// does not say what it holds. A caller that knows which filesystem the image holds opens
    /// that family's reader, and one that knows it is a disk names a partition's region from a
    /// table listed here.
    #[error("{}", Claims(.families, .tables))]
    #[non_exhaustive]
    Ambiguous {
        /// Every family that claims the image, in the order [`detect_all`] lists them.
        families: Vec<Filesystem>,
        /// Every partition table that claims the image, each with every partition it lists.
        tables: Vec<crate::partition::Table>,
    },
    /// The one family asked does not claim the image: what it holds, if anything, is another
    /// filesystem. A statement about the question, and none about the image.
    #[error("no {} filesystem claims this image", .family.as_str())]
    #[non_exhaustive]
    NotClaimed {
        /// The family that was asked.
        family: crate::finding::Family,
    },
}

/// The claims of an ambiguous image, as a sentence lists them — `ext4 and btrfs`, `fat32 and
/// gpt` — followed by each table's partitions as its [`Display`](std::fmt::Display) writes them.
struct Claims<'a>(&'a [Filesystem], &'a [crate::partition::Table]);

impl std::fmt::Display for Claims<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Claims(families, tables) = *self;
        let words: Vec<&str> = families
            .iter()
            .map(|family| family.word())
            .chain(tables.iter().map(|table| table.scheme.as_str()))
            .collect();
        write!(f, "{} each claim this image", Words(&words))?;
        for table in tables {
            write!(f, "; {table}")?;
        }
        Ok(())
    }
}

/// Words as a sentence lists them: `ext4`, `ext4 and btrfs`, `fat32, gpt and apm`.
pub(crate) struct Words<'a>(pub(crate) &'a [&'a str]);

impl std::fmt::Display for Words<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, word) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str(if at + 1 == self.0.len() {
                    " and "
                } else {
                    ", "
                })?;
            }
            f.write_str(word)?;
        }
        Ok(())
    }
}

/// Every family's Cargo feature, the name a person knows the family by, and whether this build
/// compiles it.
const FAMILY_FEATURES: [(&str, &str, bool); 5] = [
    ("ext", "ext2, ext3 and ext4", cfg!(feature = "ext")),
    ("fat", "FAT12, FAT16 and FAT32", cfg!(feature = "fat")),
    ("exfat", "exFAT", cfg!(feature = "exfat")),
    ("btrfs", "btrfs", cfg!(feature = "btrfs")),
    ("apfs", "APFS", cfg!(feature = "apfs")),
];

/// The clause [`DetectError::Unrecognized`] ends with: each family this build leaves out, and
/// the feature that compiles it. It writes nothing in a build carrying every family.
struct FamiliesLeftOut;

impl std::fmt::Display for FamiliesLeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (feature, family, _) in FAMILY_FEATURES.iter().filter(|(_, _, compiled)| !compiled) {
            write!(f, "; the `{feature}` feature compiles {family}")?;
        }
        Ok(())
    }
}

crate::io::io_error!(DetectError);

/// Detect the filesystem family at the start of an image.
///
/// Sugar for [`detect_with`] under the default [`DetectOptions`]. For a filesystem that
/// begins somewhere other than the start of the source — a partition, or a region a carver
/// located — name where with [`DetectOptions::base`].
///
/// # Errors
///
/// As [`detect_with`].
pub fn detect<R: Read + Seek>(src: R) -> Result<Filesystem, DetectError> {
    detect_with(src, &DetectOptions::new())
}

/// Detect the filesystem family an image holds under `options`.
///
/// Reads the image's on-disk identity at [`DetectOptions::base`] and returns the
/// [`Filesystem`] the compiled-in families classify it to. To read the image's contents,
/// open the matching family's reader over the same source at the same offset.
///
/// Classification is lenient: an image whose on-disk identity is readable is classified
/// even where a strict read of it would be refused, because the two questions are
/// different. Whether a filesystem is *sound* is what a family's reader and its scan
/// answer; whether it *is one* is this, and answering "unrecognized" for a real filesystem
/// with an unfamiliar feature bit would be the one answer that is certainly wrong.
///
/// An ext filesystem's variant is the one the superblock on disk states. Where the filesystem
/// needs recovery, its journal may hold a later superblock, with features of a later variant:
/// a reader replays it, and answers for the filesystem the replay leaves.
///
/// # Errors
///
/// - [`DetectError::Io`] when the source cannot be read.
/// - [`DetectError::Unrecognized`] when nothing recognizes the image.
/// - [`DetectError::Partitioned`] when a partition table claims it and no family does.
/// - [`DetectError::Ambiguous`] when more than one claim is made, of families or tables.
pub fn detect_with<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Filesystem, DetectError> {
    let mut claims = claimants(&mut src, options)?;
    if claims.families.len() == 1 && claims.tables.is_empty() {
        return Ok(claims.families.remove(0));
    }
    Err(claims.refusal())
}

/// Every filesystem family that claims the image under `options`, in the order the module
/// documentation sets out.
///
/// Each family is asked as [`detect_with`] asks it, and each that claims the image is
/// listed. A partition table is asked as well, and is not a family, so it is not listed here:
/// where a table claims the image beside a family, [`detect_with`] names both. Where nothing
/// claims it by its own first structures, family or table, a btrfs is asked for by a later
/// copy of its superblock, which outlives the filesystem it was written for and so is evidence
/// of what the image holds only where nothing else is.
///
/// # Errors
///
/// [`DetectError::Io`] when the source cannot be read. Where no family claims the image, the
/// error is the one [`detect_with`] answers: [`DetectError::Unrecognized`] where nothing does,
/// [`DetectError::Partitioned`] where a table does, and [`DetectError::Ambiguous`] where two
/// tables do. The list handed back holds at least one family.
pub fn detect_all<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Vec<Filesystem>, DetectError> {
    let claims = claimants(&mut src, options)?;
    if claims.families.is_empty() {
        return Err(claims.refusal());
    }
    Ok(claims.families)
}

/// Everything that claims a region: each family, and each partition table.
struct Claimants {
    families: Vec<Filesystem>,
    tables: Vec<crate::partition::Table>,
}

impl Claimants {
    /// What a region is answered with where its claims are other than one family's alone.
    fn refusal(mut self) -> DetectError {
        match (self.families.len(), self.tables.len()) {
            (0, 0) => DetectError::Unrecognized,
            (0, 1) => DetectError::Partitioned {
                table: self.tables.remove(0),
            },
            _ => DetectError::Ambiguous {
                families: self.families,
                tables: self.tables,
            },
        }
    }
}

/// Ask every compiled-in family and the partition tables whether they claim the region
/// `options` names, in the order the module documentation sets out.
fn claimants(src: &mut dyn ReadSeek, options: &DetectOptions) -> Result<Claimants, DetectError> {
    #[allow(unused_mut)]
    let mut claims = Vec::new();
    // Every probe reads through the region, so a family measuring its source measures the
    // region and none reads past it.
    let mut src = crate::io::Bounded::new(src, options.base, options.len);

    // Tier 1: every family whose images carry a distinctive multi-byte magic at a fixed
    // offset.
    #[cfg(feature = "ext")]
    claims.extend(ext_claim(&mut src, options)?);

    // exFAT is in this tier on a magic that is not exclusively its own, which is the
    // exception the tier's rule has to name: `"EXFAT   "` sits at the offset a FAT boot
    // sector keeps eight bytes of arbitrary OEM text at, so the claim is the magic *and* the
    // 53 bytes the format requires to be zero — bytes a FAT parameter block uses and cannot
    // leave empty.
    #[cfg(feature = "exfat")]
    claims.extend(crate::exfat::claim(&mut src, options)?);

    // btrfs is in this tier unambiguously: `_BHRfS_M` is eight bytes 64 kibibytes into the
    // filesystem, at an offset no other format here puts anything at, and the superblock
    // carrying it also carries a checksum over itself — so the claim is the format's own
    // answer rather than a signature that might be a coincidence.
    #[cfg(feature = "btrfs")]
    claims.extend(crate::btrfs::claim(&mut src, options)?);

    // APFS is in this tier on a four-byte magic at offset 32 of the first block, an offset a
    // FAT boot sector keeps its 32-bit sector count at, so one FAT volume size spells it. The
    // claim is the magic and either the checksum every APFS object carries over its block, or,
    // where block zero's does not cover it, a whole checkpoint in the descriptor area block zero
    // names, which is what a lenient open reads through. A sector count that happens to spell
    // the magic makes neither hold.
    #[cfg(feature = "apfs")]
    claims.extend(crate::apfs::claim(&mut src, options)?);

    // Tier 2: every family whose magic is weak enough to collide, or that has none at all,
    // and which is therefore classified only by checking a whole header for internal
    // consistency.
    //
    // FAT is here because its only fixed marker is the boot signature, which every bootable
    // sector ever written carries.
    #[cfg(feature = "fat")]
    claims.extend(crate::fat::claim(&mut src, options)?);

    // A partition table, a claim beside the families' as the module documentation's whole
    // disk sets out: a GPT with no MBR in front of it only where no family claims the region.
    let mut tables = tables(&mut src, options)?;
    if !claims.is_empty() {
        tables.retain(|table| {
            !table
                .anomalies
                .iter()
                .any(|a| a.kind == crate::partition::AnomalyKind::SectorZero)
        });
    }

    // Asked last and only here, where nothing has claimed the image by its own first
    // structures: no family, and no table.
    #[cfg(feature = "btrfs")]
    if claims.is_empty() && tables.is_empty() {
        claims.extend(crate::btrfs::claim_through_copies(&mut src, options)?);
    }

    Ok(Claimants {
        families: claims,
        tables,
    })
}

/// Every partition table that claims the region `options` names: the one
/// [`partition::locate_with`](crate::partition::locate_with) reads, or each of those it refuses
/// as two claims.
///
/// A table claims the region only where it reads. Structures that refuse to — both of a GPT's
/// headers failing, a map in a form this build does not read, a count past its bound — claim
/// nothing, as a family's structures that are not its own claim nothing.
fn tables(
    src: &mut dyn ReadSeek,
    options: &DetectOptions,
) -> Result<Vec<crate::partition::Table>, DetectError> {
    use crate::partition::LocateError;
    match crate::partition::locate_in(src, options) {
        Ok(table) => Ok(vec![table]),
        Err(LocateError::Ambiguous { tables }) => Ok(tables),
        Err(LocateError::Io { kind, message }) => Err(DetectError::Io { kind, message }),
        Err(
            LocateError::NoTable
            | LocateError::Malformed { .. }
            | LocateError::Unsupported { .. }
            | LocateError::LimitExceeded { .. },
        ) => Ok(Vec::new()),
    }
}

/// What `family` classifies the image as, where it claims it, whatever the others make of it.
///
/// The family is asked as [`detect_all`] asks it. A btrfs is asked by its first structures and
/// then by a later copy of its superblock, which [`detect_all`] asks only where no family
/// claims the image: a caller naming the family is asking whether one is there at all.
///
/// # Errors
///
/// [`DetectError::Io`] when the source cannot be read, and [`DetectError::NotClaimed`] when
/// `family` does not claim the image.
pub fn detect_as<R: Read + Seek>(
    family: crate::finding::Family,
    mut src: R,
    options: &DetectOptions,
) -> Result<Filesystem, DetectError> {
    claimed_by(family, &mut src, options)
}

/// [`detect_as`], over a source by what is asked of it.
#[cfg_attr(
    not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )),
    allow(unused_variables, unused_mut, unreachable_code)
)]
fn claimed_by(
    family: crate::finding::Family,
    src: &mut dyn ReadSeek,
    options: &DetectOptions,
) -> Result<Filesystem, DetectError> {
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    let mut src = crate::io::Bounded::new(src, options.base, options.len);
    let claim: Option<Filesystem> = match family {
        #[cfg(feature = "ext")]
        crate::finding::Family::Ext => ext_claim(&mut src, options)?,
        #[cfg(feature = "fat")]
        crate::finding::Family::Fat => crate::fat::claim(&mut src, options)?,
        #[cfg(feature = "exfat")]
        crate::finding::Family::ExFat => crate::exfat::claim(&mut src, options)?,
        #[cfg(feature = "btrfs")]
        crate::finding::Family::Btrfs => match crate::btrfs::claim(&mut src, options)? {
            Some(claim) => Some(claim),
            None => crate::btrfs::claim_through_copies(&mut src, options)?,
        },
        #[cfg(feature = "apfs")]
        crate::finding::Family::Apfs => crate::apfs::claim(&mut src, options)?,
    };
    claim.ok_or(DetectError::NotClaimed { family })
}

/// Whether the ext family claims the image, and as what.
///
/// `Ok(None)` is "not ours"; an I/O failure is the source's rather than the image's and
/// stops detection rather than moving on, since every later probe would fail the same way.
///
/// Running out of source is the exception, and it has to be: this probe reads 1024 bytes at
/// `base + 1024`, and a source shorter than that is not a source that failed — it is a source
/// with no ext superblock in it. A later probe reading less may still recognize what it
/// holds, and a carved FAT fragment of one sector is exactly that shape, so an end of file
/// here is "not ours" rather than an answer for every family.
///
/// A lenient open is what asks the question first: an image whose superblock reads is ext,
/// whatever a strict read would go on to refuse about it. Where even that open refuses the
/// image, the superblock's own header answers ([`ext_signature`]): a superblock carrying the
/// magic and a consistent header is an ext filesystem with a fault in it, and saying so is
/// what lets the open or a scan name the fault.
///
/// A journal that needs recovery is left as it is. The answer is the superblock's own, and a
/// log is as long as whoever formatted the filesystem made it.
#[cfg(feature = "ext")]
fn ext_claim<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Option<Filesystem>, DetectError> {
    use crate::policy::ReadPolicy;
    use crate::read::{JournalRecovery, OpenOptions, ReadError, Reader};

    // The superblock's own bytes, read before the open takes the source, for the case where
    // the open refuses them.
    let signature = match crate::io::offset_of(options.base, 1, 1024) {
        Some(at) => crate::io::read_exact_at(&mut src, at, crate::ondisk::SuperBlock::SIZE)
            .ok()
            .and_then(|bytes| ext_signature(&bytes)),
        None => None,
    };
    let mut open = OpenOptions::new()
        .base(options.base)
        .policy(ReadPolicy::Lenient)
        .recovery(JournalRecovery::AsOnDisk);
    open.common.len = options.len;
    match Reader::open_with(src, &open) {
        Ok(reader) => Ok(Some(Filesystem::Ext(reader.profile()))),
        // A layout only ext4 writes, which the reader names rather than reads: the superblock
        // read, so the image is ext4 all the same.
        Err(ReadError::UnsupportedLayout { .. }) => {
            Ok(Some(Filesystem::Ext(crate::feature::Profile::Ext4)))
        }
        Err(ReadError::Io {
            kind: std::io::ErrorKind::UnexpectedEof,
            ..
        }) => Ok(signature.map(Filesystem::Ext)),
        Err(ReadError::Io { kind, message }) => Err(DetectError::Io { kind, message }),
        Err(_) => Ok(signature.map(Filesystem::Ext)),
    }
}

/// The profile of the ext superblock in `bytes`, where they carry one's signature: the
/// magic, and the header fields a superblock of any revision holds to one value or a small
/// set of them.
///
/// The magic alone is two bytes, which other data spells by chance. So the claim also holds
/// the block-size shift to the seven sizes the format has, the first data block to the
/// values a block size gives it, and each per-group count to being present (documented, the
/// ext4 Super Block page). A superblock passing all
/// of that and failing a later check — an inode total that disagrees with its groups, a
/// descriptor size no table uses — is an ext filesystem that is damaged, and is classified
/// by the feature words it carries.
#[cfg(feature = "ext")]
fn ext_signature(bytes: &[u8]) -> Option<crate::feature::Profile> {
    use crate::feature::{Compat, FeatureSet, Incompat, Profile, RoCompat};

    let sb = crate::ondisk::SuperBlock::read_from(bytes).ok()?;
    if sb.log_block_size > 6 {
        return None;
    }
    if sb.blocks_per_group == 0 || sb.inodes_per_group == 0 {
        return None;
    }
    let block_size = 1024u32 << sb.log_block_size;
    // Block 0 holds the superblock at every block size but the smallest, where block 1
    // does; a `bigalloc` filesystem counts from its first cluster, which is block 0.
    let first = u32::from(block_size == 1024);
    if sb.first_data_block != first && sb.first_data_block != 0 {
        return None;
    }
    Some(Profile::of(FeatureSet {
        compat: Compat::from_bits(sb.feature_compat),
        incompat: Incompat::from_bits(sb.feature_incompat),
        ro_compat: RoCompat::from_bits(sb.feature_ro_compat),
        block_size,
        inode_size: sb.inode_size,
    }))
}

/// What the family-agnostic root answers on its own.
///
/// The base build — no family compiled in — is a configuration a consumer can select, and
/// every other test in this crate builds its fixtures with the ext formatter, so without
/// this the root would only ever be *compiled* without its families and never run. These
/// cases need no image, which is what lets them run in both builds.
#[cfg(test)]
mod agnostic_tests {
    use super::{DetectError, DetectOptions, FAMILY_FEATURES, detect, detect_all};
    use crate::partition::tests::{Failing, Gpt, apm_beside_mbr, apm_disk, mbr_disk};
    use crate::partition::{LocateError, locate};
    use std::io::Cursor;

    #[test]
    fn an_unrecognized_image_names_each_family_the_build_leaves_out() {
        let message = DetectError::Unrecognized.to_string();
        assert!(
            message.starts_with("unrecognized filesystem: no compiled-in family claims this image"),
            "{message}"
        );
        for (feature, family, compiled) in FAMILY_FEATURES {
            assert_eq!(
                message.contains(&format!("`{feature}` feature")),
                !compiled,
                "{message}"
            );
            assert_eq!(message.contains(family), !compiled, "{message}");
        }
        if FAMILY_FEATURES.iter().all(|(_, _, compiled)| *compiled) {
            assert_eq!(
                message,
                "unrecognized filesystem: no compiled-in family claims this image"
            );
        }
    }

    /// A whole disk is answered with its table, whichever families the build carries: the table
    /// is the substrate's to read, and none of these disks is any family's.
    #[test]
    fn a_partitioned_disk_is_answered_with_its_table() {
        for disk in [
            mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (3, 0x0C, 4096, 2048)]),
            Gpt::new(512, 4 << 20, &[(1, 2048, 4095, "root")]).build(),
            Gpt::new(4096, 4 << 20, &[(2, 256, 511, "root")]).build(),
            apm_disk(4 << 20, &[(b"Apple_HFS", b"disk", 2048, 2048)]),
        ] {
            let table = locate(Cursor::new(&disk)).expect("the fixture is a table");
            let partitioned = DetectError::Partitioned { table };
            assert_eq!(detect(Cursor::new(&disk)), Err(partitioned.clone()));
            // Listing families, which a table is not, the answer is the same refusal.
            assert_eq!(
                detect_all(Cursor::new(&disk), &DetectOptions::new()),
                Err(partitioned)
            );
        }

        // The message names each partition's region, which is what a caller reads it for.
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (3, 0x0C, 4096, 2048)]);
        assert_eq!(
            detect(Cursor::new(&disk)).unwrap_err().to_string(),
            "a partition table claims this image, and no filesystem does; mbr at 512 bytes a \
             block: 1 at 1048576 for 1048576 bytes, 3 at 2097152 for 1048576 bytes"
        );
    }

    /// A block named for detection is the one a table in the region is read in.
    #[test]
    fn a_named_block_reaches_the_table() {
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 64, 128)]);
        let named = DetectOptions::new().block_size(crate::partition::LogicalBlock::B4096);
        let Err(DetectError::Partitioned { table }) =
            super::detect_with(Cursor::new(&disk), &named)
        else {
            panic!("a table")
        };
        assert_eq!(table.block_size, 4096);
        assert_eq!(
            table.partition(1).map(|p| (p.offset, p.len)),
            Some((64 * 4096, 128 * 4096))
        );
    }

    #[test]
    fn two_tables_and_no_family_are_ambiguous() {
        let disk = apm_beside_mbr();
        let Err(LocateError::Ambiguous { tables }) = locate(Cursor::new(&disk)) else {
            panic!("the fixture is two tables")
        };
        let ambiguous = DetectError::Ambiguous {
            families: Vec::new(),
            tables,
        };
        assert_eq!(detect(Cursor::new(&disk)), Err(ambiguous.clone()));
        assert_eq!(
            detect_all(Cursor::new(&disk), &DetectOptions::new()),
            Err(ambiguous.clone())
        );
        let message = ambiguous.to_string();
        assert!(
            message.starts_with(
                "mbr and apm each claim this image; mbr at 512 bytes a block: 1 at 1048576 for \
                 1048576 bytes; apm at 512 bytes a block: 1 at 512"
            ),
            "{message}"
        );
    }

    #[test]
    fn a_table_that_refuses_to_read_claims_nothing() {
        // A protective MBR with no GPT behind it: a table's structures, which the locator
        // refuses, and which detection then counts as no claim.
        let disk = mbr_disk(4 << 20, &[(1, 0xEE, 1, 8191)]);
        assert!(matches!(
            locate(Cursor::new(&disk)),
            Err(LocateError::Malformed { .. })
        ));
        assert_eq!(detect(Cursor::new(&disk)), Err(DetectError::Unrecognized));
    }

    #[test]
    fn a_source_that_fails_is_an_io_error_in_every_build() {
        // Whichever probe meets the failure first, a build carrying no family included, where
        // the table's is the only one.
        assert!(matches!(
            detect(Failing),
            Err(DetectError::Io {
                kind: std::io::ErrorKind::Other,
                ..
            })
        ));
    }

    #[test]
    fn options_carry_the_region_they_were_given() {
        assert_eq!(DetectOptions::new().base, 0);
        assert_eq!(DetectOptions::new().len, None);
        let options = DetectOptions::new().base(1 << 20).len(16 << 20);
        assert_eq!((options.base, options.len), (1 << 20, Some(16 << 20)));
        assert_eq!(DetectOptions::default(), DetectOptions::new());
    }

    /// With no family compiled in there is nothing to recognize an image, and the answer
    /// is the same for every source — which is the whole of what the base build promises,
    /// and is exactly what a build carrying a family cannot check.
    ///
    /// The condition is every family, not any one of them: a build carrying a single family
    /// does recognize images, so running this there would assert something the build does
    /// not promise and pass only because the fixtures happen not to be that family's.
    #[cfg(not(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )))]
    #[test]
    fn a_build_with_no_family_recognizes_nothing() {
        use super::detect_with;

        for bytes in [vec![0u8; 4096], b"not a filesystem".to_vec(), Vec::new()] {
            assert_eq!(
                detect(Cursor::new(bytes)).unwrap_err(),
                DetectError::Unrecognized
            );
        }
        // And a region past the source's end holds nothing, which is the same answer rather
        // than an I/O failure.
        assert_eq!(
            detect_with(
                Cursor::new(vec![0u8; 1024]),
                &DetectOptions::new().base(1 << 30)
            )
            .unwrap_err(),
            DetectError::Unrecognized
        );
    }
}

/// What detection promises whichever family answers it.
///
/// Every case here is written in the vocabulary of the classifier rather than of a format,
/// and each runs against one image per compiled-in family — so the fixtures are the one place
/// a family is named, and a claim is made once rather than once per family. Written the other
/// way it drifts: two copies of "detection answers at the offset it is given" is two places to
/// fix a rule that changed, and the second copy stops being read the day it is written.
#[cfg(all(
    test,
    any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    )
))]
mod every_family {
    use super::{DetectError, DetectOptions, Filesystem, detect, detect_as, detect_with};
    use std::io::Cursor;

    /// One image per compiled-in family, as `(what detection must answer, the bytes)`.
    ///
    /// Each is built only where its family is compiled in, which is what lets the cases below
    /// run unchanged in a build carrying one family, two, or all of them.
    // A build carrying one family pushes once, which reads as a literal to the lint.
    #[allow(clippy::vec_init_then_push)]
    fn images() -> Vec<(Filesystem, Vec<u8>)> {
        let mut out = Vec::new();
        #[cfg(feature = "ext")]
        out.push((
            Filesystem::Ext(crate::feature::Profile::Ext4),
            super::tests::image(),
        ));
        #[cfg(feature = "fat")]
        {
            use crate::fat::{FormatOptions, format};
            // An instant inside the range the format's date fields hold: this family refuses
            // one outside it wherever the value is read, so a fixture cannot use the epoch.
            let options = FormatOptions::new(
                0x1234_abcd,
                crate::time::Timestamp::from_secs(1_426_325_212),
            );
            let image = format(crate::source::TreeBuilder::new(), 8 << 20, options)
                .expect("format a FAT volume");
            out.push((Filesystem::Fat(image.layout().fat_type), image.into_bytes()));
        }
        #[cfg(feature = "exfat")]
        out.push((
            Filesystem::ExFat,
            super::exfat_tests::image(&crate::exfat::PlanRequest::new(8 << 20)),
        ));
        #[cfg(feature = "btrfs")]
        {
            // A filesystem assembled byte by byte. It carries the magic, and the superblock
            // carrying it carries a checksum over itself — which is what the claim checks.
            use std::io::Read;
            let mut src = crate::btrfs::forge::Forge::new().source();
            let mut bytes = Vec::new();
            src.read_to_end(&mut bytes).expect("the forged device");
            out.push((Filesystem::Btrfs, bytes));
        }
        #[cfg(feature = "apfs")]
        // The forge's container, assembled byte by byte. Its first block carries the magic and a
        // checksum over the block, which is what the claim checks.
        out.push((Filesystem::Apfs, crate::apfs::forge::Forge::new().image()));
        assert!(
            !out.is_empty(),
            "this module is compiled only where a family is"
        );
        out
    }

    #[test]
    fn each_compiled_in_family_is_detected_as_itself() {
        // Which family, and which of that family's formats: an image is classified by what
        // is in it, so the label is part of the answer rather than a second question.
        for (want, bytes) in images() {
            assert_eq!(detect(Cursor::new(bytes)).expect("detect"), want);
        }
    }

    /// Each family claims its own image and no other's, and one asked of another family's image
    /// answers that it does not claim it, so an open under its name says the same rather than
    /// calling a sound filesystem malformed.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
    #[test]
    fn a_family_asked_by_name_claims_its_own_image_and_no_other() {
        let images = images();
        for (held, bytes) in &images {
            for (asked, _) in &images {
                let family = asked.family();
                let claim = detect_as(family, Cursor::new(bytes), &DetectOptions::new());
                let opened = crate::open_as(family, Cursor::new(bytes), &crate::OpenOptions::new());
                if family == held.family() {
                    assert_eq!(claim, Ok(*held));
                    // The fixture here may be no more than what a probe reads, which its
                    // reader may then refuse, and refuse as a filesystem of its family.
                    assert!(!matches!(opened, Err(crate::OpenError::Detect(_))));
                } else {
                    assert_eq!(claim, Err(DetectError::NotClaimed { family }));
                    assert_eq!(
                        opened.err(),
                        Some(crate::OpenError::Detect(DetectError::NotClaimed { family })),
                    );
                }
            }
        }
    }

    #[test]
    fn detection_answers_at_the_offset_it_is_given() {
        // "What is at this location" is the question a carving pipeline asks, and a
        // classifier pinned to the start of its source cannot be asked it. The same bytes
        // are unrecognized at zero and a filesystem a mebibyte in.
        const BASE: u64 = 1 << 20;
        for (want, bytes) in images() {
            let mut disk = vec![0u8; BASE as usize];
            disk.extend_from_slice(&bytes);

            assert!(
                matches!(detect(Cursor::new(&disk)), Err(DetectError::Unrecognized)),
                "{want:?} was claimed at an offset it does not begin at"
            );
            assert_eq!(
                detect_with(Cursor::new(&disk), &DetectOptions::new().base(BASE)).expect("detect"),
                want
            );
        }
    }

    #[test]
    fn detection_reads_nothing_past_the_region_it_is_given() {
        // The same filesystem a mebibyte into a disk, followed by the bytes of whatever comes
        // next. A region holding it whole is detected as it; one ending a byte short of a
        // sector holds no family's header whole, and nothing past its end is read to complete
        // one.
        const BASE: u64 = 1 << 20;
        for (want, bytes) in images() {
            let len = bytes.len() as u64;
            let mut disk = vec![0u8; BASE as usize];
            disk.extend_from_slice(&bytes);
            disk.extend(vec![0xee; 1 << 20]);

            assert_eq!(
                detect_with(
                    Cursor::new(&disk),
                    &DetectOptions::new().base(BASE).len(len)
                )
                .expect("detect"),
                want
            );
            assert!(
                matches!(
                    detect_with(
                        Cursor::new(&disk),
                        &DetectOptions::new().base(BASE).len(511)
                    ),
                    Err(DetectError::Unrecognized)
                ),
                "{want:?} was claimed from a region short of one sector"
            );
        }
    }

    #[test]
    fn a_filesystem_in_a_partition_is_detected_in_the_region_its_table_names() {
        // The handoff the partition module exists for: a whole disk is answered with its table,
        // and a partition's offset and length are the region its filesystem is detected in.
        use crate::partition::tests::Gpt;
        const START: u64 = 2048;
        for (want, bytes) in images() {
            let sectors = (bytes.len() as u64).div_ceil(512);
            let size = usize::try_from((START + sectors) * 512 + (1 << 20)).expect("in memory");
            let used = [(1, START, START + sectors - 1, "fs")];
            let mut disk = Gpt::new(512, size, &used).build();
            disk[START as usize * 512..][..bytes.len()].copy_from_slice(&bytes);

            let Err(DetectError::Partitioned { table }) = detect(Cursor::new(&disk)) else {
                panic!("{want:?}: the disk is answered with its table")
            };
            let p = table.partition(1).expect("the partition");
            assert_eq!((p.offset, p.len), (START * 512, sectors * 512));
            let region = DetectOptions::new().base(p.offset).len(p.len);
            assert_eq!(detect_with(Cursor::new(&disk), &region), Ok(want));
            // An open, which detects as `detect_with` does, refuses the disk with its table.
            assert!(matches!(
                crate::open(Cursor::new(&disk)),
                Err(crate::OpenError::Detect(DetectError::Partitioned { .. }))
            ));
        }
    }

    #[test]
    fn a_filesystem_formatted_over_a_whole_partitioned_disk_is_the_one_claim() {
        // A disk partitioned with a GPT and then formatted whole, over its first sectors and
        // short of its last: the GPT is still read, through the backup header the format left
        // in the last block, and with no MBR in front of it it defers to the filesystem.
        use crate::partition::tests::{Gpt, kinds};
        use crate::partition::{AnomalyKind, locate};
        for (want, bytes) in images() {
            let size = bytes.len().div_ceil(512) * 512 + (1 << 20);
            let mut disk = Gpt::new(512, size, &[(1, 40, 47, "stale")]).build();
            disk[..bytes.len()].copy_from_slice(&bytes);

            let table = locate(Cursor::new(&disk)).expect("the backup header");
            assert!(
                kinds(&table).contains(&AnomalyKind::SectorZero)
                    && kinds(&table).contains(&AnomalyKind::PrimaryHeader),
                "{want:?}: the fixture's first sectors are formatted over"
            );
            assert_eq!(detect(Cursor::new(&disk)), Ok(want));

            // With the filesystem's first sectors zeroed, nothing claims the region but the
            // GPT, which then answers for the disk.
            disk[..bytes.len().min(1 << 20)].fill(0);
            let table = locate(Cursor::new(&disk)).expect("the backup header");
            assert_eq!(
                detect(Cursor::new(&disk)),
                Err(DetectError::Partitioned { table }),
                "{want:?}"
            );
        }
    }

    /// The same filesystem over a GPT disk's start, with a protective MBR's `0xEE` record in its
    /// sector 0: the GPT stands in front of the disk again, and detection names both. An ext
    /// filesystem keeps nothing in sector 0, so it is the case always asked.
    #[cfg(feature = "ext")]
    #[test]
    fn a_gpt_with_an_mbr_in_front_of_it_is_still_a_claim_beside_a_family() {
        use crate::partition::locate;
        use crate::partition::tests::{Gpt, put_record};
        let mut asked = 0;
        for (want, bytes) in images() {
            let size = bytes.len().div_ceil(512) * 512 + (1 << 20);
            let mut disk = Gpt::new(512, size, &[(1, 40, 47, "stale")]).build();
            disk[..bytes.len()].copy_from_slice(&bytes);
            let blocks = u32::try_from(size / 512 - 1).expect("a small disk");
            disk[446..510].fill(0);
            put_record(&mut disk[..512], 1, 0, 0xEE, 1, blocks);
            disk[510] = 0x55;
            disk[511] = 0xAA;
            // A family whose own first sector now holds an MBR's records may no longer claim.
            if detect_as(want.family(), Cursor::new(&disk), &DetectOptions::new()) != Ok(want) {
                continue;
            }
            let table = locate(Cursor::new(&disk)).expect("the backup header");
            assert_eq!(
                detect(Cursor::new(&disk)),
                Err(DetectError::Ambiguous {
                    families: vec![want],
                    tables: vec![table],
                }),
                "{want:?}"
            );
            asked += 1;
        }
        assert!(asked > 0, "no family claimed a disk with an MBR in front");
    }

    /// One sector, two readings: a FAT or exFAT boot sector keeps boot code where an MBR keeps
    /// its records, so boot code that spells a record in use is an MBR's sector as well as the
    /// volume's, and both claim the region.
    #[cfg(any(feature = "fat", feature = "exfat"))]
    #[test]
    fn a_boot_sector_whose_boot_code_reads_as_a_record_is_two_claims() {
        use crate::partition::locate;
        use crate::partition::tests::put_record;
        let mut asked = 0;
        for (want, mut bytes) in images() {
            if !["fat", "exfat"].contains(&want.family().as_str()) {
                continue;
            }
            // Untouched, the boot code is zero, and no record is in use.
            assert_eq!(detect(Cursor::new(&bytes)), Ok(want));
            put_record(&mut bytes[..512], 1, 0x00, 0x83, 2048, 2048);
            let table = locate(Cursor::new(&bytes)).expect("an MBR");
            assert_eq!(
                detect(Cursor::new(&bytes)),
                Err(DetectError::Ambiguous {
                    families: vec![want],
                    tables: vec![table],
                })
            );
            asked += 1;
        }
        assert!(asked > 0, "a build with FAT or exFAT has an image of one");
    }

    #[test]
    fn a_source_that_is_not_a_filesystem_is_claimed_by_nobody() {
        // The negative every family owes. A false positive is the one detection failure that
        // silently misidentifies something, so what is asserted is that *no* compiled-in
        // family claimed the source, rather than that some particular one did not.
        for junk in [
            vec![0u8; 64 << 10],
            (0..64u32 << 10).map(|i| (i % 251) as u8).collect(),
        ] {
            assert!(matches!(
                detect(Cursor::new(junk)),
                Err(DetectError::Unrecognized)
            ));
        }
    }
}

/// What only the exFAT family can be asked, in a build carrying it.
///
/// What every family is asked is in [`every_family`] above, once. Here are the cases that
/// name this format: the geometries its own planner reaches, and the collision its magic
/// shares an offset with.
#[cfg(all(test, feature = "exfat"))]
mod exfat_tests {
    use super::{Filesystem, detect};
    use crate::exfat::ondisk::{FILE_SYSTEM_NAME, FILE_SYSTEM_REVISION, MainBootSector};
    use crate::exfat::{PlanRequest, plan_layout};
    use std::io::Cursor;

    /// A volume's worth of bytes with a planned boot sector at the front.
    ///
    /// Detection reads sector 0 and nothing else, so the rest is zeroes — but it is as long
    /// as the boot sector says the volume is, because a recorded length the source cannot
    /// hold is exactly what the classifier refuses.
    pub(super) fn image(request: &PlanRequest) -> Vec<u8> {
        let layout = plan_layout(request).expect("plan");
        let boot = MainBootSector {
            jump_boot: MainBootSector::JUMP_BOOT,
            file_system_name: FILE_SYSTEM_NAME,
            partition_offset: 0,
            volume_length: layout.volume_length,
            fat_offset: layout.fat_offset,
            fat_length: layout.fat_length,
            cluster_heap_offset: layout.cluster_heap_offset,
            cluster_count: layout.cluster_count,
            first_cluster_of_root: layout.first_cluster_of_root,
            volume_serial: 0x1234_5678,
            file_system_revision: FILE_SYSTEM_REVISION,
            volume_flags: 0,
            bytes_per_sector_shift: layout.bytes_per_sector_shift(),
            sectors_per_cluster_shift: layout.sectors_per_cluster_shift(),
            number_of_fats: 1,
            drive_select: 0x80,
            percent_in_use: 0,
            boot_code: [0; 390],
        };
        let mut bytes =
            vec![0u8; usize::try_from(layout.total_bytes()).expect("a test-sized volume")];
        boot.write_to(&mut bytes).expect("write");
        bytes
    }

    #[test]
    fn a_volume_this_crate_plans_is_detected_as_this_family() {
        for request in [
            PlanRequest::new(8 << 20),
            PlanRequest::new(8 << 20).bytes_per_sector(4096),
            PlanRequest::new(8 << 20).cluster_size(crate::exfat::ClusterSize::Bytes(512)),
        ] {
            assert_eq!(
                detect(Cursor::new(image(&request))).expect("detect"),
                Filesystem::ExFat,
                "{request:?}"
            );
        }
    }

    /// The collision the ordering rule has to name, asserted where both families are
    /// present — which is the only build that can tell the two answers apart.
    #[test]
    #[cfg(feature = "fat")]
    fn a_fat_volume_whose_oem_name_spells_this_magic_is_still_detected_as_fat() {
        // `BS_OEMName` is eight bytes of arbitrary text at the offset this family's magic
        // sits at, and no FAT driver reads it — so a FAT volume can spell `EXFAT   ` and
        // still be a FAT volume. exFAT is tried first, so a claim on the magic alone would
        // mean FAT is never tried: a healthy filesystem silently misidentified, which is the
        // one detection failure the ordering exists to prevent.
        use crate::fat::{FormatOptions, format};
        use crate::source::TreeBuilder;

        let mut options = FormatOptions::new(
            0x1234_abcd,
            crate::time::Timestamp::from_secs(1_426_325_212),
        );
        options.oem_name = *b"EXFAT   ";
        let mut bytes = format(TreeBuilder::new(), 8 << 20, options)
            .expect("format a FAT volume")
            .into_bytes();
        assert_eq!(
            &bytes[3..11],
            b"EXFAT   ",
            "the fixture must carry the collision"
        );

        assert!(
            matches!(detect(Cursor::new(&bytes)), Ok(Filesystem::Fat(_))),
            "a FAT volume spelling this family's magic was claimed by this family"
        );

        // And the other direction: with the 53-byte run zeroed as well, the volume is no
        // longer a FAT one — its parameter block is gone — and this family may have it.
        bytes[11..64].fill(0);
        assert_eq!(detect(Cursor::new(&bytes)).ok(), None);
    }
}

/// What only the btrfs family can be asked, in a build carrying it.
#[cfg(all(test, feature = "btrfs"))]
mod btrfs_tests {
    use super::{DetectError, DetectOptions, Filesystem, detect, detect_as};
    use crate::btrfs::forge::Forge;
    use crate::finding::Family;
    use crate::io::ByteSink;

    #[test]
    fn a_partition_table_outweighs_a_later_copy_of_a_superblock() {
        // A device whose first superblock is gone and whose second survives, with a table
        // written in front of it: the copy outlives what it was written for, and a table is
        // evidence of what the device holds now, so the copy is not asked.
        const TWO_COPIES: u64 = (64 << 20) + (2 << 20);
        let mut forge = Forge::of_size(TWO_COPIES);
        forge.erase_superblock(0);
        assert_eq!(detect(forge.source()), Ok(Filesystem::Btrfs));

        let mut disk = forge.source();
        let mbr = crate::partition::tests::mbr_disk(512, &[(1, 0x83, 2048, 2048)]);
        ByteSink::new(&mut disk)
            .write_at(0, &mbr)
            .expect("write the table");
        assert!(matches!(
            detect(disk.clone()),
            Err(DetectError::Partitioned { .. })
        ));
        // Named, the family is asked by its copies as it always is.
        assert_eq!(
            detect_as(Family::Btrfs, disk, &DetectOptions::new()),
            Ok(Filesystem::Btrfs)
        );
    }
}

/// What only the ext family can be asked, in a build carrying it.
///
/// What every family is asked is in [`every_family`] above, once.
#[cfg(all(test, feature = "ext"))]
mod tests {
    use std::io::Cursor;

    use super::{DetectError, Filesystem, detect};
    use crate::feature::Profile;
    use crate::materialize::{FormatOptions, format};
    use crate::source::TreeBuilder;
    use crate::time::Timestamp;

    /// A formatted image's bytes at the default profile.
    pub(super) fn image() -> Vec<u8> {
        let time = Timestamp::from_secs(1_700_000_000);
        let options = FormatOptions::new([7; 16], time, [0; 16]);
        format(TreeBuilder::new(), 32 << 20, options)
            .expect("format")
            .into_bytes()
    }

    #[test]
    #[cfg(feature = "fat")]
    fn a_source_too_short_for_an_ext_superblock_still_reaches_the_later_probes() {
        // The ext probe reads 1024 bytes at `base + 1024`, so a source shorter than 2048 is
        // one it cannot read at all. Reported as an I/O failure that ends detection, that
        // answer would stand for every family — and it is wrong for the very next one: the
        // FAT probe reads sector zero and nothing else, so a carved fragment of one sector
        // is a volume it recognizes.
        //
        // Running out of source is "not ours", not "nobody's".
        let mut fragment = vec![0u8; 512];
        // A boot sector minimal enough for the FAT probe to have an opinion about, which is
        // all this needs: what matters is that the probe was *reached*.
        fragment[510] = 0x55;
        fragment[511] = 0xAA;
        assert!(
            !matches!(
                detect(Cursor::new(fragment)),
                Err(super::DetectError::Io { .. })
            ),
            "a short source ended detection instead of failing the ext probe"
        );
    }

    #[test]
    fn a_quirk_a_strict_read_refuses_is_still_a_filesystem() {
        // An `incompat` bit this reader does not interpret makes a strict open refuse the
        // image — correctly, since it cannot be sure it reads the format right. It is still
        // an ext filesystem, and a classifier that answered "unrecognized" would be wrong
        // about the only thing it was asked.
        let mut bytes = image();
        // s_feature_incompat is at offset 0x60 of the superblock, which begins at 1024.
        let off = 1024 + 0x60;
        // A bit no ext feature defines, so no reader can claim to interpret it.
        let incompat = crate::bytes::get_u32(&bytes, off) | 0x8000_0000;
        crate::bytes::put_u32(&mut bytes, off, incompat);

        assert!(
            crate::read::Reader::open(Cursor::new(&bytes)).is_err(),
            "a strict read must refuse an incompat feature it does not interpret"
        );
        assert_eq!(
            detect(Cursor::new(&bytes)).expect("detection is not strictness"),
            Filesystem::Ext(Profile::Ext4)
        );
    }

    #[test]
    fn a_superblock_the_open_refuses_is_still_recognized_by_its_header() {
        // One inode more than the groups hold is a total every open refuses, lenient
        // included. The superblock still carries the magic and a header no other format
        // spells, so the image is classified as what it is and the refusal that follows is
        // the open's to make, naming the field.
        let mut bytes = image();
        let off = 1024;
        let inodes = crate::bytes::get_u32(&bytes, off) + 1;
        crate::bytes::put_u32(&mut bytes, off, inodes);
        let lenient = crate::read::OpenOptions::new().policy(crate::policy::ReadPolicy::Lenient);
        let refused = crate::read::Reader::open_with(Cursor::new(&bytes), &lenient)
            .err()
            .expect("the fixture is one the open refuses");
        assert!(refused.to_string().contains("s_inodes_count"), "{refused}");
        assert_eq!(
            detect(Cursor::new(&bytes)).expect("recognized"),
            Filesystem::Ext(Profile::Ext4)
        );

        // The magic over a header that is not a superblock's claims nothing: a block-size
        // shift past the seven sizes, a first data block that is neither value the format
        // gives one, and a group of no blocks.
        for (field, value) in [(0x18usize, 7u32), (0x14, 5), (0x20, 0)] {
            let mut other = image();
            crate::bytes::put_u32(&mut other, 1024 + field, value);
            assert!(
                matches!(detect(Cursor::new(&other)), Err(DetectError::Unrecognized)),
                "field {field:#x} = {value}"
            );
        }
    }

    #[test]
    fn an_io_failure_records_its_kind_beside_its_message() {
        // The rule every error in this crate carrying an i/o failure is written by: the kind
        // is kept as a value, so a caller tells a truncated image from an environment failure
        // without matching on text. Reached here through `?`, which is what having the
        // conversion as a trait rather than a private constructor is for.
        let fault = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no");
        let err = DetectError::from(fault);
        let DetectError::Io { kind, message } = &err else {
            panic!("expected an i/o failure, got {err:?}");
        };
        assert_eq!(*kind, std::io::ErrorKind::PermissionDenied);
        assert!(message.contains("no"), "the message is carried: {message}");
    }
}
