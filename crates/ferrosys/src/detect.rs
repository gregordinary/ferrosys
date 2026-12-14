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

    /// The word this classification is named by: the finer one where the family has one —
    /// `ext4`, `fat32` — and the family's own otherwise.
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
}

impl DetectOptions {
    /// Detect at the start of the source.
    #[must_use]
    pub const fn new() -> Self {
        Self { base: 0, len: None }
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
}

/// A failure detecting the filesystem in an image.
///
/// Detection answers which family an image holds, not what a specific family's reader
/// makes of it, so its failures are the two a classifier has: the source could not be
/// read, or nothing recognized it. A family's own reader reports the detail behind an
/// unrecognized image.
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
    /// More than one compiled-in family claims the image, each finding its own structures
    /// where it looks for them, so the source alone does not say which filesystem it holds.
    /// [`detect_all`] lists the claims; a caller that knows which filesystem the image holds
    /// opens that family's reader.
    #[error("{} each claim this image", Claims(.families))]
    #[non_exhaustive]
    Ambiguous {
        /// Every family that claims the image, in the order [`detect_all`] lists them.
        families: Vec<Filesystem>,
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

/// The families of an ambiguous claim, as a sentence lists them: `ext4 and btrfs`.
struct Claims<'a>(&'a [Filesystem]);

impl std::fmt::Display for Claims<'_> {
    #[cfg_attr(
        not(any(
            feature = "ext",
            feature = "fat",
            feature = "exfat",
            feature = "btrfs",
            feature = "apfs"
        )),
        allow(unused_variables, unreachable_code)
    )]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, claim) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str(if at + 1 == self.0.len() {
                    " and "
                } else {
                    ", "
                })?;
            }
            #[cfg(any(
                feature = "ext",
                feature = "fat",
                feature = "exfat",
                feature = "btrfs",
                feature = "apfs"
            ))]
            f.write_str(claim.word())?;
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
/// Returns [`DetectError::Io`] when the source cannot be read, or
/// [`DetectError::Unrecognized`] when no compiled-in family recognizes the image.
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
/// # Errors
///
/// Returns [`DetectError::Io`] when the source cannot be read,
/// [`DetectError::Unrecognized`] when no compiled-in family recognizes the image, and
/// [`DetectError::Ambiguous`] when more than one does.
pub fn detect_with<R: Read + Seek>(
    src: R,
    options: &DetectOptions,
) -> Result<Filesystem, DetectError> {
    let mut claims = detect_all(src, options)?;
    match claims.len() {
        1 => Ok(claims.remove(0)),
        _ => Err(DetectError::Ambiguous { families: claims }),
    }
}

/// Every filesystem family that claims the image under `options`, in the order the module
/// documentation sets out.
///
/// Each family is asked as [`detect_with`] asks it, and each that claims the image is
/// listed. Where none claims it by its own first structures, a btrfs is asked for by a
/// later copy of its superblock, which outlives the filesystem it was written for and so is
/// evidence of what the image holds only where nothing else is.
///
/// # Errors
///
/// Returns [`DetectError::Io`] when the source cannot be read, or
/// [`DetectError::Unrecognized`] when no compiled-in family recognizes the image: the list
/// handed back holds at least one family.
pub fn detect_all<R: Read + Seek>(
    #[allow(unused_mut)] mut src: R,
    options: &DetectOptions,
) -> Result<Vec<Filesystem>, DetectError> {
    #[allow(unused_mut)]
    let mut claims = Vec::new();
    // Every probe reads through the region, so a family measuring its source measures the
    // region and none reads past it. Compiled where a family is: with none, nothing reads.
    #[cfg(any(
        feature = "ext",
        feature = "fat",
        feature = "exfat",
        feature = "btrfs",
        feature = "apfs"
    ))]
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

    // Asked last and only here, where no family has claimed the image by its own first
    // structures.
    #[cfg(feature = "btrfs")]
    if claims.is_empty() {
        claims.extend(crate::btrfs::claim_through_copies(&mut src, options)?);
    }

    let _ = (&mut src, options);
    if claims.is_empty() {
        return Err(DetectError::Unrecognized);
    }
    Ok(claims)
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
pub fn detect_as<R: Read + Seek>(
    family: crate::finding::Family,
    src: R,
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
#[cfg(feature = "ext")]
fn ext_claim<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Option<Filesystem>, DetectError> {
    use crate::policy::ReadPolicy;
    use crate::read::{OpenOptions, ReadError, Reader};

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
        .policy(ReadPolicy::Lenient);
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
    use super::{DetectError, DetectOptions, FAMILY_FEATURES};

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
        use super::{detect, detect_with};
        use std::io::Cursor;

        for bytes in [vec![0u8; 4096], b"not a filesystem".to_vec(), Vec::new()] {
            assert_eq!(
                detect(Cursor::new(bytes)).unwrap_err(),
                DetectError::Unrecognized
            );
        }
        // And the source is never read, so an offset past its end is the same answer
        // rather than an I/O failure.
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
