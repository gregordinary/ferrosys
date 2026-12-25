//! Opening an image without knowing what is in it: [`open`], and the [`FsReader`] it hands
//! back.
//!
//! [`detect`](fn@crate::detect) answers what an image *is*; this answers it and hands back the
//! reader for that family, already open over the same source at the same offset. The result
//! is an enum of concrete family readers rather than a trait, and deliberately: the
//! families' readers are genuinely not interchangeable — one has inode numbers and link
//! counts, another has neither — so a trait wide enough to be useful would be a lie about
//! the narrowest family, and one narrow enough to be true about it would be useless for the
//! widest. The enum preserves each family's whole surface and costs a caller one `match`.
//!
//! What *is* shared across the families is [`FsTree`](crate::FsTree), the operations an
//! extraction, a lookup, and a listing need of any of them.
//!
//! The module is compiled only where at least one family is, since with none there is
//! nothing an image could be opened as. The condition is the disjunction of every family
//! feature, not any one of them: reaching a family's reader without naming the family is
//! exactly what a build carrying a single family needs.

use std::io::{Read, Seek};

use crate::policy::OpenOptions;

/// An open filesystem, as whichever family claimed the image.
///
/// Present only in a build that compiles in at least one family: with none, there is
/// nothing an image could be opened as, and [`detect`](fn@crate::detect) names no family for
/// any source.
///
/// Each variant carries that family's own reader, whole: nothing is hidden behind a common
/// interface, so a caller that has matched its way to one has everything that family
/// offers. What every variant does share is [`FsTree`](crate::FsTree), so an extraction
/// need not match at all.
///
/// The enum is `#[non_exhaustive]`, and a build compiles in the variants of the families it
/// compiles in — so a `match` carries a wildcard arm, and adding a family is not a breaking
/// change.
#[non_exhaustive]
pub enum FsReader<R> {
    /// An ext2, ext3, or ext4 filesystem.
    #[cfg(feature = "ext")]
    Ext(crate::read::Reader<R>),
    /// A FAT12, FAT16, or FAT32 volume.
    #[cfg(feature = "fat")]
    Fat(crate::fat::Reader<R>),
    /// An exFAT volume.
    #[cfg(feature = "exfat")]
    ExFat(crate::exfat::Reader<R>),
    /// A btrfs filesystem.
    #[cfg(feature = "btrfs")]
    Btrfs(crate::btrfs::Reader<R>),
    /// One volume of an APFS container: the volume in its first occupied slot.
    #[cfg(feature = "apfs")]
    Apfs(crate::apfs::Reader<R>),
}

impl<R> FsReader<R> {
    /// Which family this reader is for.
    #[must_use]
    pub fn family(&self) -> crate::finding::Family {
        // One arm per compiled-in family; this module is compiled only where there is at
        // least one.
        match self {
            #[cfg(feature = "ext")]
            FsReader::Ext(_) => crate::finding::Family::Ext,
            #[cfg(feature = "fat")]
            FsReader::Fat(_) => crate::finding::Family::Fat,
            #[cfg(feature = "exfat")]
            FsReader::ExFat(_) => crate::finding::Family::ExFat,
            #[cfg(feature = "btrfs")]
            FsReader::Btrfs(_) => crate::finding::Family::Btrfs,
            #[cfg(feature = "apfs")]
            FsReader::Apfs(_) => crate::finding::Family::Apfs,
        }
    }
}

/// A failure opening an image whose family is not known in advance.
///
/// Detection and opening are one step here, so the failures are detection's plus the one a
/// family's own reader adds: it recognized the image and then refused it.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OpenError {
    /// Detection named no one family for the image — nothing claimed it, a partition table
    /// did, or more than one claim was made — or the source could not be read at all.
    #[error(transparent)]
    Detect(#[from] crate::detect::DetectError),
    /// A family recognized the image and its reader then refused it — under
    /// [`ReadPolicy::Strict`](crate::ReadPolicy::Strict), anything the family's writer would not
    /// have emitted.
    ///
    /// The `family` is what claimed the image, and `reason` is that family's own reader's
    /// error as the shared surface classifies a read's failure: the source failing, a feature
    /// or a layout this build does not follow, a bound, or the image's own bytes, each with
    /// the reader's words. The typed error is the family reader's to return, and a caller
    /// that needs it opens that reader directly.
    #[error("{family} image refused: {}", refusal(.reason), family = .family.as_str())]
    #[non_exhaustive]
    Refused {
        /// The family that claimed the image.
        family: crate::finding::Family,
        /// What the family's reader refused the image for.
        reason: crate::tree::TreeError,
    },
}

/// The family reader's own words for a refusal, without the classification's.
fn refusal(reason: &crate::tree::TreeError) -> String {
    use crate::tree::TreeError;
    match reason {
        TreeError::Io { message, .. } => message.clone(),
        TreeError::Malformed { detail, .. }
        | TreeError::Unsupported { detail, .. }
        | TreeError::LimitExceeded { detail, .. } => detail.clone(),
        other => other.to_string(),
    }
}

/// Open the filesystem at the start of an image, whatever family it is.
///
/// Sugar for [`open_with`] under the default [`OpenOptions`]. For a filesystem that begins
/// somewhere other than the start of the source — a partition, or a region a carver located
/// — name where with [`OpenOptions::base`].
///
/// # Errors
///
/// [`OpenError::Detect`] when the source cannot be read, or when detection names no one family
/// for it: nothing claims it, a partition table does, or more than one claim is made. A whole
/// disk is refused with its table, whose partitions are each the region to open.
/// [`OpenError::Refused`] when a family recognized the image and then refused to read it.
pub fn open<R: Read + Seek>(src: R) -> Result<FsReader<R>, OpenError> {
    open_with(src, &OpenOptions::new())
}

/// Open the filesystem an image holds under `options`, whatever family it is.
///
/// The image is classified the way [`detect_with`](crate::detect_with) classifies it, and
/// the family that claimed it opens its own reader over the same source at the same offset.
///
/// [`OpenOptions`] carries the inputs every family takes and no more, so a family's
/// own knob is at its default here — a FAT volume's short names are read as the bytes they
/// are, interpreting no code page. A caller who needs one opens `fat::Reader` directly.
///
/// A family that has no knob of its own takes these directly and mints nothing; a family
/// that has one *holds* these rather than restating them, so what is passed across below is
/// the value itself either way. An input added here therefore reaches every family without a
/// second edit, where copying field by field would leave a new one silently at its default
/// in whichever family was forgotten.
///
/// # Errors
///
/// [`OpenError::Detect`] when the source cannot be read, or when detection names no one family
/// for it: nothing claims it, a partition table does, or more than one claim is made. A whole
/// disk is refused with its table, whose partitions are each the region to open.
/// [`OpenError::Refused`] when a family recognized the image and then refused to read it.
pub fn open_with<R: Read + Seek>(
    mut src: R,
    options: &OpenOptions,
) -> Result<FsReader<R>, OpenError> {
    let mut detect = crate::DetectOptions::new().base(options.base);
    detect.len = options.len;
    // Classified through the same handle the reader will use, so the answer and the read
    // are about one source rather than two that might differ.
    let found = crate::detect_with(&mut src, &detect)?;
    open_family(found.family(), src, options)
}

/// Open the filesystem an image holds under `options` as `family`, whatever other families
/// make of it.
///
/// What a caller does who knows what the image holds: an image two families claim, which
/// [`open_with`] refuses as [`DetectError::Ambiguous`](crate::DetectError::Ambiguous), is
/// read as the one named. The family's reader is opened as [`open_with`] opens it.
///
/// An image its reader does not open is one of two things, and the error says which: a
/// filesystem of that family the reader refuses, or no filesystem of that family, which says
/// nothing about what the image does hold.
///
/// # Errors
///
/// [`OpenError::Refused`] when the family claims the image, as
/// [`detect_as`](crate::detect_as) answers it, and its reader refuses it.
/// [`OpenError::Detect`] with [`DetectError::NotClaimed`](crate::DetectError::NotClaimed) when
/// the family does not claim it, and with [`DetectError::Io`](crate::DetectError::Io) when the
/// source failed while it was asked.
pub fn open_as<R: Read + Seek>(
    family: crate::finding::Family,
    mut src: R,
    options: &OpenOptions,
) -> Result<FsReader<R>, OpenError> {
    let mut detect = crate::DetectOptions::new().base(options.base);
    detect.len = options.len;
    let claim = crate::detect_as(family, &mut src, &detect);
    // The claim classifies a refusal and gates nothing: an image the reader opens is one it
    // reads, whatever the signature that would have said so.
    open_family(family, src, options).map_err(|refused| match claim {
        Err(unclaimed) => unclaimed.into(),
        Ok(_) => refused,
    })
}

/// [`open_as`], for an image `family` is known to claim.
fn open_family<R: Read + Seek>(
    family: crate::finding::Family,
    src: R,
    options: &OpenOptions,
) -> Result<FsReader<R>, OpenError> {
    use crate::finding::Family;
    match family {
        #[cfg(feature = "ext")]
        Family::Ext => {
            let ext = crate::read::OpenOptions::new().common(options.clone());
            crate::read::Reader::open_with(src, &ext)
                .map(FsReader::Ext)
                .map_err(|e| refused(family, e))
        }
        #[cfg(feature = "fat")]
        Family::Fat => {
            let fat = crate::fat::OpenOptions::new().common(options.clone());
            crate::fat::Reader::open_with(src, &fat)
                .map(FsReader::Fat)
                .map_err(|e| refused(family, e))
        }
        #[cfg(feature = "exfat")]
        Family::ExFat => {
            let exfat = crate::exfat::OpenOptions::new().common(options.clone());
            crate::exfat::Reader::open_with(src, &exfat)
                .map(FsReader::ExFat)
                .map_err(|e| refused(family, e))
        }
        #[cfg(feature = "btrfs")]
        Family::Btrfs => crate::btrfs::Reader::open_with(src, options)
            .map(FsReader::Btrfs)
            .map_err(|e| refused(family, e)),
        #[cfg(feature = "apfs")]
        Family::Apfs => {
            let apfs = crate::apfs::OpenOptions::new().common(options.clone());
            crate::apfs::Reader::open_with(src, &apfs)
                .map(FsReader::Apfs)
                .map_err(|e| refused(family, e))
        }
    }
}

/// `family`'s reader refusing an image for `error`.
fn refused(family: crate::finding::Family, error: impl Into<crate::tree::TreeError>) -> OpenError {
    OpenError::Refused {
        family,
        reason: error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(feature = "ext", feature = "fat", feature = "exfat"))]
    use crate::time::Timestamp;
    use crate::tree::{FsTree, TreeError};
    use std::io::Cursor;

    /// The instant every formatted fixture stamps with, so nothing here depends on a clock.
    /// Compiled where a family whose fixture is formatted is: the btrfs and APFS fixtures are
    /// assembled byte by byte rather than stamped.
    #[cfg(any(feature = "ext", feature = "fat", feature = "exfat"))]
    const TIME: Timestamp = Timestamp::from_secs(1_426_325_212);

    /// One image per compiled-in family, as `(what it is, the bytes)`.
    ///
    /// The whole surface these cases exercise is family-agnostic, so the fixtures are the
    /// one place a family is named — and each is built only where its family is compiled
    /// in.
    fn images() -> Vec<(crate::finding::Family, Vec<u8>)> {
        let mut out = Vec::new();
        #[cfg(feature = "ext")]
        {
            use crate::ext::{FormatOptions, format};
            use crate::source::TreeBuilder;
            let options = FormatOptions::new([0x5a; 16], TIME, [0xa5; 16]);
            let image = format(TreeBuilder::new(), 8 << 20, options).expect("format an ext image");
            out.push((crate::finding::Family::Ext, image.into_bytes()));
        }
        #[cfg(feature = "fat")]
        {
            use crate::fat::{FormatOptions, format};
            use crate::source::TreeBuilder;
            let options = FormatOptions::new(0x1234_abcd, TIME);
            let image = format(TreeBuilder::new(), 8 << 20, options).expect("format a FAT image");
            out.push((crate::finding::Family::Fat, image.into_bytes()));
        }
        #[cfg(feature = "exfat")]
        {
            use crate::exfat::{FormatOptions, format};
            use crate::source::{Metadata, TreeBuilder};
            // The one fixture whose instant reaches a tree rather than a `FormatOptions`: an
            // empty exFAT volume records no time anywhere, so this family's format takes
            // none, and stamping an entry is what makes the fixture depend on no clock.
            let source =
                TreeBuilder::new().file(b"/READY.TXT".to_vec(), b"", Metadata::new(0o644, TIME));
            let image = format(source, 8 << 20, FormatOptions::new(0x1234_abcd))
                .expect("format an exFAT image");
            out.push((crate::finding::Family::ExFat, image.into_bytes()));
        }
        #[cfg(feature = "btrfs")]
        {
            // The filesystem this family's own gates are written against, assembled byte by
            // byte rather than formatted. It is a real image either way, which is what this
            // seam needs.
            use std::io::Read;
            let mut src = crate::btrfs::forge::Forge::populated().source();
            let mut bytes = Vec::new();
            src.read_to_end(&mut bytes).expect("the forged device");
            out.push((crate::finding::Family::Btrfs, bytes));
        }
        #[cfg(feature = "apfs")]
        {
            // The forge's container, assembled byte by byte: one volume holding one of
            // everything the reader reads.
            out.push((
                crate::finding::Family::Apfs,
                crate::apfs::forge::Forge::populated().image(),
            ));
        }
        assert!(
            !out.is_empty(),
            "this module is compiled only where a family is",
        );
        out
    }

    /// Every path a reader walks to, in the order it yields them. Written once, generically,
    /// so the assertion below names no family — which is the property under test.
    fn paths<T: FsTree>(tree: &mut T) -> Vec<Vec<u8>> {
        let mut names = Vec::new();
        tree.walk_tree::<TreeError, _>(|_, entry| {
            names.push(entry.path.to_vec());
            Ok(())
        })
        .expect("walk");
        names
    }

    #[test]
    fn every_compiled_in_family_is_reachable_without_being_named() {
        // The seam's whole claim, and the one a build carrying a single family most needs:
        // `open` reaches that family's reader, the reader says which family it is, and
        // `FsTree` walks it.
        for (family, bytes) in images() {
            let reader = open(Cursor::new(&bytes))
                .unwrap_or_else(|e| panic!("{}: open: {e}", family.as_str()));
            assert_eq!(reader.family(), family);
            // One arm per compiled-in family and no wildcard, so a family added without an
            // arm here is a compile error rather than a case this quietly skips.
            let names = match reader {
                #[cfg(feature = "ext")]
                FsReader::Ext(mut r) => paths(&mut r),
                #[cfg(feature = "fat")]
                FsReader::Fat(mut r) => paths(&mut r),
                #[cfg(feature = "exfat")]
                FsReader::ExFat(mut r) => paths(&mut r),
                #[cfg(feature = "btrfs")]
                FsReader::Btrfs(mut r) => paths(&mut r),
                #[cfg(feature = "apfs")]
                FsReader::Apfs(mut r) => paths(&mut r),
            };
            // What every family promises a walk, and all a caller that has not matched can
            // rely on: the root comes first under the empty path, and no name repeats.
            // What else a freshly formatted filesystem holds is the family's own business —
            // ext puts a `lost+found` in one and FAT has no such concept.
            assert_eq!(names.first(), Some(&Vec::new()), "{}", family.as_str());
            let mut distinct = names.clone();
            distinct.sort();
            distinct.dedup();
            assert_eq!(distinct.len(), names.len(), "{}", family.as_str());
        }
    }

    #[test]
    fn a_source_no_compiled_in_family_recognizes_is_reported_as_undetected() {
        // The negative half: `open`'s failure for an unrecognized image is detection's own,
        // not a family's refusal, so a caller can tell "nothing here" from "this family
        // read it and said no".
        match open(Cursor::new(vec![0u8; 1 << 20])) {
            Err(OpenError::Detect(_)) => {}
            Err(e) => panic!("expected a detection failure, got {e}"),
            Ok(_) => panic!("a megabyte of zeroes is not a filesystem"),
        }
    }
}
