//! Whether an image holds a btrfs, decided by the magic 64 kibibytes into it.
//!
//! btrfs is a tier-1 family, and the least ambiguous one here: `_BHRfS_M` is eight bytes of a
//! spelling nothing else uses, at a fixed offset inside the superblock, 65 536 bytes into the
//! filesystem. Nothing at that offset belongs to any other format in this crate — a FAT
//! parameter block and an exFAT boot region are both in the first sector, and an ext
//! superblock is at 1024 — so there is no collision to disambiguate and no second condition to
//! check.
//!
//! What the claim checks beyond the magic is that the bytes are a superblock, by either of two
//! witnesses. **Its checksum covers it**, which is the format's own answer to "are these eight
//! bytes a superblock or eight bytes that happen to spell one". Or **its fields describe a
//! filesystem at this place**: the copy records the location it was read from, its two block
//! sizes are ones the format defines, and it names a device, a root tree and a chunk tree. A
//! superblock damaged after it was written fails the first and passes the second, and it is
//! still a btrfs: the family's reader is what reports the damage, through the other copies
//! where the device holds them. Bytes that merely spell the magic pass neither.
//!
//! Detection is otherwise deliberately more forgiving than reading, and it stays so: a feature
//! bit this crate cannot read, a geometry it refuses, a filesystem spanning devices — every
//! one of those is still classified as btrfs, because it is, and the reader is what says it
//! cannot be read.
//!
//! [`claim`] rests on the first location alone. A copy further into a device outlives a
//! filesystem that has since been replaced by another format's, so a copy with nothing at the
//! first location is no evidence of what the device holds now. [`claim_through_copies`] is
//! the separate, weaker question, asked last: where no family claims the image at all, a copy
//! that verifies and records its own place says the image is a btrfs whose first superblock
//! is gone.
//!
//! This module is pure apart from reading the one superblock it classifies.

use std::io::{ErrorKind, Read, Seek};

use crate::detect::{DetectError, DetectOptions, Filesystem};
use crate::io::{offset_of, read_exact_at};

use super::ondisk::{
    MAX_BLOCK_SIZE, MIN_BLOCK_SIZE, MIRRORS, SUPER_INFO_SIZE, SuperBlock, holds_mirror,
};

/// Whether the btrfs family claims the image.
///
/// `Ok(None)` is "not ours". An I/O failure is the source's rather than the image's and stops
/// detection rather than moving on, since every later probe would fail the same way — but a
/// source too short to reach the superblock is an answer about the image, so it is "not ours".
pub(crate) fn claim<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Option<Filesystem>, DetectError> {
    // The first location only: see the module documentation for why a later copy alone is
    // not a claim.
    let Some(at) = offset_of(options.base, MIRRORS[0], 1) else {
        return Ok(None);
    };
    let bytes = match read_exact_at(&mut src, at, SUPER_INFO_SIZE) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(classify(&bytes).then_some(Filesystem::Btrfs))
}

/// Whether a later copy of a btrfs superblock claims the image, the first location having
/// claimed nothing.
///
/// **A weaker claim than [`claim`], and one to ask only where no family has claimed the
/// image.** The copies sit 64 mebibytes and 256 gibibytes into a device, where another
/// format's own structures do not reach, so a copy outlives its filesystem: a device
/// formatted afresh as something else still carries one in what is now free space. Where
/// another family claims the image by its own first structures, that claim is what the device
/// holds, and this one is what it used to hold.
///
/// So the copy is held to more than the first location is. Its checksum covers it, it records
/// the location it was read from as its own, and the device it describes is long enough to
/// reach it. A copy that passes is a btrfs whose first superblock is gone, which the family's
/// reader opens through the copies under a lenient read.
pub(crate) fn claim_through_copies<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Option<Filesystem>, DetectError> {
    for &location in &MIRRORS[1..] {
        let Some(at) = offset_of(options.base, location, 1) else {
            continue;
        };
        let bytes = match read_exact_at(&mut src, at, SUPER_INFO_SIZE) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok(superblock) = SuperBlock::read_from(&bytes) else {
            continue;
        };
        if superblock
            .checksum_type()
            .is_some_and(|checksum| checksum.holds(&bytes))
            && superblock.bytenr == location
            && holds_mirror(superblock.dev_item.total_bytes, location)
        {
            return Ok(Some(Filesystem::Btrfs));
        }
    }
    Ok(None)
}

/// Whether these bytes, read from the first superblock location, are a btrfs superblock.
///
/// The magic, and then either witness the module documentation names: the checksum in
/// whichever algorithm the superblock names, or fields that describe a filesystem at this
/// place. A checksum algorithm the format does not define has no digest to hold the bytes to,
/// so such a superblock is judged on its fields.
fn classify(bytes: &[u8]) -> bool {
    let Ok(superblock) = SuperBlock::read_from(bytes) else {
        return false;
    };
    superblock
        .checksum_type()
        .is_some_and(|checksum| checksum.holds(bytes))
        || describes_a_filesystem_here(&superblock)
}

/// Whether a superblock's own fields are those of the first copy of a filesystem.
///
/// Five independent statements, none of which bytes that happen to spell the magic make by
/// accident: the copy records the first location as its own, the sector and node sizes are
/// powers of two the format defines with the node no smaller than the sector, the root tree
/// and the chunk tree each have an address that is a whole number of sectors, the bootstrap
/// array's recorded length fits the array, and the device it describes has a length.
fn describes_a_filesystem_here(superblock: &SuperBlock) -> bool {
    let block_size =
        |bytes: u32| bytes.is_power_of_two() && (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&bytes);
    let sector = u64::from(superblock.sectorsize);
    let addressed = |logical: u64| logical != 0 && logical.is_multiple_of(sector);
    superblock.bytenr == MIRRORS[0]
        && block_size(superblock.sectorsize)
        && block_size(superblock.nodesize)
        && superblock.nodesize >= superblock.sectorsize
        && addressed(superblock.root)
        && addressed(superblock.chunk_root)
        && superblock.sys_chunk_bytes().is_some()
        && superblock.dev_item.total_bytes != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::forge::Forge;
    use crate::btrfs::ondisk;
    use std::io::Cursor;

    /// The bytes of the forged image's primary superblock.
    fn a_superblock() -> Vec<u8> {
        let forge = Forge::new();
        let mut src = forge.source();
        read_exact_at(&mut src, MIRRORS[0], SUPER_INFO_SIZE).expect("the forged superblock")
    }

    #[test]
    fn a_filesystem_this_crate_can_open_is_one_this_classifier_claims() {
        let forge = Forge::new();
        assert_eq!(
            claim(forge.source(), &DetectOptions::new()).expect("not a failure"),
            Some(Filesystem::Btrfs)
        );
        // And so is one inside a partition, since every location is relative to where the
        // caller says the filesystem begins.
        let mut disk = vec![0u8; 1 << 20];
        let mut src = forge.source();
        std::io::Read::read_to_end(&mut src, &mut disk).expect("the forged device");
        assert_eq!(
            claim(Cursor::new(disk), &DetectOptions::new().base(1 << 20)).expect("not a failure"),
            Some(Filesystem::Btrfs)
        );
    }

    #[test]
    fn eight_bytes_that_spell_the_magic_are_not_a_superblock() {
        // What the checksum is for here. The magic alone would classify any image that
        // happened to carry those eight bytes at that offset — a disk image holding a btrfs
        // *file*, for one — and this family is the only one with the format's own answer to
        // the question available at classification time.
        let mut bytes = vec![0u8; SUPER_INFO_SIZE];
        bytes[64..72].copy_from_slice(&ondisk::MAGIC);
        assert!(!classify(&bytes));
        // And the same bytes over noise, which a checksum does not cover and whose fields
        // describe nothing.
        let mut noise: Vec<u8> = (0..SUPER_INFO_SIZE)
            .map(|at| (at * 131 + 7) as u8)
            .collect();
        noise[64..72].copy_from_slice(&ondisk::MAGIC);
        assert!(!classify(&noise));
    }

    #[test]
    fn a_superblock_damaged_after_it_was_written_is_still_a_btrfs() {
        // The checksum no longer covers it, and every field that says what it is still does.
        // Answering "not ours" here would call a filesystem with one flipped byte
        // unrecognized, where the reader names the damage and reads through the copies.
        let mut real = a_superblock();
        assert!(classify(&real));
        real[200] ^= 0xff;
        let sb = SuperBlock::read_from(&real).expect("the magic is intact");
        assert!(
            !sb.checksum_type().expect("crc32c").holds(&real),
            "the fixture is a superblock its checksum does not cover"
        );
        assert!(classify(&real));

        // The whole image, through the entry point: claimed, and then refused by a strict
        // open for the reason the damage is.
        let mut forge = Forge::new();
        forge.break_superblock(0);
        assert_eq!(
            claim(forge.source(), &DetectOptions::new()).expect("not a failure"),
            Some(Filesystem::Btrfs)
        );
        assert!(matches!(
            crate::btrfs::Volume::open(forge.source()),
            Err(crate::btrfs::ReadError::BadChecksum {
                object: "superblock",
                ..
            })
        ));

        // A superblock whose fields have stopped describing a filesystem here is not claimed
        // on them: the copy at this place records another place as its own.
        let mut moved = a_superblock();
        let mut sb = SuperBlock::read_from(&moved).expect("a superblock");
        sb.bytenr = MIRRORS[1];
        sb.write_to(&mut moved);
        assert!(!classify(&moved));
    }

    #[test]
    fn a_filesystem_beyond_this_reader_is_still_classified_as_what_it_is() {
        // Classification answers "what is this" and reading answers "can this be read", and
        // conflating them would report a healthy filesystem with an unfamiliar feature bit as
        // unrecognized — the one answer that is certainly wrong.
        let mut forge = Forge::new();
        forge.amend_superblock(0, |sb| {
            sb.incompat_flags = crate::btrfs::ondisk::IncompatFlags::from_bits(1 << 40);
            sb.num_devices = 4;
        });
        assert_eq!(
            claim(forge.source(), &DetectOptions::new()).expect("not a failure"),
            Some(Filesystem::Btrfs)
        );
        assert!(crate::btrfs::Volume::open(forge.source()).is_err());
    }

    #[test]
    fn a_checksum_the_format_does_not_define_is_not_held_against_the_image() {
        // A filesystem naming an algorithm the format has no digest for is still a btrfs.
        // Holding its field to some digest would answer "not ours" for it, where the reader
        // names the value as the reason it cannot be read.
        let mut bytes = a_superblock();
        let mut sb = SuperBlock::read_from(&bytes).expect("a superblock");
        sb.csum_type = 0x7f;
        sb.write_to(&mut bytes);
        assert!(
            classify(&bytes),
            "no digest holds it, and its fields say it is btrfs"
        );
    }

    #[test]
    fn a_superblock_is_held_to_whichever_algorithm_it_names() {
        // Sealed in each algorithm, a superblock whose fields describe nothing classifies on
        // its checksum alone; with a byte past the field changed, nothing vouches for it.
        for &checksum in ondisk::ChecksumType::NAMES {
            let mut bytes = a_superblock();
            let mut sb = SuperBlock::read_from(&bytes).expect("a superblock");
            sb.csum_type = checksum.to_u16();
            // Taken out of the second witness's reach, so the first is what is judged.
            sb.bytenr = MIRRORS[1];
            sb.write_to(&mut bytes);
            checksum.seal(&mut bytes);
            assert!(classify(&bytes), "{checksum:?}");
            bytes[ondisk::CSUM_FIELD_LEN] ^= 1;
            assert!(
                !classify(&bytes),
                "{checksum:?}, a byte past the field changed"
            );
        }
    }

    #[test]
    fn a_copy_claims_the_image_only_where_the_first_location_claims_nothing() {
        // The first superblock wiped and the second intact: the first location claims
        // nothing, and the copy, asked on its own, says what the image is.
        const TWO_COPIES: u64 = (64 << 20) + (2 << 20);
        let options = DetectOptions::new();
        let mut forge = Forge::of_size(TWO_COPIES);
        assert_eq!(
            claim_through_copies(forge.source(), &options).expect("not a failure"),
            Some(Filesystem::Btrfs),
            "the fixture carries a second copy"
        );
        forge.erase_superblock(0);
        assert_eq!(
            claim(forge.source(), &options).expect("not a failure"),
            None
        );
        assert_eq!(
            claim_through_copies(forge.source(), &options).expect("not a failure"),
            Some(Filesystem::Btrfs)
        );
        // Through the crate's own detection, which asks it once no family has claimed.
        assert_eq!(
            crate::detect::detect(forge.source()).expect("recognized"),
            Filesystem::Btrfs
        );

        // A copy that does not verify, or that records another place as its own, claims
        // nothing: it is held to more than the first location is.
        let mut damaged = Forge::of_size(TWO_COPIES);
        damaged.erase_superblock(0).break_superblock(1);
        assert_eq!(
            claim_through_copies(damaged.source(), &options).expect("not a failure"),
            None
        );
        let mut carved = Forge::of_size(TWO_COPIES);
        carved.copy_superblock(0, 1).erase_superblock(0);
        assert_eq!(
            claim_through_copies(carved.source(), &options).expect("not a failure"),
            None
        );
        // And a device with no second copy has none to ask.
        let mut small = Forge::new();
        small.erase_superblock(0);
        assert_eq!(
            claim_through_copies(small.source(), &options).expect("not a failure"),
            None
        );
    }

    #[test]
    fn a_short_source_is_not_ours_rather_than_a_failure() {
        // The rule every probe in the ordered list follows. This family's superblock is 64
        // kibibytes in, so a great many sources are too short — including every FAT image
        // under that size, which must reach the probe behind this one.
        let options = DetectOptions::new();
        for len in [0usize, 512, 1 << 16] {
            assert_eq!(
                claim(Cursor::new(vec![0u8; len]), &options).expect("not a failure"),
                None,
                "a {len}-byte source"
            );
        }
        // And a base so far out that the location would wrap is the same answer.
        assert_eq!(
            claim(
                Cursor::new(vec![0u8; 1 << 20]),
                &DetectOptions::new().base(u64::MAX - 1)
            )
            .expect("not a failure"),
            None
        );
    }
}
