//! Whether an image holds an exFAT volume, decided by a magic that is not sufficient on its
//! own and the 53 zero bytes beside it that make it so.
//!
//! exFAT is a tier-1 family: `"EXFAT   "` at offset 3 of sector 0 is a distinctive multi-byte
//! magic at a fixed offset, and a family with one is classified ahead of a family without.
//! What makes this family the exception the tier's rule has to name is that the offset is not
//! exclusively its own — a FAT boot sector keeps `BS_OEMName` there, eight bytes of arbitrary
//! text that no FAT driver reads and no formatter is constrained in. So a FAT volume can
//! spell this magic exactly, and claiming it would mean FAT is never tried, which is the one
//! detection failure ordering exists to prevent.
//!
//! The claim is therefore the magic **and** the 53 bytes at offset 11 that the format
//! requires to be zero — bytes a real FAT parameter block uses for its sector size, its
//! cluster size, and its media descriptor, and cannot leave empty. Both, or the claim is not
//! made. [`MainBootSector::read_from`](crate::exfat::ondisk::MainBootSector::read_from) is
//! where the pair is checked, so it is checked once for the classifier and the reader alike.
//!
//! This module is pure apart from reading the one sector it classifies.

use std::io::{ErrorKind, Read, Seek};

use crate::detect::{DetectError, DetectOptions, Filesystem};
use crate::exfat::ondisk::{FILE_SYSTEM_MAJOR_REVISION, MainBootSector};
use crate::io::read_exact_at;

/// Whether the exFAT family claims the image.
///
/// `Ok(None)` is "not ours". An I/O failure is the source's rather than the image's and stops
/// detection rather than moving on, since every later probe would fail the same way — but a
/// source too short to hold a boot sector is an answer about the image, so it is "not ours"
/// rather than a failure.
pub(crate) fn claim<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Option<Filesystem>, DetectError> {
    let sector = match read_exact_at(&mut src, options.base, MainBootSector::SIZE) {
        Ok(sector) => sector,
        // A source too short to hold a boot sector is an answer about the image rather than
        // a failure of the environment, so the family declines to claim it and detection
        // carries on to the next.
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(classify(&sector).then_some(Filesystem::ExFat))
}

/// Whether a boot sector is an exFAT volume's.
///
/// The evidence is what says the sector was written as one: the magic, the zero bytes and the
/// signature [`MainBootSector::read_from`] holds it to, the one major revision there is, and a
/// sector and a cluster size the format has. Where the volume's regions lie is not asked. A
/// table whose recorded length is short of its clusters is an exFAT volume with a fault in it,
/// and the read that opens it names the fault, as one does for a FAT or an ext filesystem whose
/// header is damaged past its signature.
///
/// The sector is the whole of the evidence. A source ending before the recorded length the
/// sector gives is an exFAT volume cut short, which is still one: the claim is made, and the read
/// that opens it says where the source ends.
fn classify(sector: &[u8]) -> bool {
    MainBootSector::read_from(sector).is_ok_and(|boot| {
        boot.major_revision() == FILE_SYSTEM_MAJOR_REVISION
            && boot.bytes_per_sector().is_some()
            && boot.bytes_per_cluster().is_some()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exfat::geometry::{PlanRequest, plan_layout};
    use crate::exfat::ondisk::{FILE_SYSTEM_NAME, FILE_SYSTEM_REVISION};

    /// A boot sector built from a planned layout, which is the only way to get one whose
    /// fields agree with each other, and how many bytes the volume spans.
    fn sector_for(request: &PlanRequest) -> ([u8; MainBootSector::SIZE], u64) {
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
        let mut sector = [0u8; MainBootSector::SIZE];
        boot.write_to(&mut sector).expect("write");
        (sector, layout.total_bytes())
    }

    #[test]
    fn a_volume_this_crate_plans_is_one_this_classifier_claims() {
        for request in [
            PlanRequest::new(32 << 20),
            PlanRequest::new(64 << 20).bytes_per_sector(4096),
            PlanRequest::new(512 << 20).cluster_size(crate::exfat::ClusterSize::Bytes(512)),
            PlanRequest::new(8 << 30).cluster_size(crate::exfat::ClusterSize::Bytes(128 << 10)),
        ] {
            let (sector, _) = sector_for(&request);
            assert!(
                classify(&sector),
                "the classifier refused a volume the planner produced: {request:?}"
            );
        }
    }

    #[test]
    fn a_volume_whose_regions_do_not_fit_together_is_claimed_and_the_open_says_why() {
        // The allocation table's length cut to one sector, which holds no entry for most of the
        // volume's clusters, and then made to run into the heap. Either is an exFAT volume with
        // a fault in its geometry, which a read names. A sector of another major revision, or of
        // a sector size the format does not have, is not this format's.
        use std::io::Cursor;
        let (sector, _) = sector_for(&PlanRequest::new(64 << 20));
        let options = DetectOptions::new();
        for fat_length in [1u32, u32::MAX] {
            let mut damaged = sector;
            damaged[84..88].copy_from_slice(&fat_length.to_le_bytes());
            assert_eq!(
                claim(Cursor::new(&damaged[..]), &options).expect("not a failure"),
                Some(Filesystem::ExFat)
            );
            assert!(matches!(
                crate::exfat::Reader::open(Cursor::new(&damaged[..])),
                Err(crate::exfat::ReadError::BadBootSector { .. })
            ));
        }
        for (at, value) in [(105, 2u8), (108, 8)] {
            let mut other = sector;
            other[at] = value;
            assert_eq!(
                claim(Cursor::new(&other[..]), &options).expect("not a failure"),
                None
            );
        }
    }

    #[test]
    fn a_fat_boot_sector_spelling_this_magic_is_not_claimed() {
        // The collision the tier's rule has to name, and the reason this family's claim is
        // two conditions rather than one. A FAT volume whose OEM field spells `EXFAT   `
        // classified here would mean FAT is never tried — a healthy filesystem silently
        // misidentified, which is worse than not recognizing it at all.
        let mut fat = [0u8; MainBootSector::SIZE];
        fat[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        fat[3..11].copy_from_slice(&FILE_SYSTEM_NAME);
        fat[11..13].copy_from_slice(&512u16.to_le_bytes()); // BPB_BytsPerSec
        fat[13] = 8; // BPB_SecPerClus
        fat[14..16].copy_from_slice(&32u16.to_le_bytes()); // BPB_RsvdSecCnt
        fat[16] = 2; // BPB_NumFATs
        fat[21] = 0xF8; // BPB_Media
        fat[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());

        assert!(!classify(&fat));
    }

    #[test]
    fn a_sector_of_zeroes_and_a_sector_of_noise_are_not_claimed() {
        // The 53-byte run is zero in both, so what refuses them is everything else: no
        // magic, no signature, and no geometry that agrees with itself.
        assert!(!classify(&[0u8; MainBootSector::SIZE]));
        let noise: Vec<u8> = (0..MainBootSector::SIZE)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect();
        assert!(!classify(&noise));
    }

    #[test]
    fn a_volume_cut_short_of_its_recorded_length_is_still_claimed() {
        // The sector is the evidence, and a source ending before the length it records is an
        // exFAT volume cut short: the claim is made and the open says where the source ends.
        let (sector, bytes) = sector_for(&PlanRequest::new(64 << 20));
        let mut image = vec![0u8; bytes as usize];
        image[..sector.len()].copy_from_slice(&sector);
        for held in [image.len(), image.len() - 1, sector.len()] {
            let claimed = claim(std::io::Cursor::new(&image[..held]), &DetectOptions::new());
            assert!(
                matches!(claimed, Ok(Some(Filesystem::ExFat))),
                "{held} bytes: {claimed:?}"
            );
        }
        // Short of a boot sector there is nothing to claim.
        let none = claim(
            std::io::Cursor::new(&image[..sector.len() - 1]),
            &DetectOptions::new(),
        );
        assert!(matches!(none, Ok(None)), "{none:?}");
    }

    #[test]
    fn a_short_source_is_not_ours_rather_than_a_failure() {
        // The rule every probe in the ordered list follows: running out of source is an
        // answer about this family, not about every family behind it. Reported as an I/O
        // failure it would end detection, and a one-sector carved fragment is exactly the
        // shape a later probe can still recognize.
        use std::io::Cursor;
        let options = DetectOptions::new();
        assert_eq!(
            claim(Cursor::new(vec![0u8; 100]), &options).expect("not a failure"),
            None
        );
        assert_eq!(
            claim(Cursor::new(Vec::new()), &options).expect("not a failure"),
            None
        );
        // And a base past the end of the source is the same answer.
        assert_eq!(
            claim(
                Cursor::new(vec![0u8; 1024]),
                &DetectOptions::new().base(1 << 30)
            )
            .expect("not a failure"),
            None
        );
    }
}
