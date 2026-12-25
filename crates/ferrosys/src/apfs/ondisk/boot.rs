//! The embedded boot driver's description: how long the driver is, and where it lies.
//!
//! A container a machine starts from holds a UEFI driver that reads APFS, for firmware that
//! does not (Apple File System Reference, pp. 22-25). The container superblock names one
//! block, a physical object giving the driver's length in bytes and the runs of blocks it is
//! kept in. The description on a volume Apple's converter wrote sat at these offsets.
//!
//! This module is pure: it moves bytes to and from values and does no I/O.

use crate::bytes::{get_arr, get_u32, put_arr, put_u32};

use super::{BlockRange, ObjectHeader, ParseError};

/// The signature a boot driver's description carries, at offset 32.
pub const BOOT_DRIVER_MAGIC: [u8; 4] = *b"JSDR";

/// The version of the description the reference lays out, the only one.
pub const BOOT_DRIVER_VERSION: u32 = 1;

/// The embedded boot driver's description (Apple File System Reference, pp. 24-25).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BootDriver {
    /// Offset 0. The object header.
    pub header: ObjectHeader,
    /// Offset 36. The description's version.
    pub version: u32,
    /// Offset 40. The driver's length in bytes.
    pub length: u32,
    /// Offset 176, past sixteen reserved words. The runs of blocks the driver is kept in, in
    /// order, as many as offset 44 counts.
    pub extents: Vec<BlockRange>,
}

impl BootDriver {
    /// Bytes before the extents.
    pub const SIZE: usize = 176;

    /// Recover a description from `buf`, the block that holds it.
    ///
    /// # Errors
    ///
    /// [`ParseError::BadMagic`] where offset 32 does not hold [`BOOT_DRIVER_MAGIC`], and
    /// [`ParseError::TooShort`] where `buf` is shorter than the description or than the
    /// extents it counts.
    pub fn read_from(buf: &[u8]) -> Result<Self, ParseError> {
        ParseError::need("boot driver description", Self::SIZE, buf)?;
        let magic: [u8; 4] = get_arr(buf, 32);
        if magic != BOOT_DRIVER_MAGIC {
            return Err(ParseError::BadMagic {
                structure: "boot driver description",
                found: magic,
            });
        }
        let end = (get_u32(buf, 44) as usize)
            .saturating_mul(BlockRange::SIZE)
            .saturating_add(Self::SIZE);
        ParseError::need("boot driver extents", end, buf)?;
        Ok(Self {
            header: ObjectHeader::read_from(buf)?,
            version: get_u32(buf, 36),
            length: get_u32(buf, 40),
            extents: (Self::SIZE..end)
                .step_by(BlockRange::SIZE)
                .map(|at| BlockRange::read(buf, at))
                .collect(),
        })
    }

    /// Write the description into `buf`, magic included and the reserved words zero. The
    /// checksum field is written as [`header`](Self::header) holds it.
    ///
    /// # Panics
    ///
    /// Where `buf` is shorter than the description with its extents.
    pub fn write_to(&self, buf: &mut [u8]) {
        let end = Self::SIZE + BlockRange::SIZE * self.extents.len();
        assert!(
            buf.len() >= end,
            "a boot driver's description needs {end} bytes and was given {}",
            buf.len()
        );
        self.header.write_to(buf);
        put_arr(buf, 32, &BOOT_DRIVER_MAGIC);
        put_u32(buf, 36, self.version);
        put_u32(buf, 40, self.length);
        put_u32(buf, 44, self.extents.len() as u32);
        buf[48..Self::SIZE].fill(0);
        for (i, extent) in self.extents.iter().enumerate() {
            extent.write(buf, Self::SIZE + BlockRange::SIZE * i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::get_u64;

    fn sample() -> BootDriver {
        BootDriver {
            header: ObjectHeader {
                checksum: 0xAABB,
                oid: 278,
                xid: 2,
                type_word: 0x4000_0014,
                subtype: 0,
            },
            version: BOOT_DRIVER_VERSION,
            length: 713_048,
            extents: vec![
                BlockRange {
                    start: 279,
                    count: 170,
                },
                BlockRange {
                    start: 500,
                    count: 5,
                },
            ],
        }
    }

    #[test]
    fn a_description_reads_back_as_it_was_written() {
        let mut buf = vec![0xFFu8; 4096];
        sample().write_to(&mut buf);
        assert_eq!(BootDriver::read_from(&buf), Ok(sample()));
        assert_eq!(&buf[32..36], b"JSDR");
        assert_eq!(get_u32(&buf, 40), 713_048);
        assert_eq!(get_u32(&buf, 44), 2);
        assert!(buf[48..176].iter().all(|&b| b == 0), "the reserved words");
        assert_eq!((get_u64(&buf, 176), get_u64(&buf, 184)), (279, 170));
        assert_eq!((get_u64(&buf, 192), get_u64(&buf, 200)), (500, 5));
    }

    #[test]
    fn a_count_of_extents_is_held_to_what_the_block_holds() {
        let mut buf = vec![0u8; 4096];
        sample().write_to(&mut buf);
        // The most a block of 4096 bytes holds after 176, and one more.
        put_u32(&mut buf, 44, 245);
        assert_eq!(
            BootDriver::read_from(&buf).map(|d| d.extents.len()),
            Ok(245)
        );
        for count in [246, u32::MAX] {
            put_u32(&mut buf, 44, count);
            assert!(matches!(
                BootDriver::read_from(&buf),
                Err(ParseError::TooShort { got: 4096, .. })
            ));
        }
    }

    #[test]
    fn another_signature_is_not_a_description() {
        let mut buf = vec![0u8; 4096];
        sample().write_to(&mut buf);
        buf[32] = b'X';
        assert_eq!(
            BootDriver::read_from(&buf),
            Err(ParseError::BadMagic {
                structure: "boot driver description",
                found: *b"XSDR"
            })
        );
    }
}
