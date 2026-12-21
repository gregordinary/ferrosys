//! A GUID as a GPT stores one, and its text form.
//!
//! The layout is the UEFI specification's (2.10, Appendix A, Tables A.1 and A.2): `TimeLow`
//! (4 bytes), `TimeMid` (2) and `TimeHighAndVersion` (2), each little-endian, then
//! `ClockSeqHighAndReserved`, `ClockSeqLow` and the 6-byte `Node` as single bytes. The text
//! form is the five fields in hexadecimal, `aabbccdd-eeff-gghh-iijj-kkllmmnnoopp`, as RFC 4122
//! writes it. So the first eight bytes of the text are the first eight on disk in another order,
//! and the last eight are the same bytes in the same order. The appendix gives no worked
//! example; the GUIDs the pinned `sfdisk` prints for its own tables are the vectors (observed),
//! held in the GPT module's tests.
//!
//! This module is pure and allocates nothing.

use std::fmt;

use crate::bytes::{get_u16, get_u32};

/// A GUID as a GPT holds one: a disk's, a partition type's, or a partition's own.
///
/// The sixteen bytes are kept in the order the disk stores them, so two GUIDs are equal exactly
/// when their bytes are. [`Display`](fmt::Display) writes the text form in upper case, as the
/// specification writes the partition type GUIDs it defines.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The GUID stored as `bytes`, in the order a GPT holds them.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Guid {
        Guid(bytes)
    }

    /// The sixteen bytes, in the order a GPT holds them.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    /// The GPT-ordered GUID at byte `off` of `buf`, which holds sixteen bytes there.
    pub(crate) fn at(buf: &[u8], off: usize) -> Guid {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&buf[off..off + 16]);
        Guid(bytes)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        let time_low = get_u32(b, 0);
        let time_mid = get_u16(b, 4);
        let time_high = get_u16(b, 6);
        write!(
            f,
            "{time_low:08X}-{time_mid:04X}-{time_high:04X}-{:02X}{:02X}-",
            b[8], b[9]
        )?;
        b[10..].iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_three_fields_are_little_endian_and_the_rest_in_order() {
        let guid = Guid::from_bytes(std::array::from_fn(|i| i as u8));
        assert_eq!(guid.to_string(), "03020100-0504-0706-0809-0A0B0C0D0E0F");
        assert_eq!(
            format!("{guid:?}"),
            "Guid(03020100-0504-0706-0809-0A0B0C0D0E0F)"
        );
    }

    #[test]
    fn the_bytes_come_back_as_they_went_in() {
        let bytes = [0xA5; 16];
        assert_eq!(Guid::from_bytes(bytes).to_bytes(), bytes);
        assert_eq!(
            Guid::from_bytes([0; 16]).to_string(),
            "00000000-0000-0000-0000-000000000000"
        );
    }
}
