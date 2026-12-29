//! crc32c (Castagnoli CRC-32): the reflected CRC-32C primitive.
//!
//! This is the reflected CRC-32C, the Castagnoli polynomial taken least-significant bit
//! first, that filesystem metadata checksums are built from. It runs on the engine in
//! [`crc`](crate::crc), which holds the tables and the eight-bytes-at-a-time loop every CRC
//! here shares. The function is a *continuation*: `seed` is the starting CRC state and the
//! result is returned with no final inversion, so a caller chains a base seed, an object's
//! identity, and the object's bytes into one running checksum. The standalone CRC-32C
//! "check" value, the reflected form with an initial and final XOR of `0xFFFF_FFFF`, is
//! asserted in the tests to pin the polynomial and bit order.
//!
//! This module is pure and allocates nothing.

#[cfg(feature = "ext")]
use crate::crc::unwind;
use crate::crc::{Tables, tables, update};

/// The reflected Castagnoli polynomial: `0x1EDC_6F41` reflected is `0x82F6_3B78`.
pub(crate) const POLY: u32 = 0x82F6_3B78;

/// The engine's tables for [`POLY`], built at compile time.
pub(crate) const TABLES: Tables = tables(POLY);

/// crc32c of `data`, continued from `seed`.
///
/// No final inversion is applied: the raw CRC state is returned so a caller chains a
/// base seed, an object's identity, and its bytes into one running checksum. With an
/// empty `data` the seed is returned unchanged. To obtain the standalone CRC-32C check
/// value of a message, seed with `!0` and invert the result.
#[must_use]
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    update(&TABLES, seed, data)
}

/// The state [`crc32c`] was continued from, where `state` is what it gave over `data`.
///
/// A block that records its checksum and holds every byte the checksum covers says by this what
/// the checksum was seeded with, whether or not anything else still does.
#[cfg(feature = "ext")]
pub(crate) fn crc32c_seed(state: u32, data: &[u8]) -> u32 {
    unwind(&TABLES, state, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_standard_check_value() {
        // The CRC-32C check value: reflected, init and xor-out of 0xFFFFFFFF over
        // the nine ASCII bytes "123456789". This pins the polynomial and bit order.
        assert_eq!(crc32c(!0, b"123456789") ^ !0, 0xE306_9283);
    }

    #[test]
    fn known_seed_over_a_single_zero_byte() {
        // A regression anchor independent of the check value: one zero byte folds the
        // table entry for the low seed byte.
        assert_eq!(crc32c(0, &[0]), TABLES[0][0]);
        assert_eq!(crc32c(0, &[0]), 0);
    }
}
