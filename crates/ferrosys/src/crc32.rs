//! CRC-32/ISO-HDLC: the CRC a GPT header and its partition entry array each carry.
//!
//! The UEFI specification (2.10, section 5.3.2) calls the field a "32-bit CRC" and names no
//! parameters. The parameters are the CRC catalogue's CRC-32/ISO-HDLC (Greg Cook's catalogue
//! of parametrised CRC algorithms, citing ITU-T V.42): width 32, polynomial
//! `0x04C1_1DB7` taken least-significant bit first, initial value and final XOR `0xFFFF_FFFF`,
//! check `0xCBF4_3926` over the nine ASCII bytes `123456789`, and residue `0xDEBB_20E3`. That
//! a GPT uses these is observed: every header and entry array the pinned `sfdisk` writes, at
//! 512 and at 4096 bytes a block, verifies under them.
//!
//! It runs on the engine in [`crc`](crate::crc), as [`crc32c`](crate::crc32c::crc32c) does,
//! and has the same shape: a continuation with no final inversion, so a caller checksums a
//! record around a field it holds as zero by passing the state across the field.
//!
//! This module is pure and allocates nothing.

use crate::crc::{Tables, tables, update};

/// The reflected polynomial: `0x04C1_1DB7` reflected is `0xEDB8_8320`.
pub(crate) const POLY: u32 = 0xEDB8_8320;

/// The engine's tables for [`POLY`], built at compile time.
pub(crate) const TABLES: Tables = tables(POLY);

/// CRC-32/ISO-HDLC of `data`, continued from `seed`.
///
/// The raw state is returned, with no final inversion, and an empty `data` returns `seed`.
/// A message's CRC, the value a GPT header records, is `!crc32(!0, data)`.
#[must_use]
pub(crate) fn crc32(seed: u32, data: &[u8]) -> u32 {
    update(&TABLES, seed, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_catalogue_check_value() {
        assert_eq!(!crc32(!0, b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_message_followed_by_its_crc_leaves_the_catalogue_residue() {
        // The residue is the register after a message and its CRC, least significant byte
        // first, before the final XOR: the same for every message.
        for message in [&b"123456789"[..], b"", b"ferrosys"] {
            let mut codeword = message.to_vec();
            codeword.extend_from_slice(&(!crc32(!0, message)).to_le_bytes());
            assert_eq!(crc32(!0, &codeword), 0xDEBB_20E3);
        }
    }

    // The headers the pinned `sfdisk` writes are verified where a header is read, in
    // `partition::gpt`.
}
