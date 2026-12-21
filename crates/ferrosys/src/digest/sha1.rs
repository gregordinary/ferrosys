//! SHA-1, from FIPS 180-4 ("Secure Hash Standard", NIST, 2015): section 4.1.1 for the
//! functions, 4.2.1 for the constants, 5.3.1 for the initial value, and 6.1.2 for the
//! computation. Words are big-endian throughout, as the standard specifies.
//!
//! SHA-1 names a run of bytes to a tool or a record that names it so. Two runs with one SHA-1
//! have been made, so it does not say that a run is the one it was: SHA-256 is what a manifest
//! holds a run to.

use super::blocks::{Algorithm, BLOCK, Blocks};
use crate::bytes::{get_u32_be, put_u32_be};

/// A SHA-1 digest of bytes handed in a piece at a time.
pub(crate) type Sha1 = Blocks<State>;

/// The five words of the hash value.
pub(crate) struct State([u32; 5]);

impl Algorithm for State {
    type Output = [u8; 20];

    /// The initial hash value of section 5.3.1.
    const INITIAL: Self = Self([
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ]);

    /// The computation of section 6.1.2.
    fn block(&mut self, block: &[u8; BLOCK]) {
        let mut w = [0u32; 80];
        for (t, word) in w.iter_mut().take(16).enumerate() {
            *word = get_u32_be(block, t * 4);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.0;
        for (t, word) in w.into_iter().enumerate() {
            let (f, k) = match t {
                0..20 => ((b & c) ^ (!b & d), 0x5a82_7999),
                20..40 => (b ^ c ^ d, 0x6ed9_eba1),
                40..60 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (word, add) in self.0.iter_mut().zip([a, b, c, d, e]) {
            *word = word.wrapping_add(add);
        }
    }

    fn length(bits: u64) -> [u8; 8] {
        bits.to_be_bytes()
    }

    fn output(self) -> [u8; 20] {
        let mut out = [0u8; 20];
        for (i, word) in self.0.into_iter().enumerate() {
            put_u32_be(&mut out, i * 4, word);
        }
        out
    }
}
