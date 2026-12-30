//! SHA-1, from FIPS 180-4 ("Secure Hash Standard", NIST, 2015): section 4.1.1 for the
//! functions, 4.2.1 for the constants, 5.3.1 for the initial value, and 6.1.2 for the
//! computation. Words are big-endian throughout, as the standard specifies.
//!
//! SHA-1 names a run of bytes to a tool or a record that names it so. Two runs with one SHA-1
//! have been made, so it does not say that a run is the one it was: SHA-256 is what a manifest
//! holds a run to.

use super::blocks::{Algorithm, BLOCK, Blocks};
use crate::bytes::put_u32_be;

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
    ///
    /// The sixteen words of the message schedule that later words are made from are all it keeps
    /// of the schedule, and each word is made as its round needs it.
    fn blocks(&mut self, blocks: &[[u8; BLOCK]]) {
        let mut hash = self.0;
        for block in blocks {
            let mut w = [0u32; 16];
            for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                *word = u32::from_be_bytes(*bytes);
            }
            let mut word = |t: usize| {
                if t >= 16 {
                    let mixed = w[(t - 3) % 16] ^ w[(t - 8) % 16] ^ w[(t - 14) % 16] ^ w[t % 16];
                    w[t % 16] = mixed.rotate_left(1);
                }
                w[t % 16]
            };
            // Ch and Maj are written with fewer operations than section 4.1.1 writes them, to the
            // same value. The two terms of Maj have no bit in common, so their sum is their
            // exclusive or.
            let ch = |b: u32, c: u32, d: u32| d ^ (b & (c ^ d));
            let parity = |b: u32, c: u32, d: u32| b ^ c ^ d;
            let maj = |b: u32, c: u32, d: u32| (b & c).wrapping_add(d & (b ^ c));
            let mut v = hash;
            v = twenty_rounds(v, ch, |t| word(t).wrapping_add(0x5a82_7999));
            v = twenty_rounds(v, parity, |t| word(20 + t).wrapping_add(0x6ed9_eba1));
            v = twenty_rounds(v, maj, |t| word(40 + t).wrapping_add(0x8f1b_bcdc));
            v = twenty_rounds(v, parity, |t| word(60 + t).wrapping_add(0xca62_c1d6));
            for (word, add) in hash.iter_mut().zip(v) {
                *word = word.wrapping_add(add);
            }
        }
        self.0 = hash;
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

/// Twenty rounds of step 3 of section 6.1.2 over the working variables `v`, which are mixed by
/// `f`, where `word` gives each round's word of the schedule with its constant added.
///
/// The standard moves every variable one place on after a round. Here each stays where it is and
/// the next round names it by its new place, which is its first again after five.
#[inline(always)]
fn twenty_rounds(
    v: [u32; 5],
    f: impl Fn(u32, u32, u32) -> u32,
    mut word: impl FnMut(usize) -> u32,
) -> [u32; 5] {
    let [mut a, mut b, mut c, mut d, mut e] = v;
    let round = |a: u32, b: &mut u32, c: u32, d: u32, e: &mut u32, word: u32| {
        *e = e
            .wrapping_add(word)
            .wrapping_add(f(*b, c, d))
            .wrapping_add(a.rotate_left(5));
        *b = b.rotate_left(30);
    };
    for t in [0, 5, 10, 15] {
        round(a, &mut b, c, d, &mut e, word(t));
        round(e, &mut a, b, c, &mut d, word(t + 1));
        round(d, &mut e, a, b, &mut c, word(t + 2));
        round(c, &mut d, e, a, &mut b, word(t + 3));
        round(b, &mut c, d, e, &mut a, word(t + 4));
    }
    [a, b, c, d, e]
}
