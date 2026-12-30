//! MD5, from RFC 1321 ("The MD5 Message-Digest Algorithm", R. Rivest, 1992): section 3.3 for
//! the initial state, 3.4 for the rounds and the table of sines, and 3.5 for the output. Words
//! are little-endian throughout, as the document specifies.
//!
//! MD5 names a run of bytes to a tool or a record that names it so. Two runs with one MD5 can be
//! made at will, so it does not say that a run is the one it was: SHA-256 is what a manifest
//! holds a run to.

use super::blocks::{Algorithm, BLOCK, Blocks};
use crate::bytes::put_u32;

/// An MD5 digest of bytes handed in a piece at a time.
pub(crate) type Md5 = Blocks<State>;

/// The table of section 3.4: element `i`, counted from one, is the whole part of 4294967296
/// times the absolute value of the sine of `i` radians.
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// How far each step of a round rotates, a round to a row, its four taken in turn.
const SHIFTS: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// The four words A, B, C and D.
pub(crate) struct State([u32; 4]);

impl Algorithm for State {
    type Output = [u8; 16];

    /// The words of section 3.3.
    const INITIAL: Self = Self([0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]);

    /// The four rounds of section 3.4. Each mixes three of the words its own way, and takes the
    /// block's words in its own order.
    fn blocks(&mut self, blocks: &[[u8; BLOCK]]) {
        let mut state = self.0;
        for block in blocks {
            let mut x = [0u32; 16];
            for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
                *word = u32::from_le_bytes(*bytes);
            }
            // F is written with fewer operations than the document writes it, to the same value.
            // G's two terms have no bit in common, so their sum is their inclusive or.
            let f = |b: u32, c: u32, d: u32| d ^ (b & (c ^ d));
            let g = |b: u32, c: u32, d: u32| (b & d).wrapping_add(c & !d);
            let h = |b: u32, c: u32, d: u32| b ^ c ^ d;
            let i = |b: u32, c: u32, d: u32| c ^ (b | !d);
            let mut v = state;
            v = round::<0>(v, &x, f, |k| k);
            v = round::<1>(v, &x, g, |k| 5 * k + 1);
            v = round::<2>(v, &x, h, |k| 3 * k + 5);
            v = round::<3>(v, &x, i, |k| 7 * k);
            for (word, add) in state.iter_mut().zip(v) {
                *word = word.wrapping_add(add);
            }
        }
        self.0 = state;
    }

    fn length(bits: u64) -> [u8; 8] {
        bits.to_le_bytes()
    }

    fn output(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, word) in self.0.into_iter().enumerate() {
            put_u32(&mut out, i * 4, word);
        }
        out
    }
}

/// Round `R` of section 3.4, counted from zero: sixteen steps over the words `v` that mix by
/// `mix`, step `k` with the word of the block `x` that `order` gives for it, modulo 16.
///
/// The document names the words in each step's order. Here each stays where it is and the next
/// step names it by its new place, which is its first again after four.
#[inline(always)]
fn round<const R: usize>(
    v: [u32; 4],
    x: &[u32; 16],
    mix: impl Fn(u32, u32, u32) -> u32,
    order: impl Fn(usize) -> usize,
) -> [u32; 4] {
    let [mut a, mut b, mut c, mut d] = v;
    let step = |a: u32, b: u32, c: u32, d: u32, k: usize| {
        a.wrapping_add(x[order(k) % 16])
            .wrapping_add(T[R * 16 + k])
            .wrapping_add(mix(b, c, d))
            .rotate_left(SHIFTS[R][k % 4])
            .wrapping_add(b)
    };
    for k in [0, 4, 8, 12] {
        a = step(a, b, c, d, k);
        d = step(d, a, b, c, k + 1);
        c = step(c, d, a, b, k + 2);
        b = step(b, c, d, a, k + 3);
    }
    [a, b, c, d]
}
