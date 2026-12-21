//! MD5, from RFC 1321 ("The MD5 Message-Digest Algorithm", R. Rivest, 1992): section 3.3 for
//! the initial state, 3.4 for the rounds and the table of sines, and 3.5 for the output. Words
//! are little-endian throughout, as the document specifies.
//!
//! MD5 names a run of bytes to a tool or a record that names it so. Two runs with one MD5 can be
//! made at will, so it does not say that a run is the one it was: SHA-256 is what a manifest
//! holds a run to.

use super::blocks::{Algorithm, BLOCK, Blocks};
use crate::bytes::{get_u32, put_u32};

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

    /// The four rounds of section 3.4.
    fn block(&mut self, block: &[u8; BLOCK]) {
        let mut x = [0u32; 16];
        for (k, word) in x.iter_mut().enumerate() {
            *word = get_u32(block, k * 4);
        }
        let [mut a, mut b, mut c, mut d] = self.0;
        for (i, (t, round)) in T.into_iter().zip((0..4).flat_map(|r| [r; 16])).enumerate() {
            // Each round mixes three of the words its own way, and takes the block's words in
            // its own order.
            let (mixed, k) = match round {
                0 => ((b & c) | (!b & d), i),
                1 => ((b & d) | (c & !d), 5 * i + 1),
                2 => (b ^ c ^ d, 3 * i + 5),
                _ => (c ^ (b | !d), 7 * i),
            };
            let turned = a
                .wrapping_add(mixed)
                .wrapping_add(x[k % 16])
                .wrapping_add(t)
                .rotate_left(SHIFTS[round][i % 4]);
            (a, b, c, d) = (d, b.wrapping_add(turned), b, c);
        }
        for (word, add) in self.0.iter_mut().zip([a, b, c, d]) {
            *word = word.wrapping_add(add);
        }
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
