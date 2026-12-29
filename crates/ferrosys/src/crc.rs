//! The engine both of this crate's CRCs run on: a reflected 32-bit CRC over any polynomial,
//! table-driven and eight bytes at a time.
//!
//! [`crc32c`](crate::crc32c::crc32c) and [`crc32`](crate::crc32::crc32) are the same
//! arithmetic over different polynomials: each shifts its state toward the least significant
//! bit, so each is the reflected form, and each is a 32-bit register. What a polynomial
//! decides is a set of tables, built here at compile time, and what a message decides is the
//! loop over them, which is here once.
//!
//! The bytes are consumed eight at a time through eight tables, the slicing-by-8 method of
//! Kounavis and Berry ("A Systematic Approach to Building High Performance Software-based CRC
//! Generators", ISCC 2005). Table `k` holds, for each byte value, the CRC that byte
//! contributes when `k` further bytes follow it, so one step folds eight bytes with eight
//! independent lookups where a byte-at-a-time loop makes eight dependent ones. The tail of
//! fewer than eight bytes goes through the first table a byte at a time, which is the same
//! arithmetic with `k` zero.
//!
//! This module is pure and allocates nothing.

/// The eight lookup tables of one reflected polynomial. `Tables[0]` is one byte's worth of
/// polynomial division per entry, and `Tables[k]` is that byte followed by `k` zero bytes.
pub(crate) type Tables = [[u32; 256]; 8];

/// Build the tables for the reflected polynomial `poly`, the form whose bit for `x^0` is the
/// most significant.
pub(crate) const fn tables(poly: u32) -> Tables {
    let mut tables = [[0u32; 256]; 8];
    let mut n = 0usize;
    while n < 256 {
        let mut crc = n as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                poly ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][n] = crc;
        n += 1;
    }
    // One more zero byte after each entry of the table before: shift it a byte along and
    // fold the byte that falls out back in through the first table.
    let mut k = 1usize;
    while k < 8 {
        let mut n = 0usize;
        while n < 256 {
            let prev = tables[k - 1][n];
            tables[k][n] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            n += 1;
        }
        k += 1;
    }
    tables
}

/// The CRC state after `data`, continued from `seed`, over `tables`. No inversion is applied
/// on either side: the caller's CRC decides its initial value and its final XOR.
#[inline]
pub(crate) fn update(tables: &Tables, seed: u32, data: &[u8]) -> u32 {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = tables;
    let (words, tail) = data.as_chunks::<8>();
    let mut crc = seed;
    for word in words {
        // The first four bytes meet the running CRC, so they are looked up through it; the
        // last four are looked up as themselves. The table index is how many bytes follow.
        let low = crc ^ crate::bytes::get_u32(word, 0);
        crc = t7[(low & 0xff) as usize]
            ^ t6[((low >> 8) & 0xff) as usize]
            ^ t5[((low >> 16) & 0xff) as usize]
            ^ t4[(low >> 24) as usize]
            ^ t3[usize::from(word[4])]
            ^ t2[usize::from(word[5])]
            ^ t1[usize::from(word[6])]
            ^ t0[usize::from(word[7])];
    }
    for &byte in tail {
        crc = (crc >> 8) ^ t0[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    crc
}

/// The CRC state before `data`, where `state` is the one after it: [`update`] undone.
///
/// A step of [`update`] over one byte shifts the state a byte along and folds in the entry of
/// the first table that the byte chose. The shift leaves the most significant byte zero, and no
/// two of that table's entries share theirs, since the polynomial has a constant term. So that
/// byte of the state names the entry, and the entry gives back what was shifted out.
#[cfg(any(test, feature = "ext"))]
pub(crate) fn unwind(tables: &Tables, state: u32, data: &[u8]) -> u32 {
    let mut entry_of = [0u8; 256];
    for (index, entry) in (0..=u8::MAX).zip(&tables[0]) {
        entry_of[(entry >> 24) as usize] = index;
    }
    data.iter().rev().fold(state, |state, &byte| {
        let index = entry_of[(state >> 24) as usize];
        ((state ^ tables[0][usize::from(index)]) << 8) | u32::from(index ^ byte)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each CRC the engine runs, as its polynomial and the tables its module built from it.
    const CRCS: [(&str, u32, &Tables); 2] = [
        ("crc32c", crate::crc32c::POLY, &crate::crc32c::TABLES),
        ("crc32", crate::crc32::POLY, &crate::crc32::TABLES),
    ];

    /// The polynomial division itself, a bit at a time: the definition every table is a
    /// precomputation of, and so the reference the tables are held to.
    fn bitwise(poly: u32, seed: u32, data: &[u8]) -> u32 {
        let mut crc = seed;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    poly ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        crc
    }

    /// Bytes that are not a pattern a table could get right by accident: a linear
    /// congruential sequence, so every run differs from the next.
    fn noise(len: usize, mut state: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 56) as u8
            })
            .collect()
    }

    #[test]
    fn every_table_is_its_byte_followed_by_that_many_zero_bytes() {
        for (name, poly, tables) in CRCS {
            for (k, table) in tables.iter().enumerate() {
                for byte in 0..=255u8 {
                    let mut message = vec![0u8; k + 1];
                    message[0] = byte;
                    assert_eq!(
                        table[usize::from(byte)],
                        bitwise(poly, 0, &message),
                        "{name} table {k}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_step_of_either_length_is_the_division_from_every_state_over_every_byte() {
        // The division and a step of the engine are each linear over exclusive-or in the state
        // and the bytes: the division by what it is, and a step because its tables are, which
        // is held to every pair of indices here. Two linear functions that agree on each single
        // bit agree on every input, and a message is a run of steps, so this holds the engine
        // to the definition over every message from every seed.
        for (name, poly, tables) in CRCS {
            for (k, table) in tables.iter().enumerate() {
                for a in 0..256 {
                    for b in 0..256 {
                        assert_eq!(table[a ^ b], table[a] ^ table[b], "{name} table {k}");
                    }
                }
            }
            for len in [1, 8] {
                let zeros = vec![0u8; len];
                for bit in 0..32 {
                    let seed = 1 << bit;
                    assert_eq!(update(tables, seed, &zeros), bitwise(poly, seed, &zeros));
                }
                for bit in 0..8 * len {
                    let mut data = zeros.clone();
                    data[bit / 8] = 1 << (bit % 8);
                    assert_eq!(update(tables, 0, &data), bitwise(poly, 0, &data), "{name}");
                }
            }
        }
    }

    #[test]
    fn every_length_and_alignment_matches_the_bitwise_definition() {
        // Every length across several eight-byte steps, so each count of tail bytes meets each
        // count of whole steps, and every starting offset inside a word, so a slice that does
        // not begin on an eight-byte boundary is covered too.
        let bytes = noise(4096 + 8, 0x5eed);
        for (name, poly, tables) in CRCS {
            for start in 0..8 {
                for len in 0..80 {
                    let data = &bytes[start..start + len];
                    for seed in [0, !0, 0x1234_5678] {
                        assert_eq!(
                            update(tables, seed, data),
                            bitwise(poly, seed, data),
                            "{name}, start {start}, length {len}, seed {seed:#x}"
                        );
                    }
                }
            }
            // And one long run, the size of a tree block.
            assert_eq!(
                update(tables, !0, &bytes[3..4099]),
                bitwise(poly, !0, &bytes[3..4099]),
                "{name}"
            );
        }
    }

    #[test]
    fn empty_input_returns_the_seed() {
        for (_, _, tables) in CRCS {
            assert_eq!(update(tables, 0, b""), 0);
            assert_eq!(update(tables, 0xdead_beef, b""), 0xdead_beef);
        }
    }

    #[test]
    fn continuation_equals_a_single_pass() {
        // Feeding the state forward across two calls equals one pass over the join, which is
        // what lets a caller checksum a record around a field it holds as zero.
        for (_, _, tables) in CRCS {
            let whole = update(tables, !0, b"ferrosys");
            let split = update(tables, update(tables, !0, b"ferro"), b"sys");
            assert_eq!(whole, split);
        }
    }

    #[test]
    fn a_state_unwound_over_what_it_was_folded_over_is_the_one_it_began_at() {
        for (name, _, tables) in CRCS {
            for len in [0, 1, 2, 7, 8, 9, 63, 1012, 4084] {
                let data = noise(len, 0x9e37_79b9 ^ len as u64);
                for seed in [0, 1, !0, 0x8000_0000, 0x1234_5678] {
                    let state = update(tables, seed, &data);
                    assert_eq!(
                        unwind(tables, state, &data),
                        seed,
                        "{name} over {len} bytes"
                    );
                }
            }
        }
    }
}
