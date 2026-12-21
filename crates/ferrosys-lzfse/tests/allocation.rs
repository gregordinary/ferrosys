//! What a call allocates, measured.
//!
//! The crate documents a bound on what each decoder allocates, and this holds both decoders to
//! it with a global allocator that counts the bytes held and their peak. The count is the
//! process's, so the process has one thread, the one that decodes: this target is a program of
//! its own (`harness = false` in the crate's manifest). The test harness runs each test on a
//! thread it starts and keeps its own thread beside it, which allocates while a test runs, so
//! under it a measure holds bytes no decoder asked for. A failed assertion is a panic, which
//! fails the program and the run.

#![forbid(unsafe_code)]

use ferrosys_lzfse::{decompress_lzfse, decompress_lzvn};
use peak_alloc::PeakAlloc;

#[global_allocator]
static COUNTED: PeakAlloc = PeakAlloc;

/// The most heap an LZFSE call holds at once on a 64-bit target, as the crate documents it: an
/// entropy-coded block's literals at their most, 40,000 bytes, and its decoding tables.
const DOCUMENTED: usize = 73_792;

/// The heap `decode` holds at its peak, beyond what was held when it began.
fn peak_of(decode: impl FnOnce()) -> usize {
    let before = COUNTED.current_usage();
    COUNTED.reset_peak_usage();
    decode();
    COUNTED.peak_usage() - before
}

/// The first bytes, eight to a word, of the code an entropy-coded block's header gives each
/// frequency in: a frequency of 0 as the two bits `00`, and one of 24 to 1,047 as the four bits
/// `1111` and then ten bits of the frequency less 24, each code from the lowest bit up.
fn frequency_code(frequencies: &[u16]) -> Vec<u8> {
    let mut code = Vec::new();
    let (mut pending, mut bits) = (0u32, 0u32);
    for &frequency in frequencies {
        let (value, width) = match frequency {
            0 => (0, 2),
            24..=1047 => (u32::from(frequency - 24) << 4 | 0b1111, 14),
            _ => unreachable!("a frequency this test does not code"),
        };
        pending |= value << bits;
        bits += width;
        while bits >= 8 {
            code.push(pending as u8);
            pending >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        code.push(pending as u8);
    }
    code
}

/// An entropy-coded block of `literals` bytes of `a`, copied four to a command.
///
/// Each of the four alphabets holds one symbol, in all of its states, so no state reads a bit:
/// a literal length of 4, a match length of 0, a distance of 1, and the byte `a`. Each payload
/// is the least the encoding allows, none for the literals and seven bytes for the commands,
/// and every decoder starts in state 0.
fn block_of_literals(literals: u32) -> Vec<u8> {
    // Literal lengths (20 symbols), match lengths (20), distances (64) and literal bytes (256),
    // in the order the header packs them.
    let mut frequencies = [0u16; 360];
    frequencies[4] = 64;
    frequencies[20] = 64;
    frequencies[40 + 1] = 256;
    frequencies[104 + usize::from(b'a')] = 1024;
    let tables = frequency_code(&frequencies);

    let commands = u64::from(literals / 4);
    let command_payload = 7u64;
    // The literals, their payload's bytes, the commands and the bits of the literal payload's
    // last byte; then the four literal states, the command payload's bytes and the bits of its
    // last byte; then the header's length and the three command states. A count of bits is
    // stored as one less, so 7 is all eight.
    let words = [
        u64::from(literals) | commands << 40 | 7 << 60,
        command_payload << 40 | 7 << 60,
        32 + tables.len() as u64,
    ];
    let mut block = b"bvx2".to_vec();
    block.extend_from_slice(&literals.to_le_bytes());
    for word in words {
        block.extend_from_slice(&word.to_le_bytes());
    }
    block.extend_from_slice(&tables);
    block.extend_from_slice(&[0; 7]);
    block
}

fn main() {
    each_decoder_holds_no_more_heap_than_the_crate_documents();
    println!("each decoder holds no more heap than the crate documents: ok");
}

fn each_decoder_holds_no_more_heap_than_the_crate_documents() {
    // LZVN: a literal of five bytes, then the end-of-stream instruction.
    let lzvn = [
        0xE5, b'h', b'e', b'l', b'l', b'o', 0x06, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut out = vec![0u8; 16];
    let mut answer = None;
    assert_eq!(
        peak_of(|| answer = Some(decompress_lzvn(&lzvn, &mut out))),
        0,
        "an LZVN stream"
    );
    assert_eq!(answer.and_then(Result::ok).map(|d| d.produced), Some(5));

    // LZFSE's raw block, and its LZVN block reaching back into it.
    let mut raw_then_lzvn = b"bvx-\x04\0\0\0abcd".to_vec();
    let match_four_back = [0x08, 0x04, 0x06, 0, 0, 0, 0, 0, 0, 0];
    raw_then_lzvn.extend_from_slice(b"bvxn");
    raw_then_lzvn.extend_from_slice(&4u32.to_le_bytes());
    raw_then_lzvn.extend_from_slice(&(match_four_back.len() as u32).to_le_bytes());
    raw_then_lzvn.extend_from_slice(&match_four_back);
    raw_then_lzvn.extend_from_slice(b"bvx$");
    let mut answer = None;
    assert_eq!(
        peak_of(|| answer = Some(decompress_lzfse(&raw_then_lzvn, &mut out))),
        0,
        "raw and LZVN blocks"
    );
    assert_eq!(answer.and_then(Result::ok).map(|d| d.produced), Some(8));

    // Three entropy-coded blocks, two of them holding the most literals a block may: the peak
    // is one block's, since each frees what it took before the next.
    let mut stream = Vec::new();
    for literals in [40_000, 4, 40_000] {
        stream.extend_from_slice(&block_of_literals(literals));
    }
    stream.extend_from_slice(b"bvx$");
    let mut out = vec![0u8; 80_004];
    let mut answer = None;
    let peak = peak_of(|| answer = Some(decompress_lzfse(&stream, &mut out)));
    let decoded = answer
        .expect("the decoder ran")
        .expect("the stream decodes");
    assert_eq!((decoded.consumed, decoded.produced), (stream.len(), 80_004));
    assert!(out.iter().all(|&b| b == b'a'));
    if cfg!(target_pointer_width = "64") {
        assert_eq!(peak, DOCUMENTED, "the peak of entropy-coded blocks");
    } else {
        assert!(peak <= DOCUMENTED, "a peak of {peak} bytes");
    }
}
