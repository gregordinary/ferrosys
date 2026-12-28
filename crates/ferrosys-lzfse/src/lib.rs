//! LZVN and LZFSE decoders in safe Rust.
//!
//! LZVN and LZFSE are two of Apple's compression encodings, and two of those an APFS compressed
//! file keeps its content in, one stream to a chunk of the file. This crate undoes one stream
//! into a buffer the caller sizes. Where a stream begins, and how many bytes it expands to, are
//! the caller's to know from the format around it. The `lzvn` and `lzfse` features of
//! [`ferrosys`](https://crates.io/crates/ferrosys) compile this crate.
//!
//! The decoders are derived from the ones in Apple's reference implementation, the `lzfse`
//! project (copyright 2015-2016 Apple Inc.), and are distributed under its BSD-3-Clause license,
//! whose text `LICENSE` carries.
//!
//! # One signature, and a bound that is the caller's
//!
//! Each decoder reads the stream at the start of its input into a caller-supplied slice, and
//! answers with a [`Decoded`]: how many bytes of the input the stream took, and how many of the
//! slice it filled. A stream is untrusted input, so the slice bounds the work: a stream that
//! would expand past it is [`Error::Overrun`]. What a decoder allocates has a bound of its own,
//! below, which no length the stream declares moves.
//!
//! What the slice holds past the bytes produced is unspecified, and so is all of it where the
//! stream is refused: a decoder may write anywhere in it.
//!
//! Producing fewer bytes than the slice holds is not an error here, and neither are bytes after
//! the stream's end, which a decoder does not read. Whether either is a fault is the caller's
//! to say, since the caller knows what it asked for. A caller that holds a stream to the whole
//! of its input compares [`Decoded::consumed`] with the input's length.
//!
//! ```
//! // An LZVN stream: a literal of five bytes, then the end-of-stream instruction.
//! let stream = [0xE5, b'h', b'e', b'l', b'l', b'o', 0x06, 0, 0, 0, 0, 0, 0, 0];
//! let mut out = [0u8; 16];
//! let decoded = ferrosys_lzfse::decompress_lzvn(&stream, &mut out)?;
//! assert_eq!(&out[..decoded.produced], b"hello");
//! assert_eq!(decoded.consumed, stream.len());
//! # Ok::<(), ferrosys_lzfse::Error>(())
//! ```
//!
//! # What a call allocates
//!
//! [`decompress_lzvn`] allocates nothing, and neither does an LZFSE stream's raw block or LZVN
//! block. An LZFSE stream's entropy-coded block allocates its literals, and frees them before the
//! stream's next block. So a call to [`decompress_lzfse`] holds at most 40,000 bytes at once,
//! however long the stream is. The block's tables, 7,888 bytes, are on the stack.
//!
//! Both decoders are pure: bytes in, bytes out, no I/O.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The crate's README, compiled as a doctest so the example on its front page is the example
/// this crate's API accepts. The item exists only while rustdoc is collecting doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod lzfse;
mod lzvn;

/// What a decoder made of one stream: the bytes of its input the stream took, and the bytes it
/// produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Decoded {
    /// The bytes of the input the stream took, from the input's first byte through the last
    /// byte of the stream's end. It is the input's length where nothing follows the stream.
    pub consumed: usize,
    /// The bytes the stream expands to, which are at the start of the output. What the output
    /// holds past them is unspecified.
    pub produced: usize,
}

/// Why a stream could not be turned back into the bytes it stands for.
///
/// Each says something different about the stream: that it is not a well-formed stream of its
/// kind, that it holds a part of its encoding this crate does not decode, or that it expands to
/// more than the caller was told it holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The stream is not a well-formed one of its kind.
    #[error("the stream does not decode: {fault}")]
    #[non_exhaustive]
    Malformed {
        /// What was wrong with it.
        fault: &'static str,
    },
    /// The stream holds a part of its encoding that this crate does not decode.
    ///
    /// The stream is read up to that part and no further, so this says nothing for or against
    /// what follows. An LZFSE block whose frequency tables are stored whole, opening with
    /// `bvx1`, is one such part.
    #[error("the stream holds {what}, which this decoder does not read")]
    #[non_exhaustive]
    Unsupported {
        /// The part of the encoding it holds.
        what: &'static str,
    },
    /// The stream expands past the buffer it was given.
    #[error("the stream expands past the {expected} bytes it was given")]
    #[non_exhaustive]
    Overrun {
        /// The buffer's length.
        expected: usize,
    },
}

/// Undo the LZVN stream at the start of `input` into `out`.
///
/// The stream ends at its end-of-stream instruction, whose eight bytes are the last it takes.
/// Bytes after them are not read, and [`Decoded::consumed`] is where they begin. Decoding
/// allocates nothing.
///
/// # Errors
///
/// [`Error::Overrun`] where the stream expands past `out`, and [`Error::Malformed`] where it is
/// not a well-formed LZVN stream.
pub fn decompress_lzvn(input: &[u8], out: &mut [u8]) -> Result<Decoded, Error> {
    lzvn::decompress(input, out)
}

/// Undo the LZFSE stream at the start of `input` into `out`.
///
/// The stream ends at its end block, whose four bytes are the last it takes. Bytes after them
/// are not read, and [`Decoded::consumed`] is where they begin. Each entropy-coded block
/// allocates for its own decoding and frees it before the next, as the crate's documentation
/// sets out under "What a call allocates".
///
/// # Errors
///
/// [`Error::Overrun`] where the stream expands past `out`, [`Error::Unsupported`] where it
/// reaches a block of a kind this crate does not decode, and [`Error::Malformed`] where it is
/// not a well-formed LZFSE stream.
pub fn decompress_lzfse(input: &[u8], out: &mut [u8]) -> Result<Decoded, Error> {
    lzfse::decompress(input, out)
}

/// Write the `count` bytes from `distance` back at `at` of `out`, as a byte at a time would: a
/// copy may reach into the run it is producing, so a distance of one and a count of ten is ten
/// copies of one byte. `false`, copying nothing, where the distance is zero or reaches before
/// the output's start. The caller holds `at + count` to the output's length.
fn copy_back(out: &mut [u8], at: usize, distance: usize, count: usize) -> bool {
    if distance == 0 || distance > at {
        return false;
    }
    let from = at - distance;
    let mut done = 0;
    // What is written repeats every `distance` bytes, so each move may take all of it that is
    // there already, from the same place: twice as much each time, and never a byte of the run
    // it is writing.
    while done < count {
        let run = (distance + done).min(count - done);
        out.copy_within(from..from + run, at + done);
        done += run;
    }
    true
}

/// The bytes a copy that may spill moves at once.
const STEP: usize = 16;

/// Write the first `count` bytes of `from` at `at` of `out`.
///
/// The copy may spill: it may write bytes past its run, to the end of `out` at most. So the caller
/// hands it an output whose bytes past the run are written again, or are none the stream produces.
/// The caller holds `count` to `from`'s length and `at + count` to the output's.
#[inline(always)]
fn copy_literal(out: &mut [u8], at: usize, from: &[u8], count: usize) {
    if count <= STEP
        && let Some(step) = from.first_chunk::<STEP>()
        && let Some(run) = out[at..].first_chunk_mut::<STEP>()
    {
        *run = *step;
        return;
    }
    out[at..at + count].copy_from_slice(&from[..count]);
}

/// [`copy_back`], where the copy may spill as [`copy_literal`]'s may.
///
/// A run of up to `STEPS` steps is copied as that many, however short it is: a stream's lengths
/// follow no pattern a processor can guess, so a test of each costs more than the bytes past it.
/// An LZVN instruction's match is a step or less nearly always, and an LZFSE command's is not.
#[inline(always)]
fn copy_back_spilling<const STEPS: usize>(
    out: &mut [u8],
    at: usize,
    distance: usize,
    count: usize,
) -> bool {
    // A step may read what the one before it wrote, and reads nothing it writes itself.
    if count <= STEPS * STEP
        && distance >= STEP
        && distance <= at
        && let Some(run) = out[at - distance..].get_mut(..distance + STEPS * STEP)
    {
        for step in 0..STEPS {
            run.copy_within(step * STEP..(step + 1) * STEP, distance + step * STEP);
        }
        return true;
    }
    copy_back_steps(out, at, distance, count)
}

/// [`copy_back_spilling`] for a longer run, or one that repeats inside a step. It is a call of its
/// own, which keeps the loops that copy the short runs small.
#[inline(never)]
fn copy_back_steps(out: &mut [u8], at: usize, distance: usize, count: usize) -> bool {
    // A step may begin at the run's last byte, and is whole inside `out` with this much room.
    if distance == 0 || distance > at || out.len() - at < count + STEP {
        return copy_back(out, at, distance, count);
    }
    let end = at + count;
    let mut to = at;
    if distance == 1 {
        let byte = out[at - 1];
        if count <= STEP {
            out[at..at + STEP].fill(byte);
        } else {
            out[at..end].fill(byte);
        }
        return true;
    }
    // From as far back as a step is long, no step reads a byte the step itself writes.
    if distance >= STEP {
        if count > 64 && distance >= count {
            out.copy_within(at - distance..at - distance + count, at);
            return true;
        }
        while to < end {
            out.copy_within(to - distance..to - distance + STEP, to);
            to += STEP;
        }
        return true;
    }
    if distance >= 8 {
        while to < end {
            out.copy_within(to - distance..to - distance + 8, to);
            to += 8;
        }
        return true;
    }
    // The bytes the run repeats, over and over to a step's length.
    let mut step = [0; STEP];
    step.copy_from_slice(&out[at - distance..at - distance + STEP]);
    let mut width = 8 * distance;
    let mut pattern = u128::from_le_bytes(step) & ((1 << width) - 1);
    while width < u128::BITS as usize {
        pattern |= pattern << width;
        width *= 2;
    }
    let step = pattern.to_le_bytes();
    // As many whole repeats as a step holds, so that each step begins where a repeat does.
    let whole = STEP - STEP % distance;
    while to < end {
        out[to..to + STEP].copy_from_slice(&step);
        to += whole;
    }
    true
}

/// Drive `decode` over every one-byte change of `stream`, a stream it decodes whole, and every
/// cut of it, into `room` bytes, and hold it to the one property every decoder here has:
/// whatever it is handed, it either produces bytes inside the buffer it was given or refuses.
///
/// Arbitrary bytes seldom get past a format's first length field, so a sweep of them reaches
/// the header and little after it. A stream the decoder reads whole, changed one byte at a
/// time, reaches every field after the header: a table, a count, a distance, the last block.
#[cfg(test)]
fn sweep_changes_of(
    stream: &[u8],
    room: usize,
    mut decode: impl FnMut(&[u8], &mut [u8]) -> Result<usize, Error>,
) {
    const GUARD: u8 = 0xee;
    let mut held = |bytes: &[u8], what: &dyn Fn() -> String| {
        let mut out = vec![GUARD; room + 64];
        if let Ok(produced) = decode(bytes, &mut out[..room]) {
            assert!(produced <= room, "{} reported {produced} of {room}", what());
        }
        assert!(
            out[room..].iter().all(|&b| b == GUARD),
            "{} wrote past the buffer it was given",
            what()
        );
    };
    let mut changed = stream.to_vec();
    for at in 0..stream.len() {
        for value in [
            stream[at] ^ 0x01,
            stream[at] ^ 0x80,
            !stream[at],
            0x00,
            0x7F,
            0xFF,
        ] {
            changed[at] = value;
            held(&changed, &|| format!("byte {at} as {value:#04x}"));
        }
        changed[at] = stream[at];
    }
    for len in 0..stream.len() {
        held(&stream[..len], &|| format!("the first {len} bytes"));
    }
}

/// `decode` as [`sweep_changes_of`] drives it: the bytes it produced, each answer held to
/// taking no more of its input than it was given.
#[cfg(test)]
fn produced(
    mut decode: impl FnMut(&[u8], &mut [u8]) -> Result<Decoded, Error>,
) -> impl FnMut(&[u8], &mut [u8]) -> Result<usize, Error> {
    move |input, out| {
        decode(input, out).map(|decoded| {
            assert!(
                decoded.consumed <= input.len(),
                "took {} bytes of {}",
                decoded.consumed,
                input.len()
            );
            decoded.produced
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_that_may_spill_writes_its_run_wherever_the_output_ends() {
        // Every byte distinct, so one taken from or written to the wrong place is seen.
        let before: Vec<u8> = (0..170u8).collect();
        let from: Vec<u8> = (170..=255u8).collect();
        for at in [0, 1, 15, 16, 17, 40, 66] {
            for count in (0..=40).chain(64..=66) {
                let end = at + count;
                for room in end..=end + 2 * STEP + 1 {
                    let before = &before[..room];
                    // As many bytes to copy from as the run takes, up to a step and one more.
                    for given in count..=count.max(STEP) + 1 {
                        let mut out = before.to_vec();
                        copy_literal(&mut out, at, &from[..given], count);
                        assert_eq!(out[..at], before[..at], "the bytes before the run");
                        assert_eq!(out[at..end], from[..count], "{count} at {at} of {room}");
                    }
                    for distance in 0..=at + 1 {
                        let mut want = before.to_vec();
                        let reaches = distance != 0 && distance <= at;
                        if reaches {
                            for i in at..end {
                                want[i] = want[i - distance];
                            }
                        }
                        for copy in [copy_back_spilling::<1>, copy_back_spilling::<2>] {
                            let mut out = before.to_vec();
                            let copied = copy(&mut out, at, distance, count);
                            assert_eq!(copied, reaches, "{distance} back at {at}");
                            assert_eq!(
                                out[..end],
                                want[..end],
                                "{count} from {distance} back at {at} of {room}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_copy_back_is_the_copy_a_byte_at_a_time_makes() {
        for at in 0..12usize {
            for distance in 0..=13 {
                for count in 0..40 {
                    let before: Vec<u8> = (0..60u8)
                        .map(|i| if usize::from(i) < at { i } else { 0xee })
                        .collect();
                    let mut out = before.clone();
                    let held = copy_back(&mut out, at, distance, count);
                    assert_eq!(held, distance != 0 && distance <= at);
                    let mut want = before;
                    if held {
                        for i in at..at + count {
                            want[i] = want[i - distance];
                        }
                    }
                    assert_eq!(out, want, "{count} from {distance} back at {at}");
                }
            }
        }
    }
}
