//! LZFSE, decoded.
//!
//! The input is a filesystem's own bytes and therefore untrusted, and every bound the decoder
//! reads is one this crate's tests hold it to. The decoder is derived from the one in Apple's
//! reference implementation, the `lzfse` project (copyright 2015-2016 Apple Inc., under the
//! BSD-3-Clause license, whose text the crate's `LICENSE` carries): its value tables, the
//! build of its decoding tables and its bit reader follow that decoder's.
//!
//! This module is pure — bytes in, bytes out, no I/O — and what it decodes is one *stream*.
//!
//! # The encoding
//!
//! A stream is a run of blocks, each opening with four bytes that say what it is:
//!
//! | Magic | Block | What follows the magic |
//! |---|---|---|
//! | `bvx-` | raw bytes | their count, then the bytes |
//! | `bvxn` | an LZVN stream | the bytes it produces and its own length, then the stream |
//! | `bvx2` | entropy-coded | a header with packed frequency tables, the literals, the commands |
//! | `bvx$` | the end of the stream | nothing |
//!
//! Every count is a little-endian 32-bit word. A block's matches reach back into everything the
//! stream has produced, the blocks before it included. `bvx1`, an entropy-coded block whose
//! tables are stored whole, is refused as [`Error::Unsupported`], and nothing after its magic is
//! read: every stream the decoder is held to is made of the four kinds above.
//!
//! # An entropy-coded block
//!
//! The block's literal bytes and its commands are coded with finite-state entropy: a decoder is
//! in one of a power-of-two number of states, each state stands for a symbol, and moving to the
//! next state takes a few bits from the stream. The header gives, for each of four alphabets,
//! how many states each symbol has — the literal bytes (256 symbols, 1024 states), literal
//! lengths `L` (20, 64), match lengths `M` (20, 64) and match distances `D` (64, 256) — and the
//! state each decoder starts in. A symbol's states are consecutive, the first symbol's first.
//!
//! The literals are decoded first, four decoders taking turns, into a buffer of their own. Then
//! each command is a triplet: copy `L` of those literals, then `M` bytes from `D` back. An `L`,
//! `M` or `D` symbol stands for a base value plus a number of bits read after the state's own; a
//! `D` of zero repeats the distance before. Both bit streams are read backwards, from the last
//! byte of their payload, each opened with the count of bits its last byte holds, and neither
//! takes a bit from outside its payload. A literal payload may be any length, and none at all
//! where every literal is one symbol, whose states read no bits. A command payload is at least
//! the bytes a stream's first read takes, which the reference decoder requires of it.
//!
//! # What a match may point at
//!
//! As for LZVN: backwards into what the stream has produced, and never before its start. The
//! first command of a block has no distance before it to repeat. The distance is held to both
//! whatever the command's match length, so a command matching no bytes states one it could
//! have used, as the reference decoder requires.

use core::hint::select_unpredictable;

use crate::{Decoded, Error, lzvn};

/// What a stream says it is wrong about.
fn malformed(fault: &'static str) -> Error {
    Error::Malformed { fault }
}

/// The output buffer is full and the stream goes on.
fn overrun(out: &[u8]) -> Error {
    Error::Overrun {
        expected: out.len(),
    }
}

/// The little-endian 32-bit word at `at` of `buf`: a block's magic, and each count its header
/// records.
fn get_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// The little-endian 64-bit word at `at` of `buf`: each of a packed header's three bit fields.
fn get_u64(buf: &[u8], at: usize) -> u64 {
    u64::from(get_u32(buf, at)) | u64::from(get_u32(buf, at + 4)) << 32
}

const END: u32 = u32::from_le_bytes(*b"bvx$");
const RAW: u32 = u32::from_le_bytes(*b"bvx-");
const LZVN: u32 = u32::from_le_bytes(*b"bvxn");
const TABLES_WHOLE: u32 = u32::from_le_bytes(*b"bvx1");
const TABLES_PACKED: u32 = u32::from_le_bytes(*b"bvx2");

/// Symbols and states of each alphabet: literal lengths, match lengths, distances, literals.
const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LITERAL_STATES: usize = 1024;

/// The most commands, and literal bytes, one block holds.
const MAX_MATCHES: u32 = 10_000;
const MAX_LITERALS: u32 = 4 * MAX_MATCHES;

/// The bits read after a symbol's state, and the value those bits are added to, for each
/// symbol of the three command alphabets.
const L_EXTRA: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [u32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [u32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [u32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Undo the LZFSE stream at the start of `input` into `out`.
///
/// The stream ends at its end block; bytes after it are not read.
pub(crate) fn decompress(input: &[u8], out: &mut [u8]) -> Result<Decoded, Error> {
    let mut src = 0usize;
    let mut dst = 0usize;
    loop {
        let word = |at: usize| {
            input
                .get(at..at + 4)
                .map(|b| get_u32(b, 0))
                .ok_or_else(|| malformed("the stream ends without its end block"))
        };
        match word(src)? {
            END => {
                return Ok(Decoded {
                    consumed: src + 4,
                    produced: dst,
                });
            }
            RAW => {
                let n = word(src + 4)? as usize;
                let body = src + 8;
                // A length the stream records, added where it cannot pass the address space:
                // on a 32-bit target a 32-bit length can.
                let bytes = body
                    .checked_add(n)
                    .and_then(|end| input.get(body..end))
                    .ok_or_else(|| malformed("a raw block runs past the end of the stream"))?;
                if out.len() - dst < n {
                    return Err(overrun(out));
                }
                out[dst..dst + n].copy_from_slice(bytes);
                dst += n;
                src = body + n;
            }
            LZVN => {
                let raw = word(src + 4)? as usize;
                let payload = word(src + 8)? as usize;
                let body = src + 12;
                let stream = body
                    .checked_add(payload)
                    .and_then(|end| input.get(body..end))
                    .ok_or_else(|| malformed("an LZVN block runs past the end of the stream"))?;
                let end = dst.checked_add(raw).filter(|end| *end <= out.len());
                let end = end.ok_or_else(|| overrun(out))?;
                // The LZVN stream may reach back into every block before it, and must produce
                // exactly the bytes its block says and end exactly where its payload does.
                let (used, reached) = lzvn::decode_from(stream, &mut out[..end], dst)
                    .map_err(|_| malformed("an LZVN block does not decode"))?;
                if used != payload || reached != end {
                    return Err(malformed(
                        "an LZVN block's stream is not the length its block records",
                    ));
                }
                dst = end;
                src = body + payload;
            }
            TABLES_PACKED => {
                (src, dst) = decode_packed(input, src, out, dst)?;
            }
            TABLES_WHOLE => {
                return Err(Error::Unsupported {
                    what: "a bvx1 block",
                });
            }
            _ => return Err(malformed("a block of a kind the encoding does not define")),
        }
    }
}

/// Decode the entropy-coded blocks that follow one another from `src` of `input`, into `out` from
/// `dst`, and say where the last of them and its output end.
///
/// A call of its own, so that a stream with no such block takes none of the stack its tables do.
#[inline(never)]
fn decode_packed(
    input: &[u8],
    mut src: usize,
    out: &mut [u8],
    mut dst: usize,
) -> Result<(usize, usize), Error> {
    let mut tables = Tables::new();
    while input[src..].starts_with(&TABLES_PACKED.to_le_bytes()) {
        let block = Block::read(&input[src..], &mut tables.frequencies)?;
        dst = block.decode(input, src, out, dst, &mut tables)?;
        src += block.header_len + block.literal_bytes + block.command_bytes;
    }
    Ok((src, dst))
}

/// An entropy-coded block's header, decoded.
struct Block {
    /// The bytes the block produces.
    raw: usize,
    /// Its header, frequency tables included.
    header_len: usize,
    /// Literal bytes, a multiple of four, and the bytes their bit stream takes.
    literals: usize,
    literal_bytes: usize,
    /// The bits of the literal stream's last byte, 1 to 8, and the four decoders' first states.
    literal_bits: u32,
    literal_states: [u16; 4],
    /// Commands, and the bytes their bit stream takes.
    matches: usize,
    command_bytes: usize,
    /// The bits of the command stream's last byte, and the three decoders' first states.
    command_bits: u32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
}

/// The symbols of the four alphabets.
const SYMBOLS: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS;

/// What a block's header gives its decoders: how many states each symbol has, and the tables built
/// from that. One block's take the place of the last one's.
struct Tables {
    /// Lengths, match lengths, distances, literals, in the order a header holds them.
    frequencies: [u16; SYMBOLS],
    literal: [State; LITERAL_STATES],
    l: [Value; L_STATES],
    m: [Value; M_STATES],
    d: [Value; D_STATES],
}

impl Tables {
    fn new() -> Self {
        Tables {
            frequencies: [0; SYMBOLS],
            literal: [State::UNUSED; LITERAL_STATES],
            l: [Value::UNUSED; L_STATES],
            m: [Value::UNUSED; M_STATES],
            d: [Value::UNUSED; D_STATES],
        }
    }
}

/// The bytes of a packed header before its frequency tables.
const PACKED_HEADER: usize = 32;

/// Bits `at..at + width` of `word`.
const fn field(word: u64, at: u32, width: u32) -> u64 {
    (word >> at) & ((1 << width) - 1)
}

impl Block {
    /// Read the header at the start of `bytes`, which opens with its magic, and its frequency
    /// tables into `frequencies`.
    fn read(bytes: &[u8], frequencies: &mut [u16; SYMBOLS]) -> Result<Self, Error> {
        let short = || malformed("a block header runs past the end of the stream");
        let fixed = bytes.get(..PACKED_HEADER).ok_or_else(short)?;
        let raw = get_u32(fixed, 4) as usize;
        let (v0, v1, v2) = (get_u64(fixed, 8), get_u64(fixed, 16), get_u64(fixed, 24));
        let header_len = field(v2, 0, 32) as usize;
        if header_len < PACKED_HEADER {
            return Err(malformed("a block header shorter than its fixed part"));
        }
        let tables = bytes.get(PACKED_HEADER..header_len).ok_or_else(short)?;
        let state = |word: u64, at: u32| field(word, at, 10) as u16;
        let block = Block {
            raw,
            header_len,
            literals: field(v0, 0, 20) as usize,
            literal_bytes: field(v0, 20, 20) as usize,
            literal_bits: field(v0, 60, 3) as u32,
            literal_states: [state(v1, 0), state(v1, 10), state(v1, 20), state(v1, 30)],
            matches: field(v0, 40, 20) as usize,
            command_bytes: field(v1, 40, 20) as usize,
            command_bits: field(v1, 60, 3) as u32,
            l_state: state(v2, 32),
            m_state: state(v2, 42),
            d_state: state(v2, 52),
        };
        if block.literals > MAX_LITERALS as usize
            || block.matches > MAX_MATCHES as usize
            || !block.literals.is_multiple_of(4)
        {
            return Err(malformed("a block holding more than a block may"));
        }
        // A literal state's ten bits never reach past its 1,024 states; the commands' do, and a
        // block whose commands start outside their states is refused before anything decodes,
        // whether or not it holds a command.
        if usize::from(block.l_state) >= L_STATES
            || usize::from(block.m_state) >= M_STATES
            || usize::from(block.d_state) >= D_STATES
        {
            return Err(malformed(
                "a block whose commands start in a state they do not have",
            ));
        }
        if tables.is_empty() {
            frequencies.fill(0);
        } else {
            read_frequencies(tables, frequencies)?;
        }
        Ok(block)
    }

    /// Decode the block, which begins at `start` in `input`, into `out` from `dst`, and say
    /// where its output ends. `tables` holds its frequencies, and takes what is built from them.
    fn decode(
        &self,
        input: &[u8],
        start: usize,
        out: &mut [u8],
        dst: usize,
        tables: &mut Tables,
    ) -> Result<usize, Error> {
        let literal_start = start + self.header_len;
        let literal_end = literal_start + self.literal_bytes;
        let command_end = literal_end + self.command_bytes;
        if command_end > input.len() {
            return Err(malformed(
                "a block's payload runs past the end of the stream",
            ));
        }
        let end = dst.checked_add(self.raw).filter(|end| *end <= out.len());
        let end = end.ok_or_else(|| overrun(out))?;
        // The block writes nothing past its own output, wherever a copy below spills to.
        let out = &mut out[..end];
        let (l_freq, rest) = tables.frequencies.split_at(L_SYMBOLS);
        let (m_freq, rest) = rest.split_at(M_SYMBOLS);
        let (d_freq, literal_freq) = rest.split_at(D_SYMBOLS);

        // The literals, read backwards from the end of their payload.
        let full = fill(&mut tables.literal, literal_freq, State::UNUSED, |symbol| {
            move |base, bits| State {
                base: base as u16,
                bits,
                symbol: symbol as u8,
            }
        })?;
        let bits = Bits::open(&input[literal_start..literal_end], self.literal_bits)?;
        let mut literals = vec![0u8; self.literals];
        decode_literals(
            &tables.literal,
            full,
            bits,
            self.literal_states,
            &mut literals,
        )?;

        // The commands, read backwards from the end of their own payload.
        let l = fill(&mut tables.l, l_freq, Value::UNUSED, |s| {
            Value::of(L_BASE[s], L_EXTRA[s])
        })?;
        let m = fill(&mut tables.m, m_freq, Value::UNUSED, |s| {
            Value::of(M_BASE[s], M_EXTRA[s])
        })?;
        let d = fill(&mut tables.d, d_freq, Value::UNUSED, |s| {
            Value::of(D_BASE[s], D_EXTRA[s])
        })?;
        let full = l && m && d;
        if self.command_bytes < first_read(self.command_bits) {
            return Err(malformed(
                "a command payload is shorter than its stream's first read",
            ));
        }
        let mut bits = Bits::open(&input[literal_end..command_end], self.command_bits)?;
        let mut states = [self.l_state, self.m_state, self.d_state].map(usize::from);
        let mut lit = 0usize;
        let mut at = dst;
        // The distance of the command before. There is none before the first, and a distance of
        // zero is refused.
        let mut distance = 0usize;
        for _ in 0..self.matches {
            let [length, matched, new];
            if full && let Some(mut word) = bits.word() {
                let l = tables.l[states[0] % L_STATES];
                let m = tables.m[states[1] % M_STATES];
                let d = tables.d[states[2] % D_STATES];
                // The three take 54 bits at most.
                (length, states[0]) = l.leave(word);
                word <<= l.bits;
                (matched, states[1]) = m.leave(word);
                word <<= m.bits;
                (new, states[2]) = d.leave(word);
                bits.skip(u32::from(l.bits) + u32::from(m.bits) + u32::from(d.bits));
            } else {
                ([length, matched, new], states, bits) = exact_command(tables, states, bits)?;
            }
            distance = select_unpredictable(new != 0, new, distance);
            if literals.len() - lit < length {
                return Err(malformed(
                    "a command copies more literals than the block holds",
                ));
            }
            if end - at < length + matched {
                return Err(malformed("a block produces more than it records"));
            }
            crate::copy_literal(out, at, &literals[lit..], length);
            lit += length;
            at += length;
            if !crate::copy_back_spilling::<2>(out, at, distance, matched) {
                return Err(malformed("a match reaches before the start of the output"));
            }
            at += matched;
        }
        if at != end {
            return Err(malformed("a block produces other than it records"));
        }
        Ok(end)
    }
}

/// Decode the literals that fill `out`, a multiple of four, four decoders taking turns.
///
/// `full` says that every state of `table` has a symbol. No state then reads more than ten bits.
fn decode_literals(
    table: &[State; LITERAL_STATES],
    full: bool,
    mut bits: Bits<'_>,
    states: [u16; 4],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut states = states.map(usize::from);
    for quad in out.as_chunks_mut::<4>().0 {
        if full && let Some(mut word) = bits.word() {
            let mut taken = 0;
            for (byte, state) in quad.iter_mut().zip(&mut states) {
                let entry = table[*state % LITERAL_STATES];
                *byte = entry.symbol;
                *state = usize::from(entry.base) + top(word, entry.bits) as usize;
                word <<= entry.bits;
                taken += u32::from(entry.bits);
            }
            bits.skip(taken);
        } else {
            (*quad, states, bits) = exact_literals(table, states, bits)?;
        }
    }
    Ok(())
}

/// Four literals, each state held to having a symbol and each read to the bits that are left.
#[cold]
#[inline(never)]
fn exact_literals<'a>(
    table: &[State; LITERAL_STATES],
    mut states: [usize; 4],
    mut bits: Bits<'a>,
) -> Result<([u8; 4], [usize; 4], Bits<'a>), Error> {
    let mut quad = [0; 4];
    for (byte, state) in quad.iter_mut().zip(&mut states) {
        let entry = table[*state % LITERAL_STATES];
        *byte = entry.symbol;
        *state = usize::from(entry.base) + bits.pull(entry.bits)? as usize;
    }
    Ok((quad, states, bits))
}

/// One command's three values, held to what [`exact_literals`] holds a literal to.
#[cold]
#[inline(never)]
fn exact_command<'a>(
    tables: &Tables,
    mut states: [usize; 3],
    mut bits: Bits<'a>,
) -> Result<([usize; 3], [usize; 3], Bits<'a>), Error> {
    let entries = [
        tables.l[states[0] % L_STATES],
        tables.m[states[1] % M_STATES],
        tables.d[states[2] % D_STATES],
    ];
    let mut values = [0; 3];
    for ((value, state), entry) in values.iter_mut().zip(&mut states).zip(entries) {
        (*value, *state) = entry.split(bits.pull(entry.bits)?);
    }
    Ok((values, states, bits))
}

/// The frequency tables a packed header holds, each value in a variable-length code read from the
/// low bits up.
fn read_frequencies(tables: &[u8], frequencies: &mut [u16; SYMBOLS]) -> Result<(), Error> {
    let mut rest = tables;
    let mut accum = 0u64;
    let mut held = 0u32;
    let mut at = 0;
    while at < SYMBOLS {
        if held < 32 {
            if let Some((word, after)) = rest.split_first_chunk() {
                accum |= u64::from(u32::from_le_bytes(*word)) << held;
                held += 32;
                rest = after;
            } else {
                while let [byte, after @ ..] = rest
                    && held < 32
                {
                    accum |= u64::from(*byte) << held;
                    held += 8;
                    rest = after;
                }
            }
        }
        // Four frequencies of zero or one, two bits each.
        if accum & 0x55 == 0
            && held >= 8
            && let Some(four) = frequencies[at..].first_chunk_mut()
        {
            *four = [1, 3, 5, 7].map(|bit| (accum >> bit & 1) as u16);
            accum >>= 8;
            held -= 8;
            at += 4;
            continue;
        }
        let (decoded, width) = frequency(accum as u32);
        if width > held {
            return Err(malformed("a frequency table ends mid-value"));
        }
        frequencies[at] = decoded;
        accum >>= width;
        held -= width;
        at += 1;
    }
    if held >= 8 || !rest.is_empty() {
        return Err(malformed(
            "a frequency table is not the length its header records",
        ));
    }
    Ok(())
}

/// A frequency from the low bits of `bits`, and how many bits its code takes.
fn frequency(bits: u32) -> (u16, u32) {
    const WIDTH: [u8; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [u8; 32] = [
        0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0, 0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3,
        1, 0,
    ];
    let low = (bits & 31) as usize;
    match WIDTH[low] {
        8 => (8 + ((bits >> 4) & 0xF) as u16, 8),
        14 => (24 + ((bits >> 4) & 0x3FF) as u16, 14),
        width => (u16::from(VALUE[low]), u32::from(width)),
    }
}

/// What one state of the literal table stands for, and how a decoder leaves it.
#[derive(Clone, Copy)]
struct State {
    /// What the bits leaving it reads are added to, giving the next state.
    base: u16,
    /// The bits leaving it reads, or [`UNUSED`].
    bits: u8,
    /// The literal byte it stands for.
    symbol: u8,
}

impl State {
    const UNUSED: State = State {
        base: 0,
        bits: UNUSED,
        symbol: 0,
    };
}

/// The bits of a state no symbol was given: more than any state reads. The read that would leave
/// the state is refused, whatever the stream holds.
const UNUSED: u8 = u8::MAX;

/// Build in `table` the entry of each of its `N` states, whose symbols hold `freq` of them each, a
/// symbol's states consecutive and the first symbol's first, and say whether every state has one.
///
/// `of` gives a symbol's entries, each from what the bits leaving the state are added to and how
/// many of them there are. A state no symbol was given is `unused`.
#[inline(always)]
fn fill<const N: usize, E: Copy, F: Fn(u32, u8) -> E>(
    table: &mut [E; N],
    freq: &[u16],
    unused: E,
    of: impl Fn(usize) -> F,
) -> Result<bool, Error> {
    let total: usize = freq.iter().map(|f| usize::from(*f)).sum();
    if total > N {
        return Err(malformed(
            "a frequency table gives out more states than it has",
        ));
    }
    let states = N as u32;
    let mut rest = &mut table[..];
    for (symbol, &f) in freq.iter().enumerate() {
        if f == 0 {
            continue;
        }
        let entry = of(symbol);
        let (run, after) = rest.split_at_mut(usize::from(f));
        rest = after;
        let f = u32::from(f);
        // The shift that brings the symbol's count to between the state count and twice it.
        let k = states.ilog2() - f.ilog2();
        let j0 = ((2 * states) >> k) - f;
        let (more, fewer) = run.split_at_mut(j0 as usize);
        for (state, j) in more.iter_mut().zip(f..) {
            *state = entry((j << k) - states, k as u8);
        }
        for (state, j) in fewer.iter_mut().zip(0..) {
            *state = entry(j << (k - 1), (k - 1) as u8);
        }
    }
    rest.fill(unused);
    Ok(rest.is_empty())
}

/// What one state of a command alphabet's table stands for, and how a decoder leaves it.
#[derive(Clone, Copy)]
struct Value {
    /// The least value its symbol stands for.
    least: u32,
    /// What the state's own bits are added to, giving the next state.
    base: u8,
    /// The bits leaving it reads, the value's among them, or [`UNUSED`].
    bits: u8,
    /// How many of those bits, the lowest, are added to `least`.
    extra: u8,
}

impl Value {
    const UNUSED: Value = Value {
        least: 0,
        base: 0,
        bits: UNUSED,
        extra: 0,
    };

    /// The entries of a symbol that stands for `least` and up, by the `extra` bits it reads.
    #[inline(always)]
    fn of(least: u32, extra: u8) -> impl Fn(u32, u8) -> Value {
        move |base, bits| Value {
            least,
            base: base as u8,
            bits: bits + extra,
            extra,
        }
    }

    /// The value and the next state, from the bits leaving the state reads at the top of `word`.
    #[inline(always)]
    fn leave(self, word: u64) -> (usize, usize) {
        self.split(top(word, self.bits))
    }

    /// The value and the next state, from the bits leaving the state reads: the state's are the
    /// higher and the value's the lower.
    #[inline(always)]
    fn split(self, read: u64) -> (usize, usize) {
        let extra = read & ((1 << self.extra) - 1);
        (
            self.least as usize + extra as usize,
            usize::from(self.base) + (read >> self.extra) as usize,
        )
    }
}

/// The bytes a command stream's first read takes, which its payload is held to: the most that hold
/// 63 bits or fewer, its last byte holding `last` bits (stored as the count less one).
const fn first_read(last: u32) -> usize {
    if last == 7 { 7 } else { 8 }
}

/// The top `n` bits of `word`, 63 at most, in two shifts since `n` may be none.
#[inline(always)]
fn top(word: u64, n: u8) -> u64 {
    word >> 1 >> (63 - n)
}

/// A bit stream read backwards: bytes are taken from the end of its payload towards the start,
/// and bits from the top of each.
#[derive(Clone, Copy)]
struct Bits<'a> {
    /// The payload through the last byte with a bit not yet taken.
    rest: &'a [u8],
    /// The bits of that byte that are taken, 0 to 7.
    taken: u32,
}

impl<'a> Bits<'a> {
    /// Open the stream whose payload is `payload`, its last byte holding `last` bits (stored
    /// as the count less one, so 0 to 7 stands for 1 to 8).
    fn open(payload: &'a [u8], last: u32) -> Result<Self, Error> {
        let taken = 7 - last;
        match payload.last() {
            None if taken != 0 => Err(malformed(
                "a bit stream of no bytes is said to hold bits in its last",
            )),
            Some(byte) if u32::from(*byte) >> (8 - taken) != 0 => Err(malformed(
                "a bit stream's first byte holds bits it says it does not",
            )),
            _ => Ok(Bits {
                rest: payload,
                taken,
            }),
        }
    }

    /// The next 57 bits or more, at the top of a word, where the payload has eight bytes left to
    /// take them from.
    #[inline(always)]
    fn word(&self) -> Option<u64> {
        let last = self.rest.last_chunk()?;
        Some(u64::from_le_bytes(*last) << self.taken)
    }

    /// Take `n` of the bits [`Bits::word`] gave, 56 at most.
    #[inline(always)]
    fn skip(&mut self, n: u32) {
        let taken = self.taken + n;
        // Seven bytes at most, which the mask says to the compiler.
        self.rest = &self.rest[..self.rest.len() - (taken / 8 % 8) as usize];
        self.taken = taken % 8;
    }

    /// Take the next `n` bits, 23 at most, where the state leaving which reads them has a symbol
    /// and the stream has them.
    fn pull(&mut self, n: u8) -> Result<u64, Error> {
        if n == UNUSED {
            return Err(malformed("a state no symbol was given"));
        }
        if usize::from(n) > 8 * self.rest.len() - self.taken as usize {
            return Err(malformed("a bit stream runs out mid-symbol"));
        }
        // The bytes left, eight at most, at the top of a word.
        let mut word = [0; 8];
        let held = self.rest.len().min(word.len());
        word[8 - held..].copy_from_slice(&self.rest[self.rest.len() - held..]);
        let value = top(u64::from_le_bytes(word) << self.taken, n);
        self.skip(u32::from(n));
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes `values` take in a packed header's frequency code, lowest bits first.
    fn packed_frequencies(values: &[u16]) -> Vec<u8> {
        let (mut bits, mut held, mut out) = (0u64, 0u32, Vec::new());
        for &v in values {
            let (code, width) = match v {
                0 => (0b00, 2),
                1 => (0b10, 2),
                2 => (0b001, 3),
                3 => (0b101, 3),
                4 => (0b00011, 5),
                5 => (0b01011, 5),
                6 => (0b10011, 5),
                7 => (0b11011, 5),
                8..=23 => ((u64::from(v) - 8) << 4 | 0b0111, 8),
                _ => ((u64::from(v) - 24) << 4 | 0b1111, 14),
            };
            bits |= code << held;
            held += width;
            while held >= 8 {
                out.push(bits as u8);
                bits >>= 8;
                held -= 8;
            }
        }
        if held > 0 {
            out.push(bits as u8);
        }
        out
    }

    /// A packed block producing `raw` bytes from `literals` literal bytes and `matches`
    /// commands, with the given tables, starting states and payloads, each payload's last byte
    /// holding all eight of its bits.
    #[allow(clippy::too_many_arguments)]
    fn packed_block(
        raw: u32,
        literals: u64,
        matches: u64,
        literal_states: [u64; 4],
        freqs: (&[u16], &[u16], &[u16], &[u16]),
        literal_payload: &[u8],
        command_payload: &[u8],
    ) -> Vec<u8> {
        let mut values = Vec::new();
        for table in [freqs.0, freqs.1, freqs.2, freqs.3] {
            values.extend_from_slice(table);
        }
        let tables = packed_frequencies(&values);
        let header_len = (PACKED_HEADER + tables.len()) as u64;
        let v0 = literals | (literal_payload.len() as u64) << 20 | matches << 40 | 7 << 60;
        let v1 = literal_states[0]
            | literal_states[1] << 10
            | literal_states[2] << 20
            | literal_states[3] << 30
            | (command_payload.len() as u64) << 40
            | 7 << 60;
        let v2 = header_len;
        let mut out = b"bvx2".to_vec();
        out.extend_from_slice(&raw.to_le_bytes());
        for word in [v0, v1, v2] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&tables);
        out.extend_from_slice(literal_payload);
        out.extend_from_slice(command_payload);
        out
    }

    fn table<const N: usize>(entries: &[(usize, u16)]) -> [u16; N] {
        let mut t = [0u16; N];
        for (symbol, f) in entries {
            t[*symbol] = *f;
        }
        t
    }

    /// The block the tests below decode: eight literals from two literal symbols, `a` and `b`,
    /// each holding half the states so each state reads one bit; then one command, a literal
    /// length of 8, a match length of 4, and a distance whose one extra bit is the command
    /// stream's top bit.
    fn the_block(raw: u32, l_symbol: usize, d_symbol: usize) -> Vec<u8> {
        let l: [u16; L_SYMBOLS] = table(&[(l_symbol, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(4, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(d_symbol, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] =
            table(&[(usize::from(b'a'), 512), (usize::from(b'b'), 512)]);
        // A state below 512 is `a`; with every bit zero, the next state is twice the state's
        // place within its symbol. So 300 is `a` then `b`, 600 `b` then `a`, 0 `a` twice,
        // 812 `b` twice, and the four decoders taking turns give `ababbaab`.
        packed_block(
            raw,
            8,
            1,
            [300, 600, 0, 812],
            (&l, &m, &d, &lit),
            &[0; 7],
            &[0, 0, 0, 0, 0, 0, 0x80],
        )
    }

    /// What `stream` decodes to, in `room` bytes, where it takes all of `stream`.
    fn decode(stream: &[u8], room: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; room];
        let decoded = decompress(stream, &mut out)?;
        assert_eq!(decoded.consumed, stream.len(), "the stream's end");
        out.truncate(decoded.produced);
        Ok(out)
    }

    fn ended(mut stream: Vec<u8>) -> Vec<u8> {
        stream.extend_from_slice(b"bvx$");
        stream
    }

    #[test]
    fn raw_blocks_are_their_bytes_and_the_stream_ends_at_its_end_block() {
        let mut stream = b"bvx-".to_vec();
        stream.extend_from_slice(&5u32.to_le_bytes());
        stream.extend_from_slice(b"hello");
        stream.extend_from_slice(b"bvx-\x03\0\0\0abc");
        let stream = ended(stream);
        assert_eq!(decode(&stream, 16), Ok(b"helloabc".to_vec()));
        assert_eq!(decode(b"bvx$", 4), Ok(Vec::new()));
        // Bytes after the end block, a block's magic among them, are not the stream's.
        let end = stream.len();
        let mut followed = stream;
        followed.extend_from_slice(b"bvx-\x09\0\0\0after the end");
        let mut out = [0u8; 16];
        assert_eq!(
            decompress(&followed, &mut out),
            Ok(Decoded {
                consumed: end,
                produced: 8
            })
        );
        assert_eq!(&out[..8], b"helloabc");
    }

    #[test]
    fn an_lzvn_block_reaches_back_into_the_blocks_before_it() {
        // "abcd" raw, then an LZVN block of a match of four at distance four.
        let mut stream = b"bvx-\x04\0\0\0abcd".to_vec();
        let lzvn = [0x08, 0x04, 0x06, 0, 0, 0, 0, 0, 0, 0];
        stream.extend_from_slice(b"bvxn");
        stream.extend_from_slice(&4u32.to_le_bytes());
        stream.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
        stream.extend_from_slice(&lzvn);
        assert_eq!(decode(&ended(stream.clone()), 16), Ok(b"abcdabcd".to_vec()));
        // A block whose stream is not the length it records is refused.
        let len_at = 12 + 8;
        stream[len_at] = 11;
        stream.push(0);
        assert!(matches!(
            decode(&ended(stream), 16),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn a_packed_block_decodes_its_literals_and_then_its_commands() {
        // "ababbaab", then four bytes from five back, the distance's extra bit being one.
        let stream = ended(the_block(12, 8, 4));
        assert_eq!(decode(&stream, 12), Ok(b"ababbaabbbaa".to_vec()));
        // Room for less than the block produces is an overrun.
        assert!(matches!(decode(&stream, 11), Err(Error::Overrun { .. })));
    }

    #[test]
    fn a_distance_of_zero_repeats_the_one_before() {
        // Two commands, each a literal length of 4 and a match length of 4. The distance
        // decoder has two symbols, 0 and 3, each holding half its states and so reading a bit;
        // it starts in state 138, symbol 3, and with every bit zero moves to state 20, symbol
        // 0, which repeats the distance of 3. The second command takes a byte the first read
        // left, so each payload has one past the seven the first read takes.
        let l: [u16; L_SYMBOLS] = table(&[(4, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(4, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(0, 128), (3, 128)]);
        let lit: [u16; LITERAL_SYMBOLS] =
            table(&[(usize::from(b'a'), 512), (usize::from(b'b'), 512)]);
        let mut block = packed_block(
            16,
            8,
            2,
            [300, 600, 0, 812],
            (&l, &m, &d, &lit),
            &[0; 8],
            &[0; 8],
        );
        // The distance decoder's first state, in the third packed word.
        let at = 24;
        let mut v2 = u64::from_le_bytes(block[at..at + 8].try_into().expect("a word"));
        v2 |= 138 << 52;
        block[at..at + 8].copy_from_slice(&v2.to_le_bytes());
        // "abab", four from three back, "baab", four from three back again.
        assert_eq!(decode(&ended(block), 16), Ok(b"ababbabbbaabaaba".to_vec()));
    }

    #[test]
    fn short_runs_are_copied_whole_to_the_last_byte_of_a_block_and_no_further() {
        // Sixteen raw bytes, then a packed block of commands that each copy four literals and a
        // match of five from sixteen back, then an LZVN block of a literal of two with a match of
        // three from sixteen back. Each run is short enough to spill, and each block ends in one.
        let l: [u16; L_SYMBOLS] = table(&[(4, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(5, 64)]);
        // Distance symbol 9 is 16 and two extra bits, here zeros.
        let d: [u16; D_SYMBOLS] = table(&[(9, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] = table(&[(usize::from(b'.'), 1024)]);
        let lzvn = [2 << 6, 16, b'y', b'z', 0x06, 0, 0, 0, 0, 0, 0, 0];
        for commands in 1..=7u8 {
            let raw = 9 * u32::from(commands);
            let count = u64::from(commands);
            let mut stream = b"bvx-\x10\0\0\0abcdefghijklmnop".to_vec();
            let mut want = b"abcdefghijklmnop".to_vec();
            stream.extend_from_slice(&packed_block(
                raw,
                4 * count,
                count,
                [0; 4],
                (&l, &m, &d, &lit),
                &[],
                &[0; 7],
            ));
            for _ in 0..commands {
                want.extend_from_slice(b"....");
                (0..5).for_each(|_| want.push(want[want.len() - 16]));
            }
            let packed_alone = (ended(stream.clone()), want.clone());
            stream.extend_from_slice(b"bvxn\x05\0\0\0\x0c\0\0\0");
            stream.extend_from_slice(&lzvn);
            want.extend_from_slice(b"yz");
            (0..3).for_each(|_| want.push(want[want.len() - 16]));
            for (stream, want) in [packed_alone, (ended(stream), want)] {
                for room in [want.len(), want.len() + 40] {
                    let mut out = vec![0xEE; room];
                    let decoded = decompress(&stream, &mut out).expect("the stream decodes");
                    assert_eq!(decoded.produced, want.len(), "{commands} commands");
                    assert_eq!(out[..want.len()], want, "{commands} commands");
                    assert!(
                        out[want.len()..].iter().all(|&b| b == 0xEE),
                        "{commands} commands wrote past what they produced"
                    );
                }
            }
        }
    }

    #[test]
    fn a_blocks_last_literals_are_copied_to_its_end_and_no_further() {
        // Commands of four literals and no match, in a block holding sixteen literals more than
        // they copy, so the last copy has a whole step to read and no room to write one.
        let l: [u16; L_SYMBOLS] = table(&[(4, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(0, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(1, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] = table(&[(usize::from(b'.'), 1024)]);
        for commands in 1..=7u8 {
            let count = u64::from(commands);
            let stream = ended(packed_block(
                4 * u32::from(commands),
                4 * count + 16,
                count,
                [0; 4],
                (&l, &m, &d, &lit),
                &[],
                &[0; 7],
            ));
            let end = 4 * usize::from(commands);
            let mut out = [0xEE; 64];
            let decoded = decompress(&stream, &mut out).expect("the stream decodes");
            assert_eq!(decoded.produced, end);
            assert_eq!(out[..end], [b'.'; 64][..end]);
            assert_eq!(out[end..], [0xEE; 64][end..], "{commands} commands");
        }
    }

    #[test]
    fn a_bit_streams_bits_are_read_in_order_from_its_last_byte_to_its_first() {
        // Two literals of 512 states each: a state is ten bits, its top bit is the literal it
        // stands for, and leaving it drops that bit and takes the stream's next as the lowest. So
        // the literals are the bits of the four first states, then the stream's own bits.
        let l: [u16; L_SYMBOLS] = table(&[(4, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(0, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(1, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] =
            table(&[(usize::from(b'0'), 512), (usize::from(b'1'), 512)]);
        let states = [
            0b10_0110_1011u64,
            0b01_1100_0101,
            0b11_0010_1110,
            0b00_1011_0111,
        ];
        let bit = |word: u64, at: usize| if word >> at & 1 == 1 { b'1' } else { b'0' };
        // Every length from one a first read takes whole to one that ends in every place a word
        // can, each byte unlike those near it.
        for bytes in 6..=40usize {
            let payload: Vec<u8> = (1..=bytes).map(|i| (i * 151 % 256) as u8).collect();
            let mut want: Vec<u8> = (0..40).map(|n| bit(states[n % 4], 9 - n / 4)).collect();
            for &byte in payload.iter().rev() {
                want.extend((0..8).rev().map(|at| bit(u64::from(byte), at)));
            }
            // Each literal reads a bit, and the bits the last forty read are no literal's yet.
            want.truncate(8 * bytes);
            let literals = want.len();
            let stream = ended(packed_block(
                literals as u32,
                literals as u64,
                literals as u64 / 4,
                states,
                (&l, &m, &d, &lit),
                &payload,
                &[0; 7],
            ));
            assert_eq!(decode(&stream, literals), Ok(want), "{bytes} bytes");
        }
    }

    #[test]
    fn a_state_no_symbol_was_given_is_refused_in_every_alphabet() {
        // Each alphabet in turn gives out half its states, and its decoder starts in the last.
        let of = |symbol: usize, states: usize, half: bool| {
            (symbol, (if half { states / 2 } else { states }) as u16)
        };
        // The payloads hold few bits in one case, and more than any mark an entry could hold in
        // the other.
        for (unused, bytes) in (0..4).flat_map(|unused| [(unused, 8), (unused, 64)]) {
            let l: [u16; L_SYMBOLS] = table(&[of(8, L_STATES, unused == 0)]);
            let m: [u16; M_SYMBOLS] = table(&[of(4, M_STATES, unused == 1)]);
            let d: [u16; D_SYMBOLS] = table(&[of(1, D_STATES, unused == 2)]);
            let lit: [u16; LITERAL_SYMBOLS] =
                table(&[of(usize::from(b'a'), LITERAL_STATES, unused == 3)]);
            let last = LITERAL_STATES as u64 - 1;
            let mut block = packed_block(
                12,
                8,
                1,
                [0, 0, 0, last],
                (&l, &m, &d, &lit),
                &vec![0; bytes],
                &vec![0; bytes],
            );
            let states = (L_STATES as u64 - 1) << 32
                | (M_STATES as u64 - 1) << 42
                | (D_STATES as u64 - 1) << 52;
            let v2 = get_u64(&block, 24) | states;
            block[24..32].copy_from_slice(&v2.to_le_bytes());
            assert_eq!(
                decode(&ended(block), 16),
                Err(malformed("a state no symbol was given")),
                "alphabet {unused}, {bytes} bytes"
            );
        }
    }

    #[test]
    fn a_block_is_read_by_its_own_tables_and_none_of_the_block_before_it() {
        // A block that gives out every state of every alphabet, then one that gives out fewer in
        // one of them and starts there in a state the first block gave a symbol.
        let refused = Err(malformed("a state no symbol was given"));
        let whole = the_block(12, 8, 4);
        let half = |states: usize| states as u16 / 2;
        for short in 0..4 {
            let l: [u16; L_SYMBOLS] = table(&[(8, half(L_STATES) << u16::from(short != 0))]);
            let m: [u16; M_SYMBOLS] = table(&[(4, half(M_STATES) << u16::from(short != 1))]);
            let d: [u16; D_SYMBOLS] = table(&[(1, half(D_STATES) << u16::from(short != 2))]);
            let lit: [u16; LITERAL_SYMBOLS] = table(&[(
                usize::from(b'a'),
                half(LITERAL_STATES) << u16::from(short != 3),
            )]);
            let mut second = packed_block(
                12,
                8,
                1,
                [0, 0, 0, 1023],
                (&l, &m, &d, &lit),
                &[0; 8],
                &[0; 8],
            );
            let states = (L_STATES as u64 - 1) << 32
                | (M_STATES as u64 - 1) << 42
                | (D_STATES as u64 - 1) << 52;
            let v2 = get_u64(&second, 24) | states;
            second[24..32].copy_from_slice(&v2.to_le_bytes());
            let stream = ended([&whole[..], &second].concat());
            assert_eq!(decode(&stream, 64), refused, "alphabet {short}");
        }
        // A block of no tables at all, and nothing after its header but eight bytes of literals
        // and eight of commands.
        let mut bare = the_block(12, 8, 4);
        let v2 = get_u64(&bare, 24) & !0xFFFF_FFFF | PACKED_HEADER as u64;
        bare[24..32].copy_from_slice(&v2.to_le_bytes());
        bare.truncate(PACKED_HEADER);
        bare.extend_from_slice(&[0; 32]);
        let stream = ended([whole, bare].concat());
        assert_eq!(decode(&stream, 64), refused);
    }

    #[test]
    fn a_header_gives_each_frequency_wherever_its_code_falls() {
        // Every width a code has, among runs of the two shortest codes of every length, so that a
        // run read four at a time begins and ends at every bit of a byte.
        let mut values = [0u16; SYMBOLS];
        let mut at = 0;
        for (n, wide) in [2, 3, 4, 7, 8, 23, 24, 1047, 5, 9]
            .iter()
            .cycle()
            .enumerate()
        {
            let Some(value) = values.get_mut(at + n % 11) else {
                break;
            };
            *value = *wide;
            (at..at + n % 11).for_each(|i| values[i] = u16::from(i % 3 == 0));
            at += n % 11 + 1;
        }
        let packed = packed_frequencies(&values);
        let mut read = [0xEEEE; SYMBOLS];
        assert_eq!(read_frequencies(&packed, &mut read), Ok(()));
        assert_eq!(read, values);
        // A table cut short ends mid-value, and one with a byte past its last is refused.
        for cut in 0..packed.len() {
            assert_eq!(
                read_frequencies(&packed[..cut], &mut read),
                Err(malformed("a frequency table ends mid-value")),
                "{cut} bytes"
            );
        }
        for more in 1..=9 {
            let longer = [&packed[..], &vec![0; more]].concat();
            assert_eq!(
                read_frequencies(&longer, &mut read),
                Err(malformed(
                    "a frequency table is not the length its header records"
                )),
                "{more} more"
            );
        }
    }

    #[test]
    fn a_blocks_tables_are_the_size_the_crate_documents() {
        assert_eq!(size_of::<Tables>(), 7_888);
    }

    #[test]
    fn a_packed_block_is_held_to_what_it_records() {
        // A block recording a byte more than it produces.
        assert!(matches!(
            decode(&ended(the_block(13, 8, 4)), 16),
            Err(Error::Malformed { .. })
        ));
        // A literal length of 15 copies more literals than the block holds.
        assert!(matches!(
            decode(&ended(the_block(19, 15, 4)), 32),
            Err(Error::Malformed { .. })
        ));
        // Distance symbol 8 is 12 and two extra bits, here 0b10: fourteen back from the eighth
        // byte reaches before the first.
        assert!(matches!(
            decode(&ended(the_block(12, 8, 8)), 16),
            Err(Error::Malformed { .. })
        ));
    }

    /// A packed block's count of bits in a payload's last byte, set to `last`: the literals'
    /// where `word` is 8 and the commands' where it is 16, the offset of the packed word.
    fn with_last_bits(mut block: Vec<u8>, word: usize, last: u64) -> Vec<u8> {
        let v = get_u64(&block, word) & !(7 << 60) | last << 60;
        block[word..word + 8].copy_from_slice(&v.to_le_bytes());
        block
    }

    /// Eight raw bytes, then a packed block of `commands` commands and no literals, each
    /// repeating one byte from one back and reading one bit, its payload `bytes` bytes of
    /// zeros whose last holds `last` bits.
    fn one_bit_commands(commands: u32, bytes: usize, last: u64) -> Vec<u8> {
        let l: [u16; L_SYMBOLS] = table(&[(0, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(1, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(0, 128), (1, 128)]);
        let lit: [u16; LITERAL_SYMBOLS] = table(&[(usize::from(b'a'), 1024)]);
        let block = packed_block(
            commands,
            0,
            u64::from(commands),
            [0; 4],
            (&l, &m, &d, &lit),
            &[],
            &vec![0; bytes],
        );
        let mut block = with_last_bits(block, 16, last);
        // The distance decoder starts in the first state of symbol 1, a distance of one, and
        // with every bit zero moves to symbol 0, which repeats it.
        let v2 = get_u64(&block, 24) | 128 << 52;
        block[24..32].copy_from_slice(&v2.to_le_bytes());
        let mut stream = b"bvx-\x08\0\0\0abcdefgh".to_vec();
        stream.extend_from_slice(&block);
        ended(stream)
    }

    #[test]
    fn a_command_payload_is_read_to_its_last_bit_and_no_further() {
        // Payloads whose commands end inside the first read, at its last bit, and past it, and
        // at the payload's last bit: the reference decoder reads every one (observed).
        for (bytes, last) in [(7, 7), (8, 3), (8, 6), (9, 7), (12, 2), (20, 0)] {
            let bits = (8 * bytes + last as usize - 7) as u32;
            for commands in [1, 5, 40, 55, bits - 1, bits] {
                let mut want = b"abcdefgh".to_vec();
                want.resize(8 + commands as usize, b'h');
                assert_eq!(
                    decode(&one_bit_commands(commands, bytes, last), 512),
                    Ok(want),
                    "{commands} commands over {bits} bits"
                );
            }
            // One command more than the payload holds bits for.
            assert_eq!(
                decode(&one_bit_commands(bits + 1, bytes, last), 512),
                Err(malformed("a bit stream runs out mid-symbol")),
                "{bits} bits"
            );
        }
        // A payload shorter than the first read is refused, as the reference decoder refuses
        // one (observed).
        for (bytes, last) in [(0, 7), (6, 7), (7, 6), (7, 0)] {
            assert_eq!(
                decode(&one_bit_commands(1, bytes, last), 512),
                Err(malformed(
                    "a command payload is shorter than its stream's first read"
                )),
                "{bytes} bytes"
            );
        }
    }

    #[test]
    fn commands_of_the_widest_fields_are_read_to_the_last_bit_of_their_payload() {
        // Raw bytes to reach back into, then commands of the last symbol of each alphabet, whose
        // extra bits are 8, 11 and 15: 34 to a command, so a read begins at every even bit.
        let l: [u16; L_SYMBOLS] = table(&[(L_SYMBOLS - 1, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(M_SYMBOLS - 1, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(D_SYMBOLS - 4, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] = table(&[(usize::from(b'.'), 1024)]);
        let before: Vec<u8> = (0..170_000u32).map(|i| (i * 151 % 251) as u8).collect();
        for commands in 2..=9u32 {
            let (mut want, mut bits, mut literals) = (before.clone(), Vec::new(), 0);
            for n in 1..=commands {
                let [length, matched, back] = [n * 53 % 256, n * 1201 % 2048, n * 20_011 % 32_768];
                for (field, width) in [(length, 8), (matched, 11), (back, 15)] {
                    bits.extend((0..width).rev().map(|at| field >> at & 1));
                }
                let length = L_BASE[L_SYMBOLS - 1] + length;
                literals += length;
                want.resize(want.len() + length as usize, b'.');
                let from = want.len() - (D_BASE[D_SYMBOLS - 4] + back) as usize;
                for at in from..from + (M_BASE[M_SYMBOLS - 1] + matched) as usize {
                    want.push(want[at]);
                }
            }
            // The bits first read are the last byte's highest.
            let mut payload: Vec<u8> = bits
                .chunks(8)
                .map(|byte| (0..8).fold(0, |v, at| v << 1 | *byte.get(at).unwrap_or(&0) as u8))
                .collect();
            payload.reverse();
            let stream = |payload: &[u8]| {
                let mut stream = b"bvx-".to_vec();
                stream.extend_from_slice(&(before.len() as u32).to_le_bytes());
                stream.extend_from_slice(&before);
                stream.extend_from_slice(&packed_block(
                    (want.len() - before.len()) as u32,
                    u64::from(literals.next_multiple_of(4)),
                    u64::from(commands),
                    [0; 4],
                    (&l, &m, &d, &lit),
                    &[],
                    payload,
                ));
                ended(stream)
            };
            let read = decode(&stream(&payload), want.len());
            assert!(read.as_ref() == Ok(&want), "{commands} commands");
            // A byte fewer holds less than the last distance takes, and part of it.
            assert_eq!(
                decode(&stream(&payload[1..]), want.len()),
                Err(malformed("a bit stream runs out mid-symbol")),
                "{commands} commands"
            );
        }
    }

    #[test]
    fn a_payloads_last_byte_holds_no_bit_past_its_count() {
        // Of a last byte said to hold one to eight bits, the lowest bit is one of them, and the
        // bit after the highest is not. The literals' count and the commands' are each held.
        let refused = Err(malformed(
            "a bit stream's first byte holds bits it says it does not",
        ));
        let two = [(usize::from(b'a'), 512), (usize::from(b'b'), 512)];
        for last in 0..7 {
            for (byte, reads) in [(1u8 << last, true), (2 << last, false)] {
                let mut payload = vec![0; 9];
                payload[8] = byte;
                let literal = with_last_bits(with_literal_payload(&two, &payload), 8, last);
                let answer = decode(&ended(literal), 16);
                assert!(if reads {
                    answer.is_ok()
                } else {
                    answer == refused
                });

                let mut stream = one_bit_commands(1, 9, last);
                let at = stream.len() - 5;
                stream[at] = byte;
                let answer = decode(&stream, 512);
                assert!(if reads {
                    answer != refused
                } else {
                    answer == refused
                });
            }
        }
    }

    /// The block of [`the_block`] with a distance of one, its literal payload `payload`.
    fn with_literal_payload(literal: &[(usize, u16)], payload: &[u8]) -> Vec<u8> {
        let l: [u16; L_SYMBOLS] = table(&[(8, 64)]);
        let m: [u16; M_SYMBOLS] = table(&[(4, 64)]);
        let d: [u16; D_SYMBOLS] = table(&[(1, 256)]);
        let lit: [u16; LITERAL_SYMBOLS] = table(literal);
        packed_block(
            12,
            8,
            1,
            [300, 600, 0, 812],
            (&l, &m, &d, &lit),
            payload,
            &[0; 7],
        )
    }

    #[test]
    fn a_literal_payload_is_any_length_that_holds_its_bits() {
        // Eight literals of two symbols read eight bits, so one byte is a whole payload, and
        // so is every longer one.
        let two = [(usize::from(b'a'), 512), (usize::from(b'b'), 512)];
        for n in 1..=9 {
            let block = with_literal_payload(&two, &vec![0; n]);
            assert_eq!(
                decode(&ended(block), 16),
                Ok(b"ababbaabbbbb".to_vec()),
                "{n} bytes"
            );
        }
        // Literals of one symbol read none, so no payload is a whole one.
        let one = [(usize::from(b'a'), 1024)];
        for n in 0..=9 {
            let block = with_literal_payload(&one, &vec![0; n]);
            assert_eq!(
                decode(&ended(block), 16),
                Ok(b"aaaaaaaaaaaa".to_vec()),
                "{n} bytes"
            );
        }
        // Bits wanted that the payload does not hold are not taken from the header before it.
        let seven_of_eight = with_last_bits(with_literal_payload(&two, &[0]), 8, 6);
        for block in [with_literal_payload(&two, &[]), seven_of_eight] {
            assert_eq!(
                decode(&ended(block), 16),
                Err(malformed("a bit stream runs out mid-symbol"))
            );
        }
        // A payload of no bytes has no last byte to hold bits in.
        let block = with_last_bits(with_literal_payload(&one, &[]), 8, 6);
        assert_eq!(
            decode(&ended(block), 16),
            Err(malformed(
                "a bit stream of no bytes is said to hold bits in its last"
            ))
        );
    }

    #[test]
    fn a_command_matching_no_bytes_still_states_a_distance_it_could_use() {
        // The reference decoder refuses the first two and reads the third (observed): it holds
        // a command's distance to the output before it looks at the match length.
        let refused = || Err(malformed("a match reaches before the start of the output"));
        let m: [u16; M_SYMBOLS] = table(&[(0, 64)]);
        let l: [u16; L_SYMBOLS] = table(&[(8, 64)]);
        let lit: [u16; LITERAL_SYMBOLS] =
            table(&[(usize::from(b'a'), 512), (usize::from(b'b'), 512)]);
        for (d_symbol, want) in [
            // No distance, and none before it to repeat.
            (0, refused()),
            // Twelve back from the eighth byte.
            (8, refused()),
            // Four back.
            (4, Ok(b"ababbaab".to_vec())),
        ] {
            let d: [u16; D_SYMBOLS] = table(&[(d_symbol, 256)]);
            let block = packed_block(
                8,
                8,
                1,
                [300, 600, 0, 812],
                (&l, &m, &d, &lit),
                &[0; 7],
                &[0; 7],
            );
            assert_eq!(decode(&ended(block), 16), want, "symbol {d_symbol}");
        }
    }

    #[test]
    fn streams_of_every_block_changed_a_byte_at_a_time_refuse_or_fit() {
        // Raw blocks, an LZVN block reaching into one before it, and a packed block, each with
        // its end block: a table, a state, a payload and a header length are each bytes of one.
        let mut raw_then_lzvn = b"bvx-\x04\0\0\0abcd".to_vec();
        let lzvn = [0x08, 0x04, 0x06, 0, 0, 0, 0, 0, 0, 0];
        raw_then_lzvn.extend_from_slice(b"bvxn");
        raw_then_lzvn.extend_from_slice(&4u32.to_le_bytes());
        raw_then_lzvn.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
        raw_then_lzvn.extend_from_slice(&lzvn);
        for stream in [ended(raw_then_lzvn), ended(the_block(12, 8, 4))] {
            let whole = decode(&stream, 64).expect("the stream decodes");
            crate::sweep_changes_of(&stream, whole.len() + 16, crate::produced(decompress));
        }
    }

    #[test]
    fn a_block_this_decoder_does_not_read_is_refused_by_what_it_is() {
        // A block whose tables are stored whole is one the encoding defines and this decoder
        // does not read, wherever in the stream it is and whatever follows its magic.
        let unsupported = Err(Error::Unsupported {
            what: "a bvx1 block",
        });
        for stream in [
            &b"bvx1"[..],
            b"bvx1\0\0\0\0",
            b"bvx-\x02\0\0\0abbvx1 and anything",
        ] {
            assert_eq!(decode(stream, 16), unsupported, "{stream:?}");
        }
        for stream in [
            &b"bvx9"[..],
            b"bvx-\x09\0\0\0short",
            b"bvx-\x01\0\0\0x",
            b"bvx",
        ] {
            assert!(
                matches!(decode(stream, 16), Err(Error::Malformed { .. })),
                "{stream:?}"
            );
        }
        // Lengths given a state more than there are.
        let mut too_many = [0u16; L_SYMBOLS];
        too_many[0] = 65;
        let mut tables = Tables::new();
        let filled = fill(&mut tables.l, &too_many, Value::UNUSED, |_| Value::of(0, 0));
        assert!(filled.is_err());
    }

    #[test]
    fn a_command_state_outside_its_alphabet_is_refused_at_the_header() {
        // Each command decoder's starting state set one past its last, in a block that decodes
        // otherwise, and so whether or not a command would read it.
        assert!(decode(&ended(the_block(12, 8, 4)), 16).is_ok());
        for (at, past) in [(32, L_STATES), (42, M_STATES), (52, D_STATES)] {
            let mut block = the_block(12, 8, 4);
            let v2 = get_u64(&block, 24) | (past as u64) << at;
            block[24..32].copy_from_slice(&v2.to_le_bytes());
            assert!(
                matches!(decode(&ended(block), 16), Err(Error::Malformed { .. })),
                "state at bit {at}"
            );
        }
    }
}
