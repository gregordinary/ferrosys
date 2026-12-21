//! A digest taken a 64-byte block at a time: the frame MD5, SHA-1 and SHA-256 share.
//!
//! Each of the three folds a message into a small state one block after another. Each ends the
//! message the same way: a one bit, zeros to 56 bytes into the last block, and the message's
//! length in bits as a 64-bit word. RFC 1321 gives that in sections 3.1 and 3.2, and FIPS 180-4
//! in 5.1.1. What a block does to the state, the byte order of the length, and the digest a
//! state gives are the algorithm's own, which [`Algorithm`] asks for.

/// Bytes one message block holds.
pub(super) const BLOCK: usize = 64;

/// What one algorithm does that the others do in another way. The value is the state.
pub(crate) trait Algorithm {
    /// The digest a message has: an array of the algorithm's own length.
    type Output: AsRef<[u8]>;

    /// The state before any block.
    const INITIAL: Self;

    /// Fold one block into the state.
    fn block(&mut self, block: &[u8; BLOCK]);

    /// The bytes that record a message of `bits` bits, in the algorithm's byte order.
    fn length(bits: u64) -> [u8; 8];

    /// The digest the state gives once the last block is folded in.
    fn output(self) -> Self::Output;
}

/// A digest of bytes handed in a piece at a time, for a run too long to hold whole.
///
/// Every piece is taken in order, so the digest of a run is the same however it is cut.
pub(crate) struct Blocks<A> {
    /// The state so far, over every whole block taken.
    state: A,
    /// The bytes after the last whole block, which the next piece completes.
    pending: [u8; BLOCK],
    /// How many of `pending` hold bytes.
    pending_len: usize,
    /// Every byte handed in, which the last block records.
    len: u64,
}

impl<A: Algorithm> Blocks<A> {
    /// A digest of no bytes yet.
    pub(crate) const fn new() -> Self {
        Self {
            state: A::INITIAL,
            pending: [0; BLOCK],
            pending_len: 0,
            len: 0,
        }
    }

    /// Take `bytes` as the next piece of the run.
    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        self.len = self.len.wrapping_add(bytes.len() as u64);
        if self.pending_len > 0 {
            let take = (BLOCK - self.pending_len).min(bytes.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if self.pending_len < BLOCK {
                return;
            }
            self.state.block(&self.pending);
            self.pending_len = 0;
        }
        let (blocks, rest) = bytes.as_chunks::<BLOCK>();
        for block in blocks {
            self.state.block(block);
        }
        self.pending[..rest.len()].copy_from_slice(rest);
        self.pending_len = rest.len();
    }

    /// The digest of every byte taken.
    #[must_use]
    pub(crate) fn finish(mut self) -> A::Output {
        // The padding spills into a second block where the remainder leaves fewer than the nine
        // bytes the one bit and the length take.
        let rest = self.pending_len;
        let mut tail = [0u8; BLOCK * 2];
        tail[..rest].copy_from_slice(&self.pending[..rest]);
        tail[rest] = 0x80;
        let tail_len = if rest < BLOCK - 8 { BLOCK } else { BLOCK * 2 };
        tail[tail_len - 8..tail_len].copy_from_slice(&A::length(self.len.wrapping_mul(8)));
        for block in tail[..tail_len].as_chunks::<BLOCK>().0 {
            self.state.block(block);
        }
        self.state.output()
    }
}
