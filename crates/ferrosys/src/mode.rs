//! The file-type bits of a POSIX mode: the mask, and the value for each of the seven types.
//!
//! The ext, btrfs and APFS formats each store a mode with these bits in it. A source states
//! permissions alone in [`Metadata::mode`](crate::Metadata::mode), and its entry's kind says what
//! the bits are, so each of the three families' models refuses a mode with any of them set. What a mode's type
//! makes of a node is [`NodeKind::from_mode`](crate::NodeKind::from_mode).

/// The bits of a mode that say what a node is.
pub(crate) const TYPE_MASK: u16 = 0o170_000;
/// A named pipe.
pub(crate) const FIFO: u16 = 0o010_000;
/// A character-special device node.
pub(crate) const CHR: u16 = 0o020_000;
/// A directory.
pub(crate) const DIR: u16 = 0o040_000;
/// A block-special device node.
pub(crate) const BLK: u16 = 0o060_000;
/// A regular file.
pub(crate) const REG: u16 = 0o100_000;
/// A symbolic link.
pub(crate) const LNK: u16 = 0o120_000;
/// A socket.
pub(crate) const SOCK: u16 = 0o140_000;
