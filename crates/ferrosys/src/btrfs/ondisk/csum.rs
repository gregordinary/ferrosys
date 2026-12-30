//! The checksum every btrfs metadata object carries, and the algorithms a filesystem may
//! choose between.
//!
//! One recipe covers the superblock and every tree block, because the format gives them the
//! same first field: a 32-byte checksum, then everything it protects. So the covered range is
//! "from the end of the field to the end of the object", and the object's own length is what
//! decides where that is — 4096 bytes for a superblock, the filesystem's node size for a tree
//! block.
//!
//! # The seeding is btrfs's own
//!
//! The polynomial is the one ext4 uses and nothing else about the construction is. This
//! filesystem seeds with all-ones and inverts the result, which is the standalone CRC-32C of
//! the covered bytes; ext4 chains a base seed through an object's identity and never inverts.
//! Two filesystems agreeing on a polynomial is not two filesystems agreeing on a checksum, so
//! the values here are held against an image the pinned baseline wrote rather than carried
//! across.
//!
//! This module is pure and allocates nothing.

use crate::bytes::{get_u32, put_u32, put_u64};
use crate::crc32c;
use crate::threads::Threads;

/// Bytes the checksum field occupies, whatever algorithm fills it.
///
/// The field is one width for every algorithm and the digest is not: crc32c fills four bytes
/// and leaves twenty-eight zero, xxhash64 fills eight, and the two 256-bit algorithms fill it.
/// A reader that compared the whole field without knowing the algorithm's digest length would
/// be comparing padding.
pub const CSUM_FIELD_LEN: usize = 32;

/// The first byte a checksum covers, in every object that carries one.
///
/// Everything before it is the field itself, which cannot cover itself.
pub const CHECKSUM_COVERED_FROM: usize = CSUM_FIELD_LEN;

/// How many sectors a thread digests before it takes more.
const SECTORS_AT_ONCE: usize = 8;

/// Which algorithm fills the checksum field of every object in one filesystem.
///
/// The choice is made at format time, recorded in the superblock, and never mixed within a
/// filesystem. These are the algorithms the format defines, and each is computed here, by
/// [`field`](Self::field). A superblock may hold a value the format does not define:
/// [`SuperBlock::csum_type`](super::SuperBlock::csum_type) is the value it holds, and
/// [`SuperBlock::checksum_type`](super::SuperBlock::checksum_type) the algorithm it names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ChecksumType {
    /// Reflected CRC-32C, four bytes. The default, and what the pinned baseline writes.
    Crc32c,
    /// xxhash64, eight bytes.
    Xxhash64,
    /// SHA-256, thirty-two bytes.
    Sha256,
    /// BLAKE2b-256, thirty-two bytes.
    Blake2b,
}

impl ChecksumType {
    /// The on-disk value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Crc32c => 0,
            Self::Xxhash64 => 1,
            Self::Sha256 => 2,
            Self::Blake2b => 3,
        }
    }

    /// The algorithm an on-disk value names, or [`None`] for one the format does not define.
    #[must_use]
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Crc32c),
            1 => Some(Self::Xxhash64),
            2 => Some(Self::Sha256),
            3 => Some(Self::Blake2b),
            _ => None,
        }
    }

    /// How many bytes of the field this algorithm fills.
    ///
    /// The remainder of the field is zero, and is not part of the digest.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Crc32c => 4,
            Self::Xxhash64 => 8,
            Self::Sha256 | Self::Blake2b => 32,
        }
    }

    /// The checksum field this algorithm writes for `covered`.
    ///
    /// The digest sits at the front of the field and zeros fill the rest, so one comparison of
    /// the whole field holds an object to its digest and to its padding at once. Observed on
    /// what the pinned baseline wrote, and on what a kernel wrote:
    ///
    /// - crc32c: the standalone CRC-32C, little-endian, four bytes ([`crc32c_over`]).
    /// - xxhash64: XXH64 with a seed of zero, little-endian, eight bytes.
    /// - sha256: SHA-256, all thirty-two.
    /// - blake2b: unkeyed BLAKE2b with a thirty-two-byte digest, all thirty-two.
    ///
    /// For a metadata object `covered` is everything past its own field; for a sector of file
    /// data it is the sector.
    #[must_use]
    pub fn field(self, covered: &[u8]) -> [u8; CSUM_FIELD_LEN] {
        let mut field = [0u8; CSUM_FIELD_LEN];
        match self {
            Self::Crc32c => put_u32(&mut field, 0, crc32c_over(covered)),
            Self::Xxhash64 => put_u64(&mut field, 0, crate::digest::xxh64(0, covered)),
            Self::Sha256 => field = crate::digest::sha256(covered),
            Self::Blake2b => field = crate::digest::blake2b::<CSUM_FIELD_LEN>(covered),
        }
        field
    }

    /// Write the digest of each `sector` bytes of `data` into `digests`, one after another, on at
    /// most `threads` threads where the algorithm is one that takes long enough for it to help.
    ///
    /// `digests` holds [`digest_len`](Self::digest_len) bytes for each sector, and one more
    /// sector's for a last piece of `data` that is shorter.
    pub(crate) fn digests(self, data: &[u8], sector: usize, digests: &mut [u8], threads: Threads) {
        let len = self.digest_len();
        let threads = if self.is_slow() {
            threads
        } else {
            Threads::ONE
        };
        threads.for_bytes(data.len() as u64).share(
            data.chunks(sector * SECTORS_AT_ONCE)
                .zip(digests.chunks_mut(len * SECTORS_AT_ONCE)),
            |(data, digests)| {
                for (sector, digest) in data.chunks(sector).zip(digests.chunks_mut(len)) {
                    digest.copy_from_slice(&self.field(sector)[..len]);
                }
            },
        );
    }

    /// Whether the algorithm is one of the two cryptographic ones, which take several times what
    /// moving the bytes they cover does.
    pub(crate) const fn is_slow(self) -> bool {
        matches!(self, Self::Sha256 | Self::Blake2b)
    }

    /// Whether `object`'s own checksum field begins with the digest this algorithm computes
    /// over everything past it.
    ///
    /// The digest is what is held. The bytes of the field behind a digest shorter than it
    /// are outside the question: [`seal`](Self::seal) writes zeros there, and the pinned
    /// checker accepts a superblock and a tree block that carry something else there
    /// (observed), so no read here refuses an object for them. [`padding_is_clear`] is what
    /// tells one that carries something there from one that does not.
    ///
    /// `object` is the bytes as they came off the device. A structure read and written back
    /// through a type that models part of it is not the bytes another tool checksummed.
    ///
    /// # Panics
    ///
    /// Where `object` is not longer than the checksum field it begins with.
    #[must_use]
    pub fn holds(self, object: &[u8]) -> bool {
        assert!(
            object.len() > CHECKSUM_COVERED_FROM,
            "a checksummed object is longer than the field holding its checksum: got {} bytes",
            object.len()
        );
        let digest = self.digest_len();
        object[..digest] == self.field(&object[CHECKSUM_COVERED_FROM..])[..digest]
    }

    /// Write `object`'s own checksum into the field it begins with, as [`field`](Self::field)
    /// computes it: the digest, and zeros in the rest of the field. What this writes is what
    /// [`holds`](Self::holds) answers `true` for.
    ///
    /// The last thing done to every tree block and every superblock the format writes, and it
    /// is last because the checksum covers everything after the field: a field set before the
    /// object is finished is a field covering bytes that then changed.
    ///
    /// # Panics
    ///
    /// Where `object` is not longer than the checksum field it begins with.
    pub fn seal(self, object: &mut [u8]) {
        assert!(
            object.len() > CHECKSUM_COVERED_FROM,
            "a checksummed object is longer than the field holding its checksum: got {} bytes",
            object.len()
        );
        let field = self.field(&object[CHECKSUM_COVERED_FROM..]);
        object[..CSUM_FIELD_LEN].copy_from_slice(&field);
    }
}

// The words the format's own tooling takes and prints, in the order of their on-disk values.
crate::naming::named_choice!(ChecksumType {
    ChecksumType::Crc32c => "crc32c",
    ChecksumType::Xxhash64 => "xxhash64",
    ChecksumType::Sha256 => "sha256",
    ChecksumType::Blake2b => "blake2b",
});

crate::naming::serialize_as_name!(ChecksumType);

/// The crc32c checksum of a metadata object, in the seeding and finalization btrfs uses.
///
/// `object` is the whole object, checksum field included: the covered range begins at
/// [`CHECKSUM_COVERED_FROM`] and runs to the end of what was passed, so the caller decides how
/// long the object is by how much it hands over. Four bytes come back, stored
/// little-endian in the first four bytes of the field with the rest left zero.
///
/// # Panics
///
/// Where `object` is shorter than the checksum field it begins with. Every caller reads a
/// whole object — a superblock, or a block of the filesystem's node size — before asking.
#[must_use]
pub fn checksum(object: &[u8]) -> u32 {
    assert!(
        object.len() > CHECKSUM_COVERED_FROM,
        "a checksummed object is longer than the field holding its checksum: got {} bytes",
        object.len()
    );
    crc32c_over(&object[CHECKSUM_COVERED_FROM..])
}

/// The crc32c of a run of bytes, in the seeding and finalization btrfs uses.
///
/// The recipe rather than the object: a metadata block hands over everything past its own
/// checksum field, and a sector of file data hands over the sector. One filesystem checksums
/// both the same way, so this is where the seeding and the inversion are written down and
/// [`checksum`] is the metadata caller of it.
#[must_use]
pub fn crc32c_over(bytes: &[u8]) -> u32 {
    crc32c(!0, bytes) ^ !0
}

/// The checksum an object records for itself, read out of its own first bytes.
///
/// Only the leading [`digest_len`](ChecksumType::digest_len) bytes are the digest, so a
/// comparison against a crc32c takes four of them and the twenty-eight zeros behind are
/// separately worth checking: a field with something in its padding is a field written by
/// something that did not agree about the algorithm.
///
/// # Panics
///
/// Where `object` is shorter than the checksum field.
#[must_use]
pub fn stored_crc32c(object: &[u8]) -> u32 {
    assert!(
        object.len() >= CSUM_FIELD_LEN,
        "a checksummed object holds a whole checksum field: got {} bytes",
        object.len()
    );
    get_u32(object, 0)
}

/// Whether the bytes of `object`'s checksum field past a digest of `digest_len` bytes are the
/// zeros [`ChecksumType::seal`] writes there.
///
/// Apart from [`ChecksumType::holds`], which answers for the digest alone: an object that holds
/// and whose padding is not clear is intact, and was sealed by something that fills the field
/// another way.
///
/// # Panics
///
/// Where `object` is shorter than the checksum field.
#[must_use]
pub fn padding_is_clear(object: &[u8], digest_len: usize) -> bool {
    assert!(
        object.len() >= CSUM_FIELD_LEN,
        "a checksummed object holds a whole checksum field: got {} bytes",
        object.len()
    );
    object[digest_len.min(CSUM_FIELD_LEN)..CSUM_FIELD_LEN]
        .iter()
        .all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recipe_is_the_standalone_crc_of_everything_past_the_field() {
        // Held against `crc32c`'s own documented standalone form rather than against a second
        // spelling of the seeding: seed with all-ones, invert the result.
        let mut object = [0u8; 64];
        object[CHECKSUM_COVERED_FROM..CHECKSUM_COVERED_FROM + 9].copy_from_slice(b"123456789");
        // Only the nine bytes and the zeros behind them are covered; whatever is in the field
        // itself is not.
        object[..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let over_all = crc32c(!0, &object[CHECKSUM_COVERED_FROM..]) ^ !0;
        assert_eq!(checksum(&object), over_all);
        // And the field is genuinely excluded: changing it changes nothing.
        object[..4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(checksum(&object), over_all);
    }

    #[test]
    fn the_covered_range_ends_where_the_object_does() {
        // The object's length is the caller's statement of how long it is, which is what lets
        // one recipe cover a 4096-byte superblock and a node-sized tree block.
        let object = [0u8; 4096];
        assert_ne!(checksum(&object), checksum(&object[..2048]));
    }

    #[test]
    fn a_stored_checksum_is_the_first_four_bytes_and_the_rest_are_padding() {
        let mut object = [0u8; 64];
        object[..4].copy_from_slice(&0x836b_4a11u32.to_le_bytes());
        assert_eq!(stored_crc32c(&object), 0x836b_4a11);
        assert!(padding_is_clear(&object, 4));
        // Something in the padding is a field written by a tool that did not agree about the
        // algorithm, which is worth telling apart from a checksum that simply differs.
        object[10] = 1;
        assert!(!padding_is_clear(&object, 4));
        assert_eq!(
            stored_crc32c(&object),
            0x836b_4a11,
            "the digest is unaffected"
        );
    }

    #[test]
    fn a_sealed_object_is_one_its_algorithm_holds_and_no_other_does() {
        for &ty in ChecksumType::NAMES {
            let mut object = [0x5au8; 4096];
            ty.seal(&mut object);
            assert!(ty.holds(&object), "{ty:?}");
            // The digest, and zeros in the rest of the field, over whatever the field held.
            assert!(padding_is_clear(&object, ty.digest_len()), "{ty:?}");
            for &other in ChecksumType::NAMES {
                assert_eq!(other.holds(&object), other == ty, "{other:?} over {ty:?}");
            }
            // Sealing again writes the same field: the field is not among what it covers.
            let sealed = object;
            ty.seal(&mut object);
            assert_eq!(object, sealed, "{ty:?}");
            object[4095] ^= 1;
            assert!(!ty.holds(&object), "{ty:?}");
        }
    }

    #[test]
    fn the_crc32c_a_seal_writes_is_the_one_a_crc32c_reader_takes() {
        let mut object = [0x5au8; 64];
        ChecksumType::Crc32c.seal(&mut object);
        assert_eq!(stored_crc32c(&object), checksum(&object));
    }

    #[test]
    fn a_checksum_holds_on_its_digest_whatever_is_behind_it_in_the_field() {
        // The field built from the recipe rather than by a seal, so the two are held to each
        // other as well.
        let mut object = [0u8; 4096];
        object[64..72].copy_from_slice(&super::super::MAGIC);
        let digest = checksum(&object);
        object[..4].copy_from_slice(&digest.to_le_bytes());
        assert!(ChecksumType::Crc32c.holds(&object));

        // A byte anywhere past the field changes it.
        object[100] ^= 0xff;
        assert!(!ChecksumType::Crc32c.holds(&object));
        object[100] ^= 0xff;
        assert!(ChecksumType::Crc32c.holds(&object));

        // What sits in the field behind a four-byte digest is no part of the checksum: the
        // digest still covers the object, which is all the pinned checker holds one to.
        object[7] = 1;
        assert!(ChecksumType::Crc32c.holds(&object));
        assert!(!padding_is_clear(&object, 4));
        // The digest itself is still held, byte for byte.
        object[3] ^= 1;
        assert!(!ChecksumType::Crc32c.holds(&object));
    }

    #[test]
    fn every_algorithm_the_format_defines_is_numbered_named_and_sized_and_no_other_is() {
        let table = [
            (ChecksumType::Crc32c, 0, "crc32c", 4),
            (ChecksumType::Xxhash64, 1, "xxhash64", 8),
            (ChecksumType::Sha256, 2, "sha256", 32),
            (ChecksumType::Blake2b, 3, "blake2b", 32),
        ];
        for (ty, value, name, len) in table {
            assert_eq!(ty.to_u16(), value);
            assert_eq!(ty.as_str(), name);
            assert_eq!(ty.digest_len(), len);
            assert_eq!(ChecksumType::from_name(name), Some(ty));
        }
        assert_eq!(ChecksumType::NAMES, table.map(|(ty, ..)| ty));
        // Over the whole register: a value names an algorithm that answers for it, or none.
        for value in 0..=u16::MAX {
            let expected = table.iter().find(|row| row.1 == value).map(|row| row.0);
            assert_eq!(ChecksumType::from_u16(value), expected, "{value}");
        }
        assert_eq!(ChecksumType::from_name("xxhash"), None);
        assert_eq!(ChecksumType::from_name(""), None);
    }
}
