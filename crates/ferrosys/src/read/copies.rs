//! The superblock copies of the ext filesystems a region holds or once held.
//!
//! A filesystem whose first superblock is lost opens by a copy of it, and the caller has to
//! say which. This module finds them: [`superblock_copies`] looks where a formatter puts them
//! and gives each that holds, by the filesystem it is of. It opens none.
//!
//! # Where a copy is looked for
//!
//! A copy is at the start of its block group, and how long a group is follows from the block
//! size. Observed, the pinned `mke2fs` gives a group eight blocks for each byte of a block, up
//! to the 65528 it stops at from 8 KiB blocks on, and sixteen times that under `bigalloc`, whose
//! clusters are sixteen blocks. In some filesystems of 2 to 4 groups of 4 KiB blocks it makes
//! every group a little shorter, and each length it can give one is looked at. Group 1 and the
//! powers of 3, 5 and 7 hold copies (documented, the ext4 Block Groups page). That is fewer than
//! a thousand places at every size a filesystem has. A filesystem made with groups of another
//! length has its copies elsewhere, and they are found only where one of them falls on such a
//! place.

use std::io::{Read, Seek, SeekFrom};

use super::{Category, ReadError, Reader, SuperblockCopy, superblock_fault};
use crate::detect::DetectOptions;
use crate::feature::Profile;
use crate::io::{Bounded, offset_of};
use crate::ondisk::SuperBlock;

/// The superblock copies [`superblock_copies`] found in a region.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct SuperblockCopies {
    /// Each filesystem with a copy there, in the order of its first copy.
    pub filesystems: Vec<CopiedFilesystem>,
    /// The bytes a copy could be at whose read failed, from the region's first, ascending. A
    /// copy at one is not known.
    pub unread: Vec<u64>,
}

/// One filesystem, as the copies of its superblock have it.
///
/// Two copies are of one filesystem where their identifier, the time it was made, its block
/// size and its count of blocks are the same.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct CopiedFilesystem {
    /// The superblock the first of the copies holds. Its shape is the filesystem's. Its counts,
    /// state and mount record are as old as the copy.
    pub superblock: SuperBlock,
    /// The variant its feature words classify to.
    pub profile: Profile,
    /// The copies, ascending: at least one. [`OpenOptions::superblock`](super::OpenOptions::superblock)
    /// takes the offset of any.
    pub copies: Vec<SuperblockCopy>,
}

impl CopiedFilesystem {
    /// The size of a block, in bytes.
    #[must_use]
    pub const fn block_size(&self) -> u32 {
        1024 << self.superblock.log_block_size
    }

    /// How many bytes the filesystem spans, where that is a number of 64 bits.
    #[must_use]
    pub fn len_bytes(&self) -> Option<u64> {
        offset_of(
            0,
            self.superblock.blocks_count,
            u64::from(self.block_size()),
        )
    }

    /// Whether `other` is a superblock of the same filesystem.
    fn is_of(&self, other: &SuperBlock) -> bool {
        let key = |sb: &SuperBlock| (sb.uuid, sb.mkfs_time, sb.log_block_size, sb.blocks_count);
        key(&self.superblock) == key(other)
    }
}

/// The most blocks a group has without `bigalloc`, whatever its bitmap has room for (observed,
/// the pinned `mke2fs` at 8, 16, 32 and 64 KiB blocks).
const GROUP_BLOCKS_MAX: u64 = 65528;

/// The blocks in a cluster of a `bigalloc` filesystem that names no other size (observed, the
/// pinned `mke2fs` at every block size).
const CLUSTER_BLOCKS: u64 = 16;

/// The block size at which a formatter given no layout makes every group shorter than its bitmap
/// has room for, where the last would be too short to hold its own tables, and the least blocks
/// it gives one, which is a multiple of 8 (observed: the pinned `mke2fs` with its default
/// settings, on filesystems of 2 to 4 groups, gives 31,672 blocks and up).
const SHORT_GROUPS: (u64, u64) = (4096, 31_600);

/// The groups past the first that hold a copy in a filesystem of 4 groups.
const SHORT_COPIES: [u64; 2] = [1, 3];

/// Every byte a copy is looked for at in a region of `len` bytes, ascending.
fn places(len: u64) -> Vec<u64> {
    let powers = |base: u64| std::iter::successors(Some(base), move |g| g.checked_mul(base));
    let mut out = Vec::new();
    for shift in 0..=6 {
        let block = 1024u64 << shift;
        let first = u64::from(shift == 0);
        let group = (8 * block).min(GROUP_BLOCKS_MAX);
        for blocks in [group, group * CLUSTER_BLOCKS] {
            let at = |g: u64| offset_of(0, g.checked_mul(blocks)?.checked_add(first)?, block);
            let held = |at: &u64| {
                at.checked_add(SuperBlock::SIZE as u64)
                    .is_some_and(|end| end <= len)
            };
            out.extend(at(1).filter(held));
            for base in [3, 5, 7] {
                out.extend(powers(base).map_while(at).take_while(held));
            }
        }
    }
    let (block, least) = SHORT_GROUPS;
    let short = (least..8 * block).step_by(8);
    out.extend(
        short
            .flat_map(|blocks| SHORT_COPIES.map(|group| group * blocks * block))
            .filter(|at| at + SuperBlock::SIZE as u64 <= len),
    );
    out.sort_unstable();
    out.dedup();
    out
}

/// The superblock copies at the places a formatter puts them in the region `options` names, by
/// the filesystem each is of.
///
/// A copy is one where its fields say that it lies where it does, counting from the region's
/// first byte, and where it holds to its checksum if it has one. So a copy that is part of a
/// filesystem stored in another, or in a partition of the region, is not among them. The first
/// superblock is no copy and is not looked at.
///
/// A region formatted twice can hold copies of both filesystems, and both are given. Nothing
/// here says which of them the region holds now.
///
/// A read that fails is not an error: the place is in [`SuperblockCopies::unread`], and the rest
/// are read. [`DetectOptions::block_size`] is a partition table's and is not used.
///
/// ```
/// # use ferrosys::DetectOptions;
/// # use ferrosys::ext::superblock_copies;
/// # let image = std::io::Cursor::new(vec![0u8; 1 << 20]);
/// let found = superblock_copies(image, &DetectOptions::new())?;
/// for filesystem in &found.filesystems {
///     println!("{} by {}", filesystem.profile.as_str(), filesystem.copies[0].offset);
/// }
/// # assert!(found.filesystems.is_empty());
/// # Ok::<(), ferrosys::ext::ReadError>(())
/// ```
///
/// # Errors
///
/// [`ReadError::Io`] where the source does not say how long it is.
pub fn superblock_copies<R: Read + Seek>(
    src: R,
    options: &DetectOptions,
) -> Result<SuperblockCopies, ReadError> {
    let base = options.base;
    let mut src = Bounded::new(src, base, options.len);
    let len = src.seek(SeekFrom::End(0))?.saturating_sub(base);
    let mut found = SuperblockCopies::default();
    for offset in places(len) {
        let (bytes, (superblock, feature, _), copy) =
            match Reader::superblock_copy_at(&mut src, base, offset) {
                Ok(copy) => copy,
                Err(e) if e.anomaly().category == Category::Source => {
                    found.unread.push(offset);
                    continue;
                }
                Err(_) => continue,
            };
        if superblock_fault(&bytes, &superblock, feature).is_some() {
            continue;
        }
        let known = found.filesystems.iter_mut().find(|f| f.is_of(&superblock));
        match known {
            Some(filesystem) => filesystem.copies.push(copy),
            None => found.filesystems.push(CopiedFilesystem {
                superblock,
                profile: Profile::of(feature),
                copies: vec![copy],
            }),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::sparse_super_has_copy;

    #[test]
    fn the_places_are_the_groups_that_hold_copies_at_each_block_size() {
        // The first copy of each layout, as the pinned `mke2fs` places it: the block its group
        // 1 begins at, without `bigalloc` and with it.
        let first = [
            (1024, 8193, None),
            (2048, 16384, Some(262_144)),
            (4096, 32768, Some(524_288)),
            (8192, 65528, Some(1_048_448)),
            (16384, 65528, Some(1_048_448)),
            (32768, 65528, Some(1_048_448)),
            (65536, 65528, Some(1_048_448)),
        ];
        let all = places(u64::MAX);
        assert!(all.len() < 1000, "{}", all.len());
        assert!(all.is_sorted_by(|a, b| a < b));
        for (block, plain, bigalloc) in first {
            for group in [Some(plain), bigalloc].into_iter().flatten() {
                let start = u64::from(block == 1024);
                for g in (1..200u32).filter(|&g| sparse_super_has_copy(g)) {
                    let at = (start + u64::from(g) * (group - start)) * block;
                    assert!(all.binary_search(&at).is_ok(), "{block}: group {g}");
                }
            }
        }
        // And the first copies of the shorter groups the pinned `mke2fs` made of 131,076 KiB,
        // of 130 MiB, and of 393,220 KiB, whose group 3 holds one too.
        for (group, g) in [(31_672, 1), (32_168, 1), (32_216, 1), (32_216, 3)] {
            assert!(all.binary_search(&(g * group * 4096)).is_ok(), "{group}");
        }
        // One is looked for where all of it is in the region.
        let at = 8193 * 1024;
        assert!(places(at + 1023).is_empty());
        assert_eq!(places(at + 1024), [at]);
        assert!(places(0).is_empty());
    }
}
