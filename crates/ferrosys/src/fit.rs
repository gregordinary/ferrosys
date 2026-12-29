//! Sizing a filesystem to what goes in it: the search behind
//! [`FormatPlan::fit`](crate::materialize::FormatPlan::fit).
//!
//! Every other way into a format is told how large the filesystem is. This one is not, and
//! the size is the hardest thing to compute directly: how much room a filesystem has left
//! depends on how many block groups it has, how large its inode tables are, how many
//! descriptor blocks it reserves to grow into, and how large a journal its size earns —
//! and every one of those follows from the size. The answer is a fixed point, not a
//! formula.
//!
//! So it is searched for. A candidate size is planned and the source is *placed* into it —
//! the format's own placement pass, over a sink that keeps nothing — and what the placement
//! leaves free is what judges the candidate. Nothing here estimates what a format would do;
//! it runs the part of the format that decides, which is why a size the search returns is a
//! size that formats.
//!
//! The search brackets rather than solves, because fit is not monotone in size: a
//! filesystem one block larger can need one more block group, and so have less room than
//! the one below it. Both ends of the bracket are established by placing, so the search
//! closes on a size that was placed successfully with the size one block below it proven
//! not to be — which is the guarantee worth stating whether or not the function is
//! monotone.
//!
//! The same steps leave smaller sizes that fit, below one that does not, and the search goes
//! back for them. What the contents took at the size in hand is measured, and the least size
//! whose own structures leave that much is a fixed point found by placing nothing but those
//! structures. A size found that way is placed into like any other before it is the answer.

use crate::geometry::{
    GeometryError, GrowReservation, InodeCount, Layout, MAX_32BIT_BLOCKS, MAX_EXTENT_BLOCKS,
    MIN_INODES_PER_GROUP,
};
use crate::materialize::{
    DirectoryBlocks, FormatError, FormatOptions, free_after_placing, plan_geometry,
};
use crate::model::{Content, FsModel};
use crate::sizing::{Probe, Slack};

/// A candidate size that held the source: the geometry it planned, ready to become a plan.
pub(crate) struct Fitted {
    pub(crate) layout: Layout,
    pub(crate) journal_blocks: Option<u32>,
    /// The blocks left free once the source was placed.
    free: u64,
}

/// The largest block count the search will consider.
///
/// Two bounds, and the smaller wins. The format's own is the largest block count the
/// feature set addresses. A [`GrowReservation::UpTo`] target is the other: the planner
/// refuses a filesystem larger than the target it is meant to grow *into*, so a search that
/// went past it would be trying sizes that cannot be planned by definition.
fn ceiling_blocks(options: &FormatOptions) -> u64 {
    let format = if options.feature.is_64bit() {
        MAX_EXTENT_BLOCKS
    } else {
        MAX_32BIT_BLOCKS
    };
    match options.grow {
        GrowReservation::UpTo(bytes) => format.min(bytes / u64::from(options.feature.block_size)),
        GrowReservation::None | GrowReservation::Max => format,
    }
}

/// A block count to begin the bracket at: the blocks the contents alone occupy, before any
/// of the filesystem's own structures.
///
/// This is a starting point and nothing more. Neither end of the bracket is taken on trust
/// — both are established by actually placing — so a hint that is too high only makes the
/// search bisect downward from it, and one that is too low only costs a doubling or two.
/// It exists because a search that started at one block would spend twenty probes climbing
/// to where the answer obviously is.
fn content_floor(model: &FsModel, block_size: u64) -> u64 {
    model
        .inodes
        .values()
        .map(|inode| match &inode.content {
            // Every directory holds at least `.` and `..`, so at least one block.
            Content::Directory(_) => 1,
            Content::File(content) => content.len().div_ceil(block_size),
            Content::SlowSymlink(target) => (target.len() as u64).div_ceil(block_size),
            // Stored in the inode itself: a fast symlink's target, a device number, and
            // the nothing a FIFO or socket holds.
            Content::FastSymlink(_) | Content::Device { .. } | Content::Special => 0,
        })
        .sum()
}

/// Which way a planning refusal points.
///
/// Most of what a probe meets is a filesystem too small, and a search that reads every
/// refusal that way climbs until one of them stops being true. Two kinds do not point that
/// way, and both are provable from the planner rather than guessed.
///
/// Upward-closed: a size whose block count, group count, inode count, or descriptor-table
/// run has outgrown the field or the block group that holds it. Each of those grows with the
/// size, so no larger filesystem escapes the same refusal — and reading one as "too small"
/// makes the climb step straight over the sizes that do work. A [`GrowReservation::UpTo`]
/// target below the candidate is the same shape: only a smaller filesystem satisfies it.
///
/// Size-independent: an invalid feature set. [`plan_layout`](crate::geometry::plan_layout)
/// validates it before it looks at the size, so every candidate meets it identically and the
/// first one may as well answer for all of them. So is an absolute inode count that fills the
/// field recording it: whatever the groups are, sharing the count among them rounds it up past
/// the field.
///
/// A group of the block-mapped family too small for its own inode table points by what sized
/// the table. A ratio gives every whole group the same one, and the descriptor copy beside it
/// only grows, so no larger filesystem has more room; an absolute count is spread thinner over
/// more groups, so a larger one does.
fn classify(e: GeometryError, inodes: InodeCount) -> Probe<Fitted, FormatError> {
    match e {
        GeometryError::TooManyInodes { limit, .. }
            if matches!(inodes, InodeCount::Count(count)
                if u64::from(count).next_multiple_of(MIN_INODES_PER_GROUP) > limit) =>
        {
            Probe::Impossible(FormatError::Geometry(e))
        }
        GeometryError::GroupTooSmall { .. } if !matches!(inodes, InodeCount::Count(_)) => {
            Probe::Exhausted(FormatError::Geometry(e))
        }
        GeometryError::TooManyGroups { .. }
        | GeometryError::TooManyInodes { .. }
        | GeometryError::DescriptorsExceedGroup { .. }
        | GeometryError::BlockCountNeeds64Bit { .. }
        | GeometryError::BlockCountTooLarge { .. }
        | GeometryError::ReservationNeeds32BitBlocks { .. }
        | GeometryError::GrowTargetTooSmall { .. } => Probe::Exhausted(FormatError::Geometry(e)),
        GeometryError::Feature(_) => Probe::Impossible(FormatError::Geometry(e)),
        _ => Probe::TooSmall(FormatError::Geometry(e)),
    }
}

/// Whether `e` refuses a growth target the filesystem's size does not reach: one that takes
/// more reserved descriptor blocks than the resize inode maps, or any at all where there is no
/// resize inode.
fn is_out_of_reach(e: &GeometryError) -> bool {
    matches!(
        e,
        GeometryError::GrowTargetTooLarge { .. } | GeometryError::GrowTargetNeedsResizeInode
    )
}

/// What a growth target `e` calls out of reach says of the size it was asked at.
///
/// A larger filesystem brings any target within reach, since its own descriptor table covers
/// more of the way there, and at a 1024-byte block the first that reaches 64 GiB is 32 GiB
/// long. That size answers the target and nothing the contents ask for. So where the contents
/// fit without the reservation, the refusal is the answer, as it is for a size the caller
/// names; and where they do not, they take a larger filesystem whatever it is to grow into.
fn out_of_reach(
    model: &FsModel,
    options: &FormatOptions,
    slack: Slack,
    blocks: u64,
    directories: &mut DirectoryBlocks,
    e: GeometryError,
) -> Probe<Fitted, FormatError> {
    let unreserved = FormatOptions {
        grow: GrowReservation::None,
        ..*options
    };
    match probe(model, &unreserved, slack, blocks, directories) {
        Probe::Fits(_) => Probe::Impossible(FormatError::Geometry(e)),
        Probe::Tight | Probe::TooSmall(_) => Probe::TooSmall(FormatError::Geometry(e)),
        settled @ (Probe::Exhausted(_) | Probe::Impossible(_)) => settled,
    }
}

/// Plan a filesystem of `blocks` blocks and place the model into it. `directories` is what the
/// search's probes of this model found its directories to take.
fn probe(
    model: &FsModel,
    options: &FormatOptions,
    slack: Slack,
    blocks: u64,
    directories: &mut DirectoryBlocks,
) -> Probe<Fitted, FormatError> {
    let block_size = u64::from(options.feature.block_size);
    let size_bytes = blocks.saturating_mul(block_size);
    // Every failure is carried, so a search that finds no size at all can report what the
    // last one it tried actually met — "out of space by 40 blocks" says far more than "no
    // size fits".
    let (layout, journal_blocks) = match plan_geometry(model, options, size_bytes) {
        Ok(planned) => planned,
        // Planning is the one step whose refusals say which way they point.
        Err(FormatError::Geometry(e)) if is_out_of_reach(&e) => {
            return out_of_reach(model, options, slack, blocks, directories, e);
        }
        Err(FormatError::Geometry(e)) => return classify(e, options.inodes),
        // A count the caller fixed is answered at every size by the same count, so a
        // tree with more nodes than it is refused once rather than climbed past: the
        // per-group rounding grows a little with the groups, and climbing would find the
        // size whose groups round up to it.
        Err(e @ FormatError::TooManyInodes { .. })
            if matches!(options.inodes, InodeCount::Count(_)) =>
        {
            return Probe::Impossible(e);
        }
        // A journal size the caller fixed outside what a journal may be is the same refusal at
        // every size.
        Err(e @ (FormatError::JournalTooSmall { .. } | FormatError::JournalTooLarge { .. })) => {
            return Probe::Impossible(e);
        }
        Err(e) => return Probe::TooSmall(e),
    };
    // Placing refuses for want of room — the allocator running dry, or a journal with
    // nowhere to go — and a larger filesystem is what answers that. A directory that cannot
    // be laid out in blocks of this size, and a file longer than an extent tree maps, are
    // refused at every size alike.
    let free = match free_after_placing(&layout, options, journal_blocks, model, directories) {
        Ok(free) => free,
        Err(e @ FormatError::EntryNotHeld { .. }) => return Probe::Impossible(e),
        Err(e) => return Probe::TooSmall(e),
    };
    if free < slack.required_free(layout.total_blocks, block_size) {
        return Probe::Tight;
    }
    Probe::Fits(Fitted {
        layout,
        journal_blocks,
        free,
    })
}

/// A filesystem of `blocks` blocks with nothing placed in it but the directories every one
/// holds: the geometry it plans, and the blocks it leaves free. `None` where no filesystem of
/// that size can be planned.
///
/// `empty` is that model. It is placed rather than summed, so what a filesystem's own
/// structures take is the format's answer here as it is in a probe.
fn vacant(empty: &FsModel, options: &FormatOptions, blocks: u64) -> Option<(Layout, u64)> {
    let (layout, journal_blocks) = planned(empty, options, blocks)?;
    // The two directories of an empty tree cost nothing to pack.
    let mut directories = DirectoryBlocks::default();
    let free =
        free_after_placing(&layout, options, journal_blocks, empty, &mut directories).ok()?;
    Some((layout, free))
}

/// The geometry a filesystem of `blocks` blocks plans, or `None` where none can be planned.
fn planned(model: &FsModel, options: &FormatOptions, blocks: u64) -> Option<(Layout, Option<u32>)> {
    let size_bytes = blocks.saturating_mul(u64::from(options.feature.block_size));
    plan_geometry(model, options, size_bytes).ok()
}

/// The first count in `from + 1 ..= to` that `holds`, where every later one does. `to` does.
fn first_that(from: u64, to: u64, holds: impl Fn(u64) -> bool) -> u64 {
    let (mut fails, mut held) = (from, to);
    while held - fails > 1 {
        let mid = fails + (held - fails) / 2;
        if holds(mid) {
            held = mid;
        } else {
            fails = mid;
        }
    }
    held
}

/// The least size below `above` whose own structures leave `used` blocks and the slack besides,
/// or `None` where there is none to be found.
///
/// What a filesystem's structures take grows with its size in steps: a block group, a row of
/// inode-table blocks in every group, a larger journal. So the least size that leaves a given
/// room is a fixed point, reached from below by asking what the structures take at a size and
/// going on to the size that leaves the room beside that much. Each answer is at or below the
/// fixed point while the structures of a smaller filesystem take no more than those of a larger
/// one, so the first size that satisfies itself is the least.
///
/// That holds among sizes of as many groups, and the growth headroom is where it does not hold
/// across them. A [`GrowReservation::Max`] reservation is lowered where a short last group has
/// no room for a copy of it, so the first sizes of a filesystem with a group more can reserve
/// less than the sizes below them. Before the search goes on to a size of a later group, it goes
/// to the first size of the first later group whose structures, less the whole of the
/// reservation in hand, could leave the room.
fn least_with_room(
    empty: &FsModel,
    options: &FormatOptions,
    slack: Slack,
    used: u64,
    above: u64,
) -> Option<u64> {
    let block_size = u64::from(options.feature.block_size);
    let mut blocks = slack.least_total(used, block_size).max(1);
    if blocks < above && vacant(empty, options, blocks).is_none() {
        // A size too small to plan says nothing of what its structures would take, and every
        // smaller one is too small as well.
        blocks = first_that(blocks, above, |n| vacant(empty, options, n).is_some());
    }
    while blocks < above {
        let (layout, free) = vacant(empty, options, blocks)?;
        let total = layout.total_blocks;
        if total < blocks {
            // The blocks past the last whole group are too few to make one, and are left off.
            // Every size up to the first that keeps them is this smaller filesystem, which is
            // below what the room takes.
            let full = total.saturating_add(u64::from(layout.blocks_per_group));
            let kept = |n| planned(empty, options, n).is_some_and(|(l, _)| l.total_blocks == n);
            blocks = first_that(blocks, full.min(above), kept);
            continue;
        }
        let own = total.checked_sub(free)?;
        let next = slack.least_total(own.checked_add(used)?, block_size);
        if next <= blocks {
            return Some(blocks);
        }
        blocks = later_group(&layout, options, slack, own, used)
            .filter(|&start| start < next)
            .unwrap_or(next);
    }
    None
}

/// The first size of the first group past `layout`'s whose structures could leave the room
/// `own` and `used` ask for, where `layout` holds a [`GrowReservation::Max`] reservation that a
/// later group's first sizes may lower; `None` where it holds none.
///
/// Every structure but the reservation takes no less at a larger size, so a size whose
/// structures take less than `own` less every copy of the reservation is none at all.
fn later_group(
    layout: &Layout,
    options: &FormatOptions,
    slack: Slack,
    own: u64,
    used: u64,
) -> Option<u64> {
    let copies = layout.groups.iter().filter(|g| g.has_super).count() as u64;
    let reserved = u64::from(layout.reserved_gdt_blocks).checked_mul(copies)?;
    if options.grow != GrowReservation::Max || reserved == 0 {
        return None;
    }
    let block_size = u64::from(options.feature.block_size);
    let per_group = u64::from(layout.blocks_per_group);
    let first = u64::from(layout.first_data_block);
    let fewest = slack.least_total(own.saturating_sub(reserved).checked_add(used)?, block_size);
    // The first size of each group count: one block past the groups before it.
    let past = first.checked_add(u64::from(layout.group_count).checked_mul(per_group)?)?;
    let groups = fewest
        .max(past + 1)
        .saturating_sub(first)
        .div_ceil(per_group);
    first
        .checked_add((groups - 1).checked_mul(per_group)?)?
        .checked_add(1)
}

/// Lower a size the bracket closed on to the least one this search knows how to find.
///
/// The bracket ends at a size that fits with one that does not below it, and where the room a
/// filesystem leaves falls as it grows there can be smaller sizes still that fit: the last
/// before a step in the structures leaves more than the first after it. What the source takes
/// is nearly the same at every size, so the bracket's own answer measures it, and the least
/// size that leaves that much beside its structures is where the search looks next. Only a size
/// the source was placed into replaces the one in hand, and only with the size below it
/// established not to fit, so what the search promises is what the bracket does.
fn lower(
    model: &FsModel,
    options: &FormatOptions,
    slack: Slack,
    directories: &mut DirectoryBlocks,
    (mut blocks, mut fitted): (u64, Fitted),
) -> Fitted {
    let empty = model.without_entries();
    let mut below_fails = true;
    loop {
        let used =
            vacant(&empty, options, blocks).map(|(_, free)| free.saturating_sub(fitted.free));
        let least = used.and_then(|used| least_with_room(&empty, options, slack, used, blocks));
        // Where the size one below is still to be established, it is what is tried last.
        let below = (!below_fails).then(|| blocks - 1);
        let found = least.into_iter().chain(below).find_map(|n| {
            match probe(model, options, slack, n, directories) {
                Probe::Fits(smaller) => Some((n, smaller)),
                _ => None,
            }
        });
        let Some(smaller) = found else {
            return fitted;
        };
        (blocks, fitted) = smaller;
        below_fails = false;
    }
}

/// Find a size that holds `model` with `slack` free and whose predecessor does not, and return
/// the geometry it planned.
///
/// # Errors
///
/// [`FormatError::SlackShareTooLarge`] for a share past the limit,
/// [`FormatError::DoesNotFit`] if the largest size the search may try was placed
/// successfully and still left too little room, and otherwise the failure the largest size
/// tried met.
pub(crate) fn search(
    model: &FsModel,
    options: &FormatOptions,
    slack: Slack,
) -> Result<Fitted, FormatError> {
    // The shared input states the limit; refusing it is this family's error to name.
    if let Some(hundredths) = slack.share_over_limit() {
        return Err(FormatError::SlackShareTooLarge {
            hundredths,
            limit: Slack::MAX_SHARE,
        });
    }
    let block_size = u64::from(options.feature.block_size);
    let ceiling = ceiling_blocks(options);

    // Slack the largest filesystem the search may try could not leave free is unreachable
    // at every size below it too, so it is answered here rather than after climbing to find
    // out. That climb is what makes the check worth making: a probe's memory is a format's
    // at that size, because it *is* a format's placement, and probing sizes no source
    // needs would cost what formatting them costs.
    if slack.required_free(ceiling, block_size) >= ceiling {
        return Err(FormatError::DoesNotFit { ceiling });
    }

    // The bracket is the crate's; what this family supplies is where to start, where to
    // stop, and what a candidate turns out to be.
    let floor = content_floor(model, block_size).clamp(1, ceiling);
    let mut directories = DirectoryBlocks::default();
    let probed = crate::sizing::bracket(floor, ceiling, |blocks| {
        probe(model, options, slack, blocks, &mut directories)
    });

    // The climb doubles, so it can pass over every size that holds the contents and does not
    // reach the growth target. The size below the least that fits is then one of them, and
    // its refusal is the answer whichever sizes the climb tried.
    if let Ok((found, _)) = &probed
        && let Some(below) = found.checked_sub(1).filter(|&n| n >= floor)
        && let Err(FormatError::Geometry(e)) =
            plan_geometry(model, options, below.saturating_mul(block_size))
        && is_out_of_reach(&e)
        && let Probe::Impossible(e) =
            out_of_reach(model, options, slack, below, &mut directories, e)
    {
        return Err(e);
    }

    // Why the largest size the search may try was rejected is the whole of what there is to
    // report: a size that failed says what it failed at, and one that planned and placed
    // perfectly well and was merely too tight failed at nothing — so it gets an answer of
    // its own rather than the failure some far smaller size met.
    match probed {
        Ok(found) => Ok(lower(model, options, slack, &mut directories, found)),
        Err(Some(e)) => Err(e),
        Err(None) => Err(FormatError::DoesNotFit { ceiling }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::{Compat, FeatureSet, Profile};
    use crate::materialize::{FormatPlan, format};
    use crate::model::{ModelConfig, build_model};
    use crate::ondisk::SuperBlock;
    use crate::read::Reader;
    use crate::source::{FileContent, FileRange, Metadata, Source, TreeBuilder};
    use crate::time::Timestamp;

    const MIB: u64 = 1024 * 1024;

    fn time() -> Timestamp {
        Timestamp::from_secs(1_700_000_000)
    }

    fn opts() -> FormatOptions {
        FormatOptions::new([0x11; 16], time(), [0u8; 16])
    }

    #[test]
    fn a_refusal_no_size_changes_is_reported_as_itself() {
        // A journal of ten blocks is below the least a journal may be at any size, so the
        // search answers with that and not with the ceiling it would climb to.
        let mut options = opts();
        options.journal = crate::journal::JournalSize::Blocks(10);
        let err = FormatPlan::fit(TreeBuilder::new(), options, Slack::None)
            .err()
            .expect("refused");
        assert!(
            matches!(err, FormatError::JournalTooSmall { requested: 10, .. }),
            "{err}"
        );
    }

    #[test]
    fn a_journal_past_the_largest_is_refused_whether_or_not_the_size_is_named() {
        let mut options = opts();
        options.journal = crate::journal::JournalSize::Blocks(crate::journal::MAX_JOURNAL_BLOCKS);
        // The largest itself is a matter of room.
        let refusal = |o| FormatPlan::new(TreeBuilder::new(), 64 * MIB, o).err();
        let roomless = refusal(options).expect("no room");
        assert!(
            !matches!(roomless, FormatError::JournalTooLarge { .. }),
            "{roomless}"
        );
        options.journal =
            crate::journal::JournalSize::Blocks(crate::journal::MAX_JOURNAL_BLOCKS + 1);
        let fitted = FormatPlan::fit(TreeBuilder::new(), options, Slack::None).err();
        for err in [refusal(options), fitted] {
            assert!(
                matches!(
                    err,
                    Some(FormatError::JournalTooLarge {
                        requested: 10_240_001,
                        maximum: 10_240_000,
                    })
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn a_grow_target_out_of_reach_is_refused_and_does_not_size_the_filesystem() {
        let feature = |block_size: u32, resize: bool| {
            let mut o = opts();
            o.feature.block_size = block_size;
            if !resize {
                o.feature.compat =
                    Compat::from_bits(o.feature.compat.bits() & !Compat::RESIZE_INODE.bits());
            }
            o
        };
        let gib = 1024 * MIB;
        for (mut options, target) in [
            (feature(1024, true), 64 * gib),
            (feature(4096, true), 16 * 1024 * gib),
            (feature(4096, false), 64 * gib),
        ] {
            options.grow = GrowReservation::UpTo(target);
            let named = FormatPlan::new(TreeBuilder::new(), 64 * MIB, options)
                .err()
                .expect("a named size is refused");
            let fitted = FormatPlan::fit(TreeBuilder::new(), options, Slack::None)
                .err()
                .expect("and so is a search");
            assert!(
                matches!(&named, FormatError::Geometry(e) if is_out_of_reach(e)),
                "{named}"
            );
            assert_eq!(fitted.to_string(), named.to_string());
        }
    }

    #[test]
    fn contents_that_bring_a_grow_target_within_reach_are_sized_for_themselves() {
        // At a 1024-byte block the resize inode maps 32 GiB of growth, so 33 GiB is in reach
        // from 1 GiB up. Contents of 1.5 GiB take a filesystem longer than that whatever it
        // grows into, and contents of half as much are what the target would lengthen.
        let sparse = |len| {
            let content = FileContent::Range(FileRange::at_path("/big", 0, len));
            TreeBuilder::new().file("/big", content, Metadata::new(0o644, time()))
        };
        let mut options = opts();
        options.feature.block_size = 1024;
        options.grow = GrowReservation::UpTo(33 * 1024 * MIB);
        let plan = FormatPlan::fit(sparse(1536 * MIB), options, Slack::None).expect("fits");
        let size = plan.size_bytes();
        assert!(size > 1536 * MIB && size < 1800 * MIB, "{size}");
        let refused = FormatPlan::fit(sparse(768 * MIB), options, Slack::None)
            .err()
            .expect("the contents do not reach the target");
        assert!(
            matches!(&refused, FormatError::Geometry(e) if is_out_of_reach(e)),
            "{refused}"
        );
    }

    #[test]
    fn a_refusal_every_size_shares_names_its_cause_and_not_the_ceiling() {
        // One inode of 1024 bytes for each 1024-byte block is an inode table as long as its
        // group, whatever the size; and a count that fills the 32-bit field recording it rounds
        // past the field however many groups share it. Neither is a question of size, and the
        // answer is the cause rather than what the largest size tried ran into.
        let mut dense = opts();
        dense.feature = FeatureSet::EXT2;
        dense.feature.block_size = 1024;
        dense.feature.inode_size = 1024;
        dense.inodes = InodeCount::BytesPerInode(1024.try_into().unwrap());
        let err = FormatPlan::fit(TreeBuilder::new(), dense, Slack::None)
            .err()
            .expect("refused");
        assert!(
            matches!(
                err,
                FormatError::Geometry(GeometryError::GroupTooSmall { group: 0, .. })
            ),
            "{err}"
        );

        let mut filled = opts();
        filled.inodes = InodeCount::Count(u32::MAX);
        let probes = classify(
            GeometryError::TooManyInodes {
                blocks: 1 << 20,
                inodes: 1 << 32,
                limit: u64::from(u32::MAX),
            },
            filled.inodes,
        );
        assert!(matches!(probes, Probe::Impossible(_)));
        let err = FormatPlan::fit(TreeBuilder::new(), filled, Slack::None)
            .err()
            .expect("refused");
        assert!(
            matches!(
                err,
                FormatError::Geometry(
                    GeometryError::TooManyInodes { .. } | GeometryError::InodesTooDense { .. }
                )
            ),
            "{err}"
        );
    }

    /// The block size a filesystem records, from the log its superblock carries.
    fn block_size_of(sb: &SuperBlock) -> u64 {
        1024u64 << sb.log_block_size
    }

    /// A tree of `count` files of `bytes` each, under one directory.
    fn tree(count: usize, bytes: usize) -> TreeBuilder {
        let mut builder =
            TreeBuilder::new().directory(b"/data".to_vec(), Metadata::new(0o755, time()));
        for i in 0..count {
            builder = builder.file(
                format!("/data/f{i}").into_bytes(),
                vec![b'x'; bytes],
                Metadata::new(0o644, time()),
            );
        }
        builder
    }

    /// The failure a fit meets, for a test that expects one. `FormatPlan` holds a whole
    /// inode model and so is deliberately not `Debug`, which `expect_err` would want.
    fn fit_err(source: impl Source, options: FormatOptions, slack: Slack) -> FormatError {
        match FormatPlan::fit(source, options, slack) {
            Ok(plan) => panic!("expected a failure, fitted {} bytes", plan.size_bytes()),
            Err(e) => e,
        }
    }

    /// The model one source implies, for a test that reads what the search reads.
    fn model_of(source: impl Source, options: &FormatOptions) -> FsModel {
        let config = ModelConfig::new(options.feature, 12, options.time);
        build_model(source, config).expect("model")
    }

    #[test]
    fn a_fitted_size_formats_and_one_block_less_does_not() {
        // The whole contract of the search, and the only guarantee that matters: what it
        // returns is a size that works, and it is not one block bigger than it had to be.
        for (count, bytes) in [(0, 0), (1, 1), (16, 4096), (64, 100_000)] {
            let plan = FormatPlan::fit(tree(count, bytes), opts(), Slack::None).expect("fit");
            let size = plan.size_bytes();
            format(tree(count, bytes), size, opts())
                .unwrap_or_else(|e| panic!("{count}x{bytes}: the fitted {size} bytes: {e}"));
            let smaller = size - u64::from(opts().feature.block_size);
            assert!(
                format(tree(count, bytes), smaller, opts()).is_err(),
                "{count}x{bytes}: one block below the fitted {size} bytes formatted too"
            );
        }
    }

    /// The model a fit of `source` searches with, its entries numbered as a format numbers them.
    fn fitted_model(source: impl Source, options: &FormatOptions) -> FsModel {
        let first = crate::materialize::first_user_inode(&options.feature);
        build_model(
            source,
            ModelConfig::new(options.feature, first, options.time),
        )
        .expect("model")
    }

    #[test]
    fn a_size_before_a_step_in_the_filesystems_own_structures_is_found() {
        // At 32,768 blocks the journal goes from 1,024 blocks to 4,096, so the size one below
        // leaves 29,653 free and the next 3,071 fewer, which it takes another 3,282 blocks to
        // make up. The request is what the smaller one leaves.
        let mut options = opts();
        options.grow = GrowReservation::None;
        let size = |blocks: u64| blocks * u64::from(options.feature.block_size);
        for (free, blocks) in [(29_653, 32_767), (29_654, 36_050)] {
            let plan = FormatPlan::fit(TreeBuilder::new(), options, Slack::Bytes(size(free)))
                .expect("fit");
            assert_eq!(plan.size_bytes(), size(blocks), "{free} blocks free");
        }
    }

    #[test]
    fn no_smaller_size_fits_over_every_size_there_is() {
        // Held against every size, since a size that fits with one below it that does not says
        // nothing of the sizes below that. The domain holds each kind of step: where a journal
        // becomes possible, where a block group is added, where a row of inode-table blocks is
        // added to every group. The room asked for is a count of blocks and a share.
        const TOP: u64 = 9_500;
        for (profile, grow) in [
            (Profile::Ext2, GrowReservation::Max),
            (Profile::Ext4, GrowReservation::Max),
            (Profile::Ext4, GrowReservation::None),
        ] {
            let mut options = opts().profile(profile);
            options.feature = options.feature.with_block_size(1024);
            options.grow = grow;
            let model = fitted_model(tree(3, 10_000), &options);
            // What every size leaves free, once the tree is placed.
            let free: Vec<Option<u64>> = (0..TOP)
                .map(|blocks| {
                    let mut directories = DirectoryBlocks::default();
                    match probe(&model, &options, Slack::None, blocks, &mut directories) {
                        Probe::Fits(fitted) => Some(fitted.free),
                        _ => None,
                    }
                })
                .collect();
            let bytes = (0..).step_by(61).map(|blocks| Slack::Bytes(blocks * 1024));
            let shares = (0..=Slack::MAX_SHARE).step_by(250).map(Slack::Share);
            let mut steps = 0;
            for slack in bytes.take(140).chain(shares) {
                let held = |blocks: &u64| {
                    free[*blocks as usize]
                        .is_some_and(|free| free >= slack.required_free(*blocks, 1024))
                };
                // Asked of sizes whose least is in the domain with a size that does not fit
                // above it or without one.
                let Some(least) = (0..TOP).find(held) else {
                    continue;
                };
                let fitted = search(&model, &options, slack).expect("a size that fits");
                assert_eq!(
                    fitted.layout.total_blocks, least,
                    "{profile:?}, {grow:?}, {slack:?}"
                );
                steps += usize::from((least..TOP).any(|blocks| !held(&blocks)));
            }
            assert!(
                steps > 2,
                "{profile:?}: {steps} of them have a larger size that does not"
            );
        }
    }

    #[test]
    fn a_directory_packed_once_places_as_one_packed_at_every_size() {
        // Three directories whose blocks are found three ways: one an index covers, one that is
        // packed in order, and a `/lost+found` given room to grow. What a probe finds with the
        // counts of the probes before it is what it finds with none, a size too small included.
        let source = || {
            tree(900, 10).file(
                b"/lost+found/#77".to_vec(),
                vec![b'x'; 10],
                Metadata::new(0o644, time()),
            )
        };
        for profile in [Profile::Ext2, Profile::Ext4] {
            let mut options = opts().profile(profile);
            options.feature = options.feature.with_block_size(1024);
            let model = fitted_model(source(), &options);
            let mut remembered = DirectoryBlocks::default();
            let mut fitted = 0;
            for blocks in [1, 900, 2_000, 4_000, 9_000, 40_000] {
                let mut answer = |directories: &mut DirectoryBlocks| match probe(
                    &model,
                    &options,
                    Slack::None,
                    blocks,
                    directories,
                ) {
                    Probe::Fits(found) => {
                        fitted += 1;
                        Ok(found.free)
                    }
                    Probe::Tight => Err("tight".to_string()),
                    Probe::TooSmall(e) | Probe::Exhausted(e) | Probe::Impossible(e) => {
                        Err(e.to_string())
                    }
                };
                let fresh = answer(&mut DirectoryBlocks::default());
                assert_eq!(
                    answer(&mut remembered),
                    fresh,
                    "{profile:?}, {blocks} blocks"
                );
            }
            assert!(fitted >= 4, "{profile:?}: {fitted}");
        }
    }

    #[test]
    fn a_fitted_image_reads_back_with_its_contents() {
        // A size that formats is not enough: the filesystem it produces has to be the one
        // that was asked for, contents and all.
        let plan = FormatPlan::fit(tree(8, 5000), opts(), Slack::None).expect("fit");
        let size = plan.size_bytes();
        let image = format(tree(8, 5000), size, opts()).expect("format at the fitted size");
        let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open");
        let (_, inode) = reader
            .lookup(b"/data/f7")
            .expect("the last file is present");
        assert_eq!(inode.size, 5000);
        assert_eq!(reader.read_data(&inode).expect("read").len(), 5000);
    }

    #[test]
    fn slack_is_free_space_the_finished_filesystem_has() {
        // Slack is measured on the image, not inside the search: what it asks for is what
        // the superblock reports free once every block is placed. And it is a floor the
        // search does not overshoot — one block less does not leave that much.
        let source = || tree(32, 20_000);
        for slack in [Slack::Bytes(8 * MIB), Slack::Share(2500)] {
            let plan = FormatPlan::fit(source(), opts(), slack).expect("fit");
            let size = plan.size_bytes();
            let image = format(source(), size, opts()).expect("format");
            let reader = Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open");
            let sb = reader.superblock();
            let want = match slack {
                Slack::Bytes(bytes) => bytes.div_ceil(block_size_of(sb)),
                Slack::Share(h) => Slack::share_of(sb.blocks_count, h),
                Slack::None => 0,
            };
            assert!(
                sb.free_blocks_count >= want,
                "{slack:?}: {} free of {} blocks, wanted {want}",
                sb.free_blocks_count,
                sb.blocks_count
            );

            // One block less either fails outright or leaves less room than was asked for.
            let smaller = size - u64::from(opts().feature.block_size);
            let short = match format(source(), smaller, opts()) {
                Err(_) => true,
                Ok(image) => {
                    let reader =
                        Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open");
                    let sb = reader.superblock();
                    let want = match slack {
                        Slack::Bytes(bytes) => bytes.div_ceil(block_size_of(sb)),
                        Slack::Share(h) => Slack::share_of(sb.blocks_count, h),
                        Slack::None => 0,
                    };
                    sb.free_blocks_count < want
                }
            };
            assert!(short, "{slack:?}: one block below the fit satisfied it too");
        }
    }

    #[test]
    fn no_slack_leaves_a_filesystem_with_almost_nothing_in_it() {
        // The floor is a floor: a fitted filesystem has room for very little more, which is
        // what makes the slack knob worth having.
        //
        // Without a journal, because on ext4 the floor is usually the journal rather than
        // the source — a log is a thousand blocks whatever goes in the filesystem, so a
        // small ext4 image is mostly journal and looks half empty however tightly it was
        // fitted. What is left once the log is gone is the contents and the filesystem's
        // own tables, which is what "fitted" should mean.
        let options = opts().profile(Profile::Ext2);
        let source = || tree(24, 30_000);
        let plan = FormatPlan::fit(source(), options, Slack::None).expect("fit");
        let image = format(source(), plan.size_bytes(), options).expect("format");
        let reader = Reader::open(std::io::Cursor::new(image.as_bytes())).expect("open");
        let sb = reader.superblock();
        assert!(
            sb.free_blocks_count * 10 < sb.blocks_count,
            "{} of {} blocks free is not a fitted filesystem",
            sb.free_blocks_count,
            sb.blocks_count
        );
    }

    #[test]
    fn a_bigger_source_fits_a_bigger_filesystem() {
        let small = FormatPlan::fit(tree(4, 4096), opts(), Slack::None).expect("fit");
        let large = FormatPlan::fit(tree(4, 4 * MIB as usize), opts(), Slack::None).expect("fit");
        assert!(
            large.size_bytes() > small.size_bytes(),
            "{} is not larger than {}",
            large.size_bytes(),
            small.size_bytes()
        );
    }

    #[test]
    fn every_family_fits() {
        // The block-mapped families place their data through the classic map rather than an
        // extent tree, and ext2 has no journal to size, so each one sizes differently.
        for profile in [Profile::Ext2, Profile::Ext3, Profile::Ext4] {
            let options = opts().profile(profile);
            let plan = FormatPlan::fit(tree(12, 9000), options, Slack::None)
                .unwrap_or_else(|e| panic!("{profile:?}: {e}"));
            let size = plan.size_bytes();
            format(tree(12, 9000), size, options)
                .unwrap_or_else(|e| panic!("{profile:?} at {size}: {e}"));
            assert!(
                format(
                    tree(12, 9000),
                    size - u64::from(options.feature.block_size),
                    options
                )
                .is_err(),
                "{profile:?}: one block less formatted too"
            );
        }
    }

    #[test]
    fn a_thousand_byte_block_fits_too() {
        // The 1024-byte block moves the first data block to one, which the free-block
        // accounting the search reads is indexed from.
        let feature = FeatureSet {
            block_size: 1024,
            ..FeatureSet::EXT2
        };
        let mut options = opts();
        options.feature = feature;
        let plan = FormatPlan::fit(tree(6, 3000), options, Slack::None).expect("fit");
        let size = plan.size_bytes();
        assert_eq!(size % 1024, 0);
        format(tree(6, 3000), size, options).expect("format at the fitted size");
    }

    #[test]
    fn the_fitted_plan_is_the_plan_that_writes() {
        // `fit` keeps the model it built, so writing costs no second walk of the source and
        // the geometry written is the geometry the search settled on.
        let plan = FormatPlan::fit(tree(5, 8000), opts(), Slack::None).expect("fit");
        let blocks = plan.layout().total_blocks;
        let size = plan.size_bytes();
        let mut out = std::io::Cursor::new(vec![0u8; size as usize]);
        plan.write_to(&mut out).expect("write");
        let written =
            Reader::open(std::io::Cursor::new(out.into_inner())).expect("the written image opens");
        assert_eq!(written.superblock().blocks_count, blocks);
    }

    #[test]
    fn a_grow_target_bounds_the_search() {
        // `UpTo` names a target the filesystem must be able to grow into, so the planner
        // refuses a filesystem larger than it. The search must stop there rather than climb
        // past it, and say what it ran out of.
        let mut options = opts();
        options.grow = GrowReservation::UpTo(8 * MIB);
        // A 64 MiB source cannot fit under an 8 MiB grow target.
        let err = fit_err(tree(64, 1024 * 1024), options, Slack::None);
        // The failure the ceiling met, not a bare statement that nothing worked.
        assert!(
            matches!(
                err,
                FormatError::Alloc(_) | FormatError::JournalDoesNotFit { .. }
            ),
            "{err}"
        );
    }

    #[test]
    fn a_share_past_the_limit_is_refused_before_any_search() {
        let err = fit_err(
            TreeBuilder::new(),
            opts(),
            Slack::Share(Slack::MAX_SHARE + 1),
        );
        assert!(
            matches!(err, FormatError::SlackShareTooLarge { limit, .. } if limit == Slack::MAX_SHARE),
            "{err}"
        );
    }

    #[test]
    fn slack_no_filesystem_could_leave_is_answered_before_any_probing() {
        // A byte count past the largest filesystem the format describes cannot be satisfied
        // at any size, and finding that out by climbing would mean planning and placing
        // filesystems of exabytes — which costs what formatting them costs. It is answered
        // from the ceiling alone instead.
        let err = fit_err(TreeBuilder::new(), opts(), Slack::Bytes(u64::MAX));
        assert!(matches!(err, FormatError::DoesNotFit { .. }), "{err}");
    }

    #[test]
    fn slack_no_filesystem_can_leave_says_so() {
        // A share the largest size the search may try cannot satisfy is not a failure of
        // anything — that size planned and placed perfectly well — so it is the one case
        // that needs an answer of its own rather than the failure some smaller size met.
        let mut options = opts().profile(Profile::Ext2);
        // The grow target is what bounds the search, so it is also what makes this finish
        // rather than climb toward the format's own ceiling.
        options.grow = GrowReservation::UpTo(8 * MIB);
        // A megabyte of files cannot be a tenth of an 8 MiB filesystem.
        let err = fit_err(
            tree(1, MIB as usize),
            options,
            Slack::Share(Slack::MAX_SHARE),
        );
        assert!(matches!(err, FormatError::DoesNotFit { .. }), "{err}");
    }

    #[test]
    fn a_fixed_inode_count_too_small_for_the_tree_fails_at_once() {
        // A count the caller fixed is the same count at every size. A larger filesystem
        // rounds each group's share up a little, so a climb would eventually find a size
        // whose groups hold the tree: twenty-five gibibytes for three thousand names. The
        // tree does not fit the count, which is the answer.
        let mut options = opts();
        options.inodes = InodeCount::Count(16);
        let err = fit_err(tree(100, 1), options, Slack::None);
        assert!(matches!(err, FormatError::TooManyInodes { .. }), "{err}");
    }

    #[test]
    fn a_feature_set_that_cannot_be_realized_fails_at_once() {
        // Not by climbing to the ceiling and reporting the last size's copy of the same
        // complaint: the feature set is wrong at every size, so it is answered once.
        let mut options = opts();
        options.feature = FeatureSet {
            block_size: 3000,
            ..FeatureSet::DEFAULT
        };
        // A 3000-byte block is not a block size at any filesystem size.
        let err = fit_err(TreeBuilder::new(), options, Slack::None);
        assert!(matches!(err, FormatError::Geometry(_)), "{err}");
    }

    #[test]
    fn a_refusal_that_points_upward_ends_the_climb_rather_than_stepping_over_the_answer() {
        // A geometry error naming a count the size outgrew — the group count, the inode
        // count, the descriptor run — is a verdict of *too large*. Read as too small it
        // would double past every size that works and report the ceiling's failure, so the
        // direction is what the classification has to get right.
        for e in [
            GeometryError::TooManyGroups {
                blocks: 0,
                groups: 0,
                limit: 0,
            },
            GeometryError::TooManyInodes {
                blocks: 0,
                inodes: 0,
                limit: 0,
            },
            GeometryError::DescriptorsExceedGroup {
                blocks: 0,
                groups: 0,
                overhead: 0,
                blocks_per_group: 0,
            },
        ] {
            assert!(
                matches!(classify(e, InodeCount::Auto), Probe::Exhausted(_)),
                "{e:?} points upward"
            );
        }
        assert!(matches!(
            classify(
                GeometryError::TooSmall {
                    blocks: 0,
                    overhead: 0,
                    reserved_gdt_blocks: 0,
                },
                InodeCount::Auto
            ),
            Probe::TooSmall(_)
        ));
    }

    #[test]
    fn a_feature_set_that_cannot_be_realized_is_answered_by_the_first_probe() {
        // It is wrong at every size, so the search must not climb through twenty copies of
        // the same complaint to find that out.
        let err = classify(
            GeometryError::Feature(crate::feature::FeatureError::FiletypeRequired),
            InodeCount::Auto,
        );
        assert!(matches!(err, Probe::Impossible(_)));
    }

    #[test]
    fn the_content_floor_counts_what_the_contents_occupy() {
        // The hint is only a starting point, but a wrong one costs probes: a file of two
        // blocks and a byte is three blocks, and an inode holding its content inline is
        // none of them.
        let source = TreeBuilder::new()
            .file(
                b"/big".to_vec(),
                vec![b'x'; 8193],
                Metadata::new(0o644, time()),
            )
            .symlink(
                b"/short".to_vec(),
                b"/big".to_vec(),
                Metadata::new(0o777, time()),
            )
            .char_device(b"/dev".to_vec(), 1, 3, Metadata::new(0o600, time()));
        // The root and /lost+found are a block each, and the file is three.
        assert_eq!(content_floor(&model_of(source, &opts()), 4096), 5);
    }
}
