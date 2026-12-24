//! The btrfs writer over arbitrary trees and geometries: what is written reads back whole, a
//! second format of the same tree is the same bytes, and the pinned `btrfs check` finds nothing wrong.
//!
//! The tree and the comparison are [`arbitrary`]'s. What is here is what this family holds of a
//! tree, and the geometries it is drawn at.

#![cfg(feature = "btrfs")]

mod arbitrary;
mod util;

use proptest::prelude::*;

use arbitrary::{Case as _, Envelope, NameUnit, Realized, Sparse, Tree, XATTR_NAME_LEN};
use ferrosys::btrfs::ondisk::{ChecksumType, CompatRoFlags, IncompatFlags};
use ferrosys::btrfs::{
    DEFAULT_COMPAT_RO, DEFAULT_INCOMPAT, FormatError, FormatOptions, FormatPlan, GeometryError,
    NodeSize, PlanRequest, Profile, Reader, SectorSize, SubvolumeRequest, minimum_volume_bytes,
};
use ferrosys::{Metadata, Timestamp};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The seconds an entry's times are drawn from. A btrfs time is a signed 64-bit count, so these
/// reach past every calendar without reaching the end of it.
const SECONDS: (i64, i64) = (-(1 << 40), 1 << 40);

/// What a leaf has for one item's bytes past its own header and the item's.
const fn leaf_room(node: u32) -> usize {
    node as usize - 101 - 25
}

#[derive(Clone, Debug)]
struct Case {
    sector: u32,
    node: u32,
    metadata: Profile,
    data: Profile,
    checksum: ChecksumType,
    /// The feature words cleared from the defaults.
    cleared: (IncompatFlags, CompatRoFlags),
    /// Bytes past the fewest these profiles take.
    over: u64,
    tree: Tree,
}

/// What comes back of an entry's metadata: all of it, with the modification time for the birth
/// time a source does not state.
fn kept(stated: &Metadata, _directory: bool) -> Metadata {
    let born = stated.btime.unwrap_or(stated.mtime);
    stated.with_birth_time(born)
}

impl arbitrary::Case for Case {
    fn envelope(&self) -> Envelope {
        // An attribute is a directory item: thirty bytes, the name and the value.
        let widest = leaf_room(self.node) - 30 - XATTR_NAME_LEN;
        Envelope {
            unit: self.sector,
            longest_file: arbitrary::LONGEST_FILE,
            // One profile's fewest bytes hold little, and a hundred mebibytes more hold two
            // copies of this and the checksums of both.
            largest: if self.over > 128 * MIB { 40 * MIB } else { 0 },
            name_unit: NameUnit::Byte,
            seconds: SECONDS,
            first_birth: SECONDS.0,
            posix: true,
            // A target is held inline in an extent item of twenty-one bytes, is shorter than a
            // sector, and is at most a path less its NUL.
            longest_target: (leaf_room(self.node) - 21)
                .min(self.sector as usize - 1)
                .min(4095),
            xattr_edges: vec![0, 255, 256, widest / 2, widest - 1, widest],
            subvolumes: true,
            kept,
        }
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn format(&self, want: &Realized, image: &mut Sparse) -> Result<bool, String> {
        let plan = PlanRequest::new(0)
            .sector_size(SectorSize::Bytes(self.sector))
            .node_size(NodeSize::Bytes(self.node))
            .metadata_profile(self.metadata)
            .data_profile(self.data)
            .checksum(self.checksum);
        let mut options = FormatOptions::new([0x5A; 16], Timestamp::from_secs(1_700_000_000))
            .device_uuid([0x5B; 16])
            .chunk_tree_uuid([0x5C; 16])
            .subvolume_uuid([0x5D; 16])
            .plan(plan)
            .features(
                DEFAULT_INCOMPAT.without(self.cleared.0),
                DEFAULT_COMPAT_RO.without(self.cleared.1),
            );
        for (n, path) in want.subvolumes.iter().enumerate() {
            let mut uuid = [0x5E; 16];
            uuid[0] = n as u8;
            options = options.subvolume(SubvolumeRequest::new(path.clone(), uuid));
        }
        let bytes = minimum_volume_bytes(self.metadata, self.data) + self.over;
        match FormatPlan::new(want.source.clone(), bytes, options) {
            Ok(plan) => plan
                .write_to(image)
                .map(|_| true)
                .map_err(|e| e.to_string()),
            Err(
                FormatError::Geometry(GeometryError::ContentTooLarge { .. })
                | FormatError::LinksNeedExtref { .. },
            ) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    fn read_back(&self, image: Sparse, want: &Realized) -> Result<(), TestCaseError> {
        let mut reader = Reader::open(image).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let report = reader.scan_with_data();
        prop_assert!(report.is_clean(), "the scan found {:?}", report.anomalies());
        arbitrary::compare(&mut reader, want)
    }
}

fn case() -> impl Strategy<Value = Case> {
    let units = (12u32..=16)
        .prop_flat_map(|sector| (Just(1u32 << sector), (sector..=16).prop_map(|n| 1u32 << n)));
    let profile = || prop::sample::select(vec![Profile::Single, Profile::Dup]);
    let checksum = prop::sample::select(vec![
        ChecksumType::Crc32c,
        ChecksumType::Xxhash64,
        ChecksumType::Sha256,
        ChecksumType::Blake2b,
    ]);
    // A block-group tree rests on the free-space tree and on `no-holes`, so clearing either
    // clears it too.
    let groups = CompatRoFlags::BLOCK_GROUP_TREE;
    let space = CompatRoFlags::FREE_SPACE_TREE;
    let none = (IncompatFlags::NONE, CompatRoFlags::NONE);
    let cleared = prop::sample::select(vec![
        none,
        none,
        (IncompatFlags::NONE, groups),
        (IncompatFlags::NONE, groups | space),
        (IncompatFlags::NO_HOLES, groups),
        (IncompatFlags::NO_HOLES, groups | space),
        (IncompatFlags::EXTENDED_IREF, CompatRoFlags::NONE),
    ]);
    // The fewest bytes there can be, and sizes past each superblock copy: at 64 MiB, which every
    // volume holding two copies of its metadata passes, and at 256 GiB.
    let over = prop_oneof![
        2 => Just(0u64),
        1 => prop::sample::select(vec![1u64, 4096, 65_536, 16 * MIB]),
        4 => (16 * MIB)..(2 * GIB),
        1 => prop::sample::select(vec![50 * GIB, 256 * GIB, 300 * GIB + 12_345]),
    ];
    (
        (units, profile(), profile(), checksum),
        cleared,
        over,
        arbitrary::tree(true),
    )
        .prop_map(
            |(((sector, node), metadata, data, checksum), cleared, over, tree)| Case {
                sector,
                node,
                metadata,
                data,
                checksum,
                cleared,
                over,
                tree,
            },
        )
}

proptest! {
    #![proptest_config(arbitrary::config(128, "tests/property_btrfs.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_btrfs_reads_back_exactly_as_it_was_written(case in case()) {
        case.reads_back()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(24, "tests/property_btrfs.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_btrfs_is_the_same_bytes_twice(case in case()) {
        case.formats_alike_twice()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(64, "tests/property_btrfs.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_btrfs_is_one_the_pinned_checker_accepts(case in case()) {
        if !util::available("btrfs") {
            return Ok(());
        }
        case.checks_clean(|path| {
            util::btrfs_check_clean(path, &["--check-data-csum"])
        })?;
    }
}

#[test]
fn the_btrfs_generator_mostly_produces_volumes_that_build() {
    arbitrary::mostly_builds(case());
}
