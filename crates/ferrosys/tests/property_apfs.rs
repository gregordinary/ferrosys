//! The APFS writer over arbitrary trees and geometries: what is written reads back whole and
//! scans clean, the container and the volume both, and a second format of the same tree is the
//! same bytes.
//!
//! The tree and the comparison are [`arbitrary`]'s. What is here is what this family holds of a
//! tree, and the geometries it is drawn at. The family's own checker is macOS's.

#![cfg(feature = "apfs")]

mod arbitrary;

use proptest::prelude::*;

use arbitrary::{Case as _, Envelope, NameUnit, Realized, Sparse, Tree};
use ferrosys::apfs::{
    BlockSize, Container, FormatError, FormatOptions, FormatPlan, GeometryError,
    MAX_EMBEDDED_XATTR, MAX_SYMLINK_TARGET, MIN_BLOCK_COUNT, NameKind, Reader, ReleaseProfile,
    VolumeName, VolumeRequest,
};
use ferrosys::{Metadata, Timestamp};

/// The whole seconds every instant of which a signed count of nanoseconds holds.
const SECONDS: (i64, i64) = (-9_223_372_035, 9_223_372_035);

/// The instant of the format.
const FORMATTED: i64 = 1_700_000_000;

#[derive(Clone, Debug)]
struct Case {
    block: BlockSize,
    blocks: u64,
    /// Bytes past the last whole block.
    over: u64,
    names: NameKind,
    profile: ReleaseProfile,
    tree: Tree,
}

/// What comes back of an entry's metadata: all of it. Where the source states no birth time, the
/// modification time stands for it if it lies between 1970 and the format, and the instant of
/// the format otherwise.
fn kept(stated: &Metadata, _directory: bool) -> Metadata {
    let formatted = Timestamp::from_secs(FORMATTED);
    let modified = (stated.mtime.secs, stated.mtime.nanos);
    let born = stated.btime.unwrap_or(
        if modified >= (0, 0) && modified <= (formatted.secs, formatted.nanos) {
            stated.mtime
        } else {
            formatted
        },
    );
    stated.with_birth_time(born)
}

impl arbitrary::Case for Case {
    fn envelope(&self) -> Envelope {
        Envelope {
            unit: self.block.bytes(),
            // A share of the container, so that most trees fit the one drawn for them.
            longest_file: (self.blocks * u64::from(self.block.bytes()) / 64)
                .min(arbitrary::LONGEST_FILE),
            largest: (self.blocks * u64::from(self.block.bytes()) * 7 / 8).min(40 << 20),
            name_unit: NameUnit::Utf16,
            seconds: SECONDS,
            first_birth: 0,
            posix: true,
            longest_target: MAX_SYMLINK_TARGET,
            // Either side of what is held in the attribute's own record, and lengths that take
            // a stream of one block and of several.
            xattr_edges: vec![
                0,
                MAX_EMBEDDED_XATTR - 1,
                MAX_EMBEDDED_XATTR,
                MAX_EMBEDDED_XATTR + 1,
                4096,
                4097,
                70_000,
            ],
            subvolumes: false,
            kept,
        }
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn format(&self, want: &Realized, image: &mut Sparse) -> Result<bool, String> {
        let name = VolumeName::new("arbitrary").expect("a volume name");
        let mut volume = VolumeRequest::new(name, [0x5B; 16]);
        volume.names = self.names;
        let options = FormatOptions::new([0x5A; 16], Timestamp::from_secs(FORMATTED), volume)
            .block_size(self.block)
            .profile(self.profile);
        let bytes = self.blocks * u64::from(self.block.bytes()) + self.over;
        match FormatPlan::new(want.source.clone(), bytes, options) {
            Ok(plan) => plan
                .write_to(image)
                .map(|()| true)
                .map_err(|e| e.to_string()),
            Err(FormatError::Geometry(GeometryError::ContainerFull { .. })) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    fn read_back(&self, mut image: Sparse, want: &Realized) -> Result<(), TestCaseError> {
        let failed = |e: ferrosys::apfs::ReadError| TestCaseError::fail(e.to_string());
        let report = Container::open(&mut image).map_err(failed)?.scan();
        prop_assert!(
            report.is_clean(),
            "the container's scan found {:?}",
            report.anomalies()
        );
        let mut reader = Reader::open(image).map_err(failed)?;
        let report = reader.scan();
        prop_assert!(report.is_clean(), "the scan found {:?}", report.anomalies());
        arbitrary::compare(&mut reader, want)
    }
}

fn case() -> impl Strategy<Value = Case> {
    let geometry = prop::sample::select(BlockSize::ALL.to_vec()).prop_flat_map(|block| {
        // A chunk is the blocks one bitmap block has a bit for.
        let chunk = 8 * u64::from(block.bytes());
        let edges = vec![
            MIN_BLOCK_COUNT,
            chunk - 1,
            chunk,
            chunk + 1,
            2 * chunk,
            2 * chunk + 1,
        ];
        // The last block count whose object maps follow the pool, and the first that has them far
        // into the container.
        let far = vec![1_572_863u64, 1_572_864];
        let blocks = prop_oneof![
            4 => prop::sample::select(edges),
            8 => (4 * MIN_BLOCK_COUNT)..(3 * chunk),
            1 => prop::sample::select(far),
        ];
        (Just(block), blocks, 0..u64::from(block.bytes()))
    });
    (
        geometry,
        prop::sample::select(NameKind::NAMES.to_vec()),
        prop::sample::select(ReleaseProfile::NAMES.to_vec()),
        arbitrary::tree(true),
    )
        .prop_map(|((block, blocks, over), names, profile, tree)| Case {
            block,
            blocks,
            over,
            names,
            profile,
            tree,
        })
}

proptest! {
    #![proptest_config(arbitrary::config(128, "tests/property_apfs.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_apfs_reads_back_exactly_as_it_was_written(case in case()) {
        case.reads_back()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(24, "tests/property_apfs.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_apfs_is_the_same_bytes_twice(case in case()) {
        case.formats_alike_twice()?;
    }
}

#[test]
fn the_apfs_generator_mostly_produces_volumes_that_build() {
    arbitrary::mostly_builds(case());
}
