//! The exFAT writer over arbitrary trees and geometries: what is written reads back whole, a
//! second format of the same tree is the same bytes, and the pinned `fsck.exfat` finds nothing wrong.
//!
//! The tree and the comparison are [`arbitrary`]'s. What is here is what this family holds of a
//! tree, and the geometries it is drawn at.

#![cfg(feature = "exfat")]

mod arbitrary;
mod util;

use proptest::prelude::*;

use arbitrary::{Case as _, Envelope, NameUnit, Realized, Sparse, Tree};
use ferrosys::exfat::{
    BoundaryAlign, ClusterSize, FormatError, FormatOptions, FormatPlan, GeometryError, ModelError,
    PlanRequest, Reader, VolumeLabel,
};
use ferrosys::{Metadata, Timestamp, TreeBuilder};

/// 1980-01-01, the first second an exFAT timestamp reaches, and the last of 2107.
const SECONDS: (i64, i64) = (315_532_800, 4_354_819_199);

#[derive(Clone, Debug)]
struct Case {
    sector: u32,
    cluster: u32,
    /// The clusters the volume is sized for.
    clusters: u32,
    align: Option<u32>,
    labelled: bool,
    tree: Tree,
}

/// What comes back of an entry's metadata: a modification and a birth time to ten milliseconds,
/// the one standing for the other where the source states none, and an access time to two
/// seconds.
fn kept(stated: &Metadata, _directory: bool) -> Metadata {
    let hundredths = |mut time: Timestamp| {
        time.nanos -= time.nanos % 10_000_000;
        time
    };
    let modified = hundredths(stated.mtime);
    let accessed = Timestamp::from_secs(stated.atime.secs - stated.atime.secs % 2);
    Metadata::new(stated.mode, modified)
        .with_times(accessed, modified, modified)
        .with_birth_time(hundredths(stated.btime.unwrap_or(stated.mtime)))
}

impl Case {
    fn options(&self) -> FormatOptions {
        let mut plan = PlanRequest::new(0)
            .bytes_per_sector(self.sector)
            .cluster_size(ClusterSize::Bytes(self.cluster));
        if let Some(align) = self.align {
            plan = plan.boundary_align(BoundaryAlign::Bytes(align));
        }
        let options = FormatOptions::new(0x1A2B_3C4D).plan(plan);
        if self.labelled {
            options.label(VolumeLabel::new("arbitrary").expect("a label"))
        } else {
            options
        }
    }

    /// The volume that comes to [`clusters`](Self::clusters), found by asking the planner what
    /// a size comes to and moving it by the difference.
    fn volume_bytes(&self) -> u64 {
        let cluster = u64::from(self.cluster);
        // Room for the regions before the clusters, each begun at a multiple of the alignment.
        let align = u64::from(self.align.unwrap_or(1 << 20));
        let mut bytes = (u64::from(self.clusters) + 8) * cluster + 4 * align;
        for _ in 0..4 {
            let Ok(plan) = FormatPlan::new(TreeBuilder::new(), bytes, self.options()) else {
                break;
            };
            let short = i64::from(self.clusters) - i64::from(plan.layout().cluster_count);
            bytes = bytes.saturating_add_signed(short * cluster.cast_signed());
        }
        bytes
    }
}

impl arbitrary::Case for Case {
    fn envelope(&self) -> Envelope {
        Envelope {
            unit: self.cluster,
            // A share of the volume, so that most trees fit the volume drawn for them.
            longest_file: (u64::from(self.cluster) * u64::from(self.clusters) / 64)
                .min(arbitrary::LONGEST_FILE),
            largest: (u64::from(self.cluster) * u64::from(self.clusters) * 7 / 8).min(40 << 20),
            name_unit: NameUnit::Utf16,
            seconds: SECONDS,
            first_birth: SECONDS.0,
            posix: false,
            longest_target: 0,
            xattr_edges: Vec::new(),
            subvolumes: false,
            kept,
        }
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn format(&self, want: &Realized, image: &mut Sparse) -> Result<bool, String> {
        let plan = FormatPlan::new(want.source.clone(), self.volume_bytes(), self.options());
        match plan {
            Ok(plan) => plan
                .write_to(image)
                .map(|_| true)
                .map_err(|e| e.to_string()),
            Err(
                FormatError::Model(ModelError::VolumeFull { .. })
                | FormatError::Geometry(
                    GeometryError::VolumeTooSmall { .. } | GeometryError::HeapTooSmall { .. },
                ),
            ) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    fn read_back(&self, image: Sparse, want: &Realized) -> Result<(), TestCaseError> {
        let mut reader = Reader::open(image).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let report = reader.scan();
        prop_assert!(report.is_clean(), "the scan found {:?}", report.anomalies());
        arbitrary::compare(&mut reader, want)
    }
}

fn case() -> impl Strategy<Value = Case> {
    let sizes = (9u32..=12).prop_flat_map(|sector| {
        let common = sector..=17;
        let any = sector..=25;
        (
            Just(1u32 << sector),
            prop_oneof![6 => common, 1 => any].prop_map(|shift| 1u32 << shift),
        )
    });
    let geometry = sizes.prop_flat_map(|(sector, cluster)| {
        // Clusters in the allocation bitmap's own clusters: a bit apiece, so one cluster of
        // bitmap covers eight times its bytes. At one more the bitmap takes another. Held to
        // a million, which a bitmap of larger clusters never fills one with.
        let full = 8 * cluster;
        let edges: Vec<u32> = [full - 1, full, full + 1, 2 * full, 2 * full + 1]
            .into_iter()
            .filter(|&clusters| clusters <= 1 << 20)
            .collect();
        let between = 2000u32..40_000;
        let clusters = if edges.is_empty() {
            between.boxed()
        } else {
            prop_oneof![prop::sample::select(edges), between].boxed()
        };
        (Just(sector), Just(cluster), clusters)
    });
    (
        geometry,
        prop::option::weighted(0.4, prop::sample::select(vec![4096u32, 65_536, 4 << 20])),
        any::<bool>(),
        arbitrary::tree(false),
    )
        .prop_map(
            |((sector, cluster, clusters), align, labelled, tree)| Case {
                sector,
                cluster,
                clusters,
                align,
                labelled,
                tree,
            },
        )
}

proptest! {
    #![proptest_config(arbitrary::config(128, "tests/property_exfat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_exfat_reads_back_exactly_as_it_was_written(case in case()) {
        case.reads_back()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(24, "tests/property_exfat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_exfat_is_the_same_bytes_twice(case in case()) {
        case.formats_alike_twice()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(64, "tests/property_exfat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_exfat_is_one_the_pinned_checker_accepts(case in case()) {
        if !util::available("fsck.exfat") {
            return Ok(());
        }
        case.checks_clean(util::fsck_exfat_clean)?;
    }
}

#[test]
fn the_exfat_generator_mostly_produces_volumes_that_build() {
    arbitrary::mostly_builds(case());
}
