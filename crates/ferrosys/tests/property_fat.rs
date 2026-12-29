//! The FAT writer over arbitrary trees and geometries: what is written reads back whole, a
//! second format of the same tree is the same bytes, and the pinned `fsck.fat` finds nothing wrong.
//!
//! The tree and the comparison are [`arbitrary`]'s. What is here is what this family holds of a
//! tree, and the geometries it is drawn at.

#![cfg(feature = "fat")]

mod arbitrary;
mod util;

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

use arbitrary::{Case as _, Envelope, NameUnit, Realized, Sparse, Tree};
use ferrosys::fat::{
    ClusterSize, FatType, FatTypeRequest, FormatError, FormatOptions, FormatPlan, GeometryError,
    ModelError, PlanRequest, Reader, RootEntries, VolumeLabel,
};
use ferrosys::{Metadata, Slack, Timestamp, TreeBuilder};

/// 1980-01-01, the first second a FAT date and time reach, and the last of 2107.
const SECONDS: (i64, i64) = (315_532_800, 4_354_819_199);

/// Seconds in the day an access date records.
const DAY: i64 = 86_400;

#[derive(Clone, Debug)]
struct Case {
    sector: u32,
    sectors_per_cluster: u32,
    fat_type: FatTypeRequest,
    /// The clusters the volume is sized for.
    clusters: u32,
    /// Sectors past the last whole cluster.
    over: u32,
    fats: u32,
    root_entries: Option<u32>,
    labelled: bool,
    tree: Tree,
}

/// What comes back of an entry's metadata: a modification time to two seconds, an access date,
/// and a creation time to ten milliseconds, which is the modification time where the source
/// states no birth time.
fn kept(stated: &Metadata, _directory: bool) -> Metadata {
    let hundredths = |mut time: Timestamp| {
        time.nanos -= time.nanos % 10_000_000;
        time
    };
    let modified = Timestamp::from_secs(stated.mtime.secs - stated.mtime.secs % 2);
    let accessed = Timestamp::from_secs(stated.atime.secs - stated.atime.secs % DAY);
    Metadata::new(stated.mode, modified)
        .with_times(accessed, modified, modified)
        .with_birth_time(hundredths(stated.btime.unwrap_or(stated.mtime)))
}

impl Case {
    fn options(&self) -> FormatOptions {
        let mut plan = PlanRequest::new(0)
            .bytes_per_sector(self.sector)
            .cluster_size(ClusterSize::Sectors(self.sectors_per_cluster))
            .fat_type(self.fat_type)
            .fats(self.fats);
        if let Some(entries) = self.root_entries {
            plan = plan.root_entries(RootEntries::Count(entries));
        }
        let options =
            FormatOptions::new(0x1A2B_3C4D, Timestamp::from_secs(1_700_000_000)).plan(plan);
        if self.labelled {
            options.label(VolumeLabel::new("ARBITRARY").expect("a label"))
        } else {
            options
        }
    }

    /// The clusters a volume of `bytes` comes to, which a refusal over their number states too.
    fn clusters_at(&self, bytes: u64) -> Option<u32> {
        match FormatPlan::new(TreeBuilder::new(), bytes, self.options()) {
            Ok(plan) => Some(plan.layout().clusters),
            Err(FormatError::Geometry(
                GeometryError::ClustersAboveMaximum { clusters, .. }
                | GeometryError::ClustersBelowMinimum { clusters, .. }
                | GeometryError::AmbiguousClusterCount { clusters, .. },
            )) => Some(clusters),
            Err(_) => None,
        }
    }

    /// The volume that comes to [`clusters`](Self::clusters), found by asking the planner what
    /// a size comes to and moving it by the difference. The sectors past the last whole cluster
    /// are left out where they would make one more.
    fn volume_bytes(&self) -> u64 {
        let sector = u64::from(self.sector);
        let cluster = sector * u64::from(self.sectors_per_cluster);
        let mut bytes = (u64::from(self.clusters) + 64) * cluster + 600 * sector;
        for _ in 0..4 {
            let Some(clusters) = self.clusters_at(bytes) else {
                break;
            };
            let short = i64::from(self.clusters) - i64::from(clusters);
            bytes = bytes.saturating_add_signed(short * cluster.cast_signed());
        }
        let over = bytes + u64::from(self.over % self.sectors_per_cluster) * sector;
        if self.clusters_at(over) == Some(self.clusters) {
            over
        } else {
            bytes
        }
    }
}

impl arbitrary::Case for Case {
    fn envelope(&self) -> Envelope {
        let unit = self.sector * self.sectors_per_cluster;
        Envelope {
            unit,
            // A share of the volume, so that most trees fit the volume drawn for them.
            longest_file: (u64::from(unit) * u64::from(self.clusters) / 64)
                .min(arbitrary::LONGEST_FILE),
            largest: (u64::from(unit) * u64::from(self.clusters) * 7 / 8).min(40 << 20),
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
            Err(FormatError::Model(
                ModelError::VolumeFull { .. } | ModelError::RootDirectoryFull { .. },
            )) => Ok(false),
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

fn any_case() -> impl Strategy<Value = Case> {
    // Each type at the ends of its cluster counts and between them, and FAT32 below its fewest,
    // which is asked for by name.
    let exactly = |fat_type, counts: Vec<u32>, between: std::ops::Range<u32>| {
        prop_oneof![prop::sample::select(counts), between]
            .prop_map(move |clusters| (FatTypeRequest::Exactly(fat_type), clusters))
            .boxed()
    };
    let size = prop_oneof![
        exactly(FatType::Fat12, vec![4083, 4084], 400..4084),
        exactly(FatType::Fat16, vec![4087, 4088, 65523, 65524], 4087..65524),
        exactly(FatType::Fat32, vec![65525, 65526], 65525..140_000),
        (1000u32..65525).prop_map(|clusters| (FatTypeRequest::UndersizedFat32, clusters)),
    ];
    // A cluster of at most 32 KiB, which is what every driver takes.
    let units = (9u32..=12)
        .prop_flat_map(|sector| (Just(1 << sector), (0..=15 - sector).prop_map(|n| 1u32 << n)));
    (
        (units, size, any::<u32>()),
        prop::sample::select(vec![1u32, 2]),
        prop::option::weighted(0.3, prop::sample::select(vec![224u32, 512, 1024])),
        any::<bool>(),
        arbitrary::tree(false),
    )
        .prop_map(
            |(
                ((sector, sectors_per_cluster), (fat_type, clusters), over),
                fats,
                root_entries,
                labelled,
                tree,
            )| Case {
                sector,
                sectors_per_cluster,
                fat_type,
                clusters,
                over,
                fats,
                // FAT32's root is a directory like any other, with no count to state.
                root_entries: root_entries.filter(|_| {
                    matches!(
                        fat_type,
                        FatTypeRequest::Exactly(FatType::Fat12 | FatType::Fat16)
                    )
                }),
                labelled,
                tree,
            },
        )
}

/// [`any_case`], and beside it a volume whose clusters are numbered past what the lower half of
/// a directory entry's two holds, with a large file ahead of the rest to reach them.
fn case() -> impl Strategy<Value = Case> {
    let high = (any_case(), 80_000u32..90_000).prop_map(|(case, clusters)| Case {
        sector: 512,
        sectors_per_cluster: 1,
        fat_type: FatTypeRequest::Exactly(FatType::Fat32),
        clusters,
        root_entries: None,
        tree: case.tree.with_the_largest(),
        ..case
    });
    prop_oneof![15 => any_case(), 1 => high]
}

proptest! {
    #![proptest_config(arbitrary::config(128, "tests/property_fat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_fat_reads_back_exactly_as_it_was_written(case in case()) {
        case.reads_back()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(24, "tests/property_fat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_fat_is_the_same_bytes_twice(case in case()) {
        case.formats_alike_twice()?;
    }
}

proptest! {
    #![proptest_config(arbitrary::config(64, "tests/property_fat.proptest-regressions"))]

    #[test]
    fn an_arbitrary_tree_on_fat_is_one_the_pinned_checker_accepts(case in case()) {
        if !util::available("fsck.fat") {
            return Ok(());
        }
        case.checks_clean(match case.fat_type {
            FatTypeRequest::UndersizedFat32 => util::fsck_undersized_fat32_clean,
            _ => util::fsck_fat_clean,
        })?;
    }
}

#[test]
fn the_fat_generator_mostly_produces_volumes_that_build() {
    arbitrary::mostly_builds(case());
}

// ── The fit search ──
//
// The property above sizes a volume by its clusters and puts a tree in it. This one gives the
// search a tree and asks it for the volume. A type request bounds the cluster count from both
// ends and a pinned cluster size splits the domain in two, so it draws its own parameters and
// carries its own yield guard.

/// One FAT sizing case: the geometry knobs and the tree to fit into it.
#[derive(Clone, Debug)]
struct FatFitSpec {
    bytes_per_sector: u32,
    cluster: Option<u32>,
    request: FatTypeRequest,
    fats: u32,
    files: usize,
    each: usize,
    slack: Slack,
}

impl FatFitSpec {
    fn options(&self) -> FormatOptions {
        let mut plan = PlanRequest::new(0)
            .bytes_per_sector(self.bytes_per_sector)
            .fats(self.fats)
            .fat_type(self.request);
        if let Some(n) = self.cluster {
            plan = plan.cluster_size(ClusterSize::Sectors(n));
        }
        FormatOptions::new(0x1A2B_3C4D, Timestamp::from_secs(1_426_325_212))
            .accepted_loss(ferrosys::AcceptedLoss::ALL)
            .plan(plan)
    }

    fn tree(&self) -> TreeBuilder {
        let time = Timestamp::from_secs(1_426_325_212);
        let mut b = TreeBuilder::new().directory(b"/d".to_vec(), Metadata::new(0o755, time));
        for i in 0..self.files {
            b = b.file(
                format!("/d/f{i:04}").into_bytes(),
                vec![0x5A; self.each],
                Metadata::new(0o644, time),
            );
        }
        b
    }
}

fn fat_fit_spec() -> impl Strategy<Value = FatFitSpec> {
    (
        prop::sample::select(vec![512u32, 1024, 2048, 4096]),
        prop::option::of(prop::sample::select(vec![1u32, 2, 4, 8, 16, 32, 64, 128])),
        prop::sample::select(vec![
            FatTypeRequest::Auto,
            FatTypeRequest::Exactly(FatType::Fat12),
            FatTypeRequest::Exactly(FatType::Fat16),
            FatTypeRequest::Exactly(FatType::Fat32),
            FatTypeRequest::UndersizedFat32,
        ]),
        prop::sample::select(vec![1u32, 2]),
        1usize..40,
        0usize..20_000,
        prop::sample::select(vec![Slack::None, Slack::Bytes(1 << 20), Slack::Share(1500)]),
    )
        .prop_map(
            |(bytes_per_sector, cluster, request, fats, files, each, slack)| FatFitSpec {
                bytes_per_sector,
                cluster,
                request,
                fats,
                files,
                each,
                slack,
            },
        )
}

/// Whether a refusal is the search reporting that this family accepts no such volume, as
/// against a defect. A pinned cluster with a pinned type is a narrow domain, and a tree may
/// genuinely have no volume in it.
fn fat_refusal_is_a_capacity_answer(e: &FormatError) -> bool {
    matches!(
        e,
        FormatError::DoesNotFit { .. }
            | FormatError::Geometry(
                GeometryError::ClustersAboveMaximum { .. }
                    | GeometryError::ClustersBelowMinimum { .. }
                    | GeometryError::NoTypeFits { .. }
                    | GeometryError::AmbiguousClusterCount { .. }
                    | GeometryError::VolumeTooLarge { .. }
                    | GeometryError::ClusterTooLarge { .. }
                    | GeometryError::ClusterSizeUnsupported { .. }
            )
            | FormatError::Model(_)
    )
}

proptest! {
    #![proptest_config(arbitrary::config(24, "tests/property_fat.proptest-regressions"))]

    /// The guarantee, over the parameter space rather than the handful of cases the unit
    /// tests pin: the volume the search returns holds the tree, and the sector below it does
    /// not. Both ends are checked by actually planning them.
    #[test]
    fn a_fitted_fat_volume_is_the_smallest_that_formats(spec in fat_fit_spec()) {
        let options = spec.options();
        let plan = match FormatPlan::fit(spec.tree(), options, spec.slack) {
            Ok(plan) => plan,
            Err(e) if fat_refusal_is_a_capacity_answer(&e) => return Ok(()),
            Err(e) => panic!("fit refused an in-envelope tree with a non-capacity error: {e}"),
        };

        // A fitted volume is exactly its own filesystem: the smallest volume holding a tree
        // has its last cluster used, so it is never inside the range the planner shortens a
        // volume out of.
        prop_assert_eq!(plan.volume_bytes(), plan.layout().total_bytes());
        let l = plan.layout();
        prop_assert_eq!(
            u64::from(l.total_sectors) - u64::from(l.first_data_sector),
            u64::from(l.clusters) * u64::from(l.sectors_per_cluster)
        );

        let sector = u64::from(l.bytes_per_sector);
        let bytes = plan.volume_bytes();
        prop_assert!(FormatPlan::new(spec.tree(), bytes, options).is_ok());

        // The predicate the search closed on is the tree *and* the room asked for, so that
        // is what the sector below has to fail. `FormatPlan::new` alone would only ask
        // whether the tree fits, which for a slack-driven size is a different question and a
        // weaker one.
        let required = |p: &FormatPlan| -> u64 {
            let clusters = u64::from(p.layout().clusters);
            match spec.slack {
                Slack::Bytes(n) => n.div_ceil(u64::from(p.layout().bytes_per_cluster())),
                Slack::Share(h) => (clusters * u64::from(h)).div_ceil(10_000),
                _ => 0,
            }
        };
        prop_assert!(
            u64::from(plan.free_clusters()) >= required(&plan),
            "the fitted volume leaves the room that was asked for"
        );
        match FormatPlan::new(spec.tree(), bytes - sector, options) {
            Err(_) => {}
            Ok(below) => prop_assert!(
                u64::from(below.free_clusters()) < required(&below),
                "one sector below the fitted size satisfies the search's own predicate too"
            ),
        }
    }
}

/// The fit property's own yield guard.
///
/// A pinned type bounds the cluster count from both ends and a pinned cluster size narrows every
/// band, so this generator is refused far more often than [`case`]'s, and the property returns
/// early on every refusal. This is what holds it to cases that reach a volume.
#[test]
fn the_fat_generator_mostly_produces_volumes_that_fit() {
    const SAMPLES: u32 = 120;
    let mut runner = TestRunner::deterministic();
    let strategy = fat_fit_spec();
    let mut fitted = 0;
    let mut refused = 0;

    for _ in 0..SAMPLES {
        let spec = strategy
            .new_tree(&mut runner)
            .expect("generate a spec")
            .current();
        match FormatPlan::fit(spec.tree(), spec.options(), spec.slack) {
            Ok(_) => fitted += 1,
            Err(e) if fat_refusal_is_a_capacity_answer(&e) => refused += 1,
            Err(e) => panic!("fit refused an in-envelope tree with a non-capacity error: {e}"),
        }
    }

    eprintln!("fitted {fitted} of {SAMPLES}, refused {refused}");
    assert!(
        fitted * 2 > SAMPLES,
        "only {fitted} of {SAMPLES} generated cases reached a fitted volume: the FAT fit \
         property is close to vacuous"
    );
}
