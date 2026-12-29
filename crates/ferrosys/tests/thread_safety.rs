//! The types a caller hands to another thread are `Send` and `Sync`.
//!
//! Neither trait is written on any of them. The compiler derives both from a type's fields,
//! so one field takes either away while every signature in the public surface stays as it
//! is. Each case here names the types it holds, and a type that lacks a trait stops this
//! file compiling, which is the assertion. The cases are tests so that a run counts them.
//!
//! A reader is held over [`std::fs::File`], the source a caller most often opens one on. A
//! reader's traits follow its source's, so what is held is everything the reader keeps
//! beside it: its caches, its maps, and the superblock it parsed.
//!
//! The types are a reader for each family, the plan a format is written from, the reports a
//! format and a scan hand back, and every error a call returns. An error crosses a thread
//! whenever its caller boxes it as `dyn Error + Send + Sync`, which is what most callers'
//! own error types ask of a source.
//!
//! `ci/semver.sh` holds the same property for every public type against the last release.
//! This file states it for the tree as it stands.

/// Compiles for a type that is both `Send` and `Sync`.
fn crosses_threads<T: Send + Sync>() {}

#[test]
fn the_errors_and_reports_every_build_carries_cross_threads() {
    crosses_threads::<ferrosys::AclError>();
    crosses_threads::<ferrosys::Chosen>();
    crosses_threads::<ferrosys::DetectError>();
    crosses_threads::<ferrosys::EscapeError>();
    crosses_threads::<ferrosys::RemovalError>();
    crosses_threads::<ferrosys::TreeError>();
    crosses_threads::<ferrosys::TreePart>();
    crosses_threads::<ferrosys::FidelityReport>();
    crosses_threads::<ferrosys::FindingReport>();
    crosses_threads::<ferrosys::partition::LocateError>();
    crosses_threads::<ferrosys::partition::Table>();
}

#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
#[test]
fn the_reader_of_whichever_family_answered_crosses_threads() {
    crosses_threads::<ferrosys::FsReader<std::fs::File>>();
    crosses_threads::<ferrosys::OpenError>();
}

#[cfg(feature = "tar")]
#[test]
fn an_archive_error_crosses_threads() {
    crosses_threads::<ferrosys::ArchiveError>();
}

#[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
#[test]
fn a_host_error_crosses_threads() {
    crosses_threads::<ferrosys::HostError>();
}

#[cfg(feature = "ext")]
#[test]
fn the_ext_reader_plan_and_errors_cross_threads() {
    use ferrosys::ext;
    crosses_threads::<ext::Reader<std::fs::File>>();
    crosses_threads::<ext::FormatPlan>();
    crosses_threads::<ext::AllocError>();
    crosses_threads::<ext::DirError>();
    crosses_threads::<ext::ExtentError>();
    crosses_threads::<ext::FeatureError>();
    crosses_threads::<ext::FormatError>();
    crosses_threads::<ext::GeometryError>();
    crosses_threads::<ext::IdentityError>();
    crosses_threads::<ext::ModelError>();
    crosses_threads::<ext::ParseError>();
    crosses_threads::<ext::ReadError>();
}

#[cfg(feature = "fat")]
#[test]
fn the_fat_reader_plan_and_errors_cross_threads() {
    use ferrosys::fat;
    crosses_threads::<fat::Reader<std::fs::File>>();
    crosses_threads::<fat::FormatPlan>();
    crosses_threads::<fat::FormatError>();
    crosses_threads::<fat::GeometryError>();
    crosses_threads::<fat::LabelError>();
    crosses_threads::<fat::ModelError>();
    crosses_threads::<fat::NameError>();
    crosses_threads::<fat::ReadError>();
    crosses_threads::<fat::ondisk::ParseError>();
}

#[cfg(feature = "exfat")]
#[test]
fn the_exfat_reader_plan_and_errors_cross_threads() {
    use ferrosys::exfat;
    crosses_threads::<exfat::Reader<std::fs::File>>();
    crosses_threads::<exfat::FormatPlan>();
    crosses_threads::<exfat::FormatError>();
    crosses_threads::<exfat::GeometryError>();
    crosses_threads::<exfat::LabelError>();
    crosses_threads::<exfat::ModelError>();
    crosses_threads::<exfat::NameError>();
    crosses_threads::<exfat::ReadError>();
    crosses_threads::<exfat::ondisk::ParseError>();
}

#[cfg(feature = "btrfs")]
#[test]
fn the_btrfs_reader_volume_plan_and_errors_cross_threads() {
    use ferrosys::btrfs;
    crosses_threads::<btrfs::Reader<std::fs::File>>();
    crosses_threads::<btrfs::Volume<std::fs::File>>();
    crosses_threads::<btrfs::FormatPlan>();
    crosses_threads::<btrfs::FormatError>();
    crosses_threads::<btrfs::GeometryError>();
    crosses_threads::<btrfs::LabelError>();
    crosses_threads::<btrfs::ModelError>();
    crosses_threads::<btrfs::ReadError>();
    crosses_threads::<btrfs::ondisk::ParseError>();
}

#[cfg(feature = "apfs")]
#[test]
fn the_apfs_reader_container_plan_and_errors_cross_threads() {
    use ferrosys::apfs;
    crosses_threads::<apfs::Reader<std::fs::File>>();
    crosses_threads::<apfs::Container<std::fs::File>>();
    crosses_threads::<apfs::FormatPlan>();
    crosses_threads::<apfs::FirmlinksError>();
    crosses_threads::<apfs::FormatError>();
    crosses_threads::<apfs::GeometryError>();
    crosses_threads::<apfs::ModelError>();
    crosses_threads::<apfs::NameError>();
    crosses_threads::<apfs::ReadError>();
    crosses_threads::<apfs::ondisk::ParseError>();
}
