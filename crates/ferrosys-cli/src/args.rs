//! The command line: tokenizing `argv` and reading each subcommand's options.
//!
//! This module is pure. It takes the argument list and the one environment value the
//! tool honours (`SOURCE_DATE_EPOCH`) as inputs and returns a [`Command`] or a
//! [`UsageError`] — it opens no file, reads no clock, and consults no environment of
//! its own, so every path through it is a unit test with no I/O.
//!
//! Arguments are `OsString`s and stay that way. A value is never classified as a flag:
//! whatever token follows an option *is* that option's value, so `--offset -1` yields
//! the text `-1` to the size parser, which refuses it. There is no lookahead and no
//! negative-number special case. A `--` ends the options; every token after it is
//! positional.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use ferrosys::Slack;
use ferrosys::apfs::{
    BlockSize as ApfsBlockSize, ProgramName, ReleaseProfile, RootSnapshot, VolumeGroup,
    VolumeRequest as ApfsVolumeRequest,
};
use ferrosys::btrfs::ondisk::ChecksumType as BtrfsChecksum;
use ferrosys::btrfs::{
    DEFAULT_COMPAT_RO, DEFAULT_INCOMPAT, Profile as BtrfsProfile, SubvolumeRequest,
    VolumeLabel as BtrfsVolumeLabel,
};
use ferrosys::exfat::VolumeLabel as ExFatVolumeLabel;
use ferrosys::ext::Timestamp;
use ferrosys::ext::{
    ErrorBehavior, FeatureError, FeatureSet, GrowReservation, HashSignedness, HashVersion,
    InodeCount, JournalSize, ReservedRatio, Severity,
};
use ferrosys::fat::{FatTypeRequest, ShortNameCharset, VolumeLabel};
use ferrosys::partition::LogicalBlock;
use ferrosys::{AcceptedLoss, ClockZone, DigestAlgorithm, Family, Synthesis, WriterClock};

use crate::parse::{self, BtrfsFeatures, FsType, ValueError};

/// The bytes of an OS string, and the OS string a slice of those bytes names.
///
/// Splitting `--name=value` cuts an argument at an ASCII byte, and a path *inside* an
/// image is a byte string to begin with, so the parser works in bytes. Both directions
/// are exact on a Unix host, where an OS string is a byte string. Elsewhere an OS string
/// is Unicode and a byte slice names one only when it is valid UTF-8 — which every
/// value but a host path already must be, and a host path on such a host is Unicode
/// anyway.
pub mod os {
    use std::ffi::{OsStr, OsString};

    /// The bytes of `s`.
    #[cfg(unix)]
    pub fn bytes(s: &OsStr) -> &[u8] {
        std::os::unix::ffi::OsStrExt::as_bytes(s)
    }

    /// The bytes of `s`. ASCII bytes survive this encoding unchanged, which is all the
    /// tokenizer cuts on.
    #[cfg(not(unix))]
    pub fn bytes(s: &OsStr) -> &[u8] {
        s.as_encoded_bytes()
    }

    /// The OS string `b` names.
    #[cfg(unix)]
    pub fn string(b: &[u8]) -> Option<OsString> {
        Some(<OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b).to_owned())
    }

    /// The OS string `b` names, or `None` when this platform's OS strings cannot hold
    /// those bytes.
    #[cfg(not(unix))]
    pub fn string(b: &[u8]) -> Option<OsString> {
        std::str::from_utf8(b).ok().map(OsString::from)
    }

    /// What a message names `s` by: its bytes, escaped as every name this tool prints is, so
    /// a value typed on the command line never moves a terminal's cursor either.
    pub fn shown(s: &OsStr) -> String {
        crate::render::printable(bytes(s))
    }
}

/// The tool's name in its own messages.
pub const TOOL: &str = "ferrosys";

/// What the command line asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Command {
    /// Write a filesystem.
    Format(Box<FormatArgs>),
    /// Report on a filesystem.
    Inspect(InspectArgs),
    /// Read a filesystem's contents back out.
    Extract(ExtractArgs),
    /// Say which filesystem an image holds.
    Detect(DetectArgs),
    /// Change what an existing filesystem is known by.
    Identity(IdentityArgs),
    /// Print usage, for the tool as a whole or for one subcommand.
    Help(Topic),
    /// Print the version.
    Version,
}

/// Which usage text to print.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Topic {
    /// The tool as a whole.
    General,
    /// One subcommand.
    Format,
    /// One subcommand.
    Inspect,
    /// One subcommand.
    Extract,
    /// One subcommand.
    Detect,
    /// One subcommand.
    Identity,
}

/// Where an archive is read from, or an archive or a manifest written to: a named file, or the
/// standard stream, which the single argument `-` names.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Stream {
    /// The process's standard input or standard output.
    Std,
    /// A named file.
    File(PathBuf),
}

impl Stream {
    /// The stream a value names: `-` is the standard one, anything else is a file.
    fn from_value(v: OsString) -> Self {
        if v == OsStr::new("-") {
            Stream::Std
        } else {
            Stream::File(PathBuf::from(v))
        }
    }
}

/// The file a value of `what` names, for an option or an argument that reads or writes a file
/// alone: `-` is the standard stream to the options that take one, so here it is refused, with
/// the spelling that names a file called that.
fn file_alone(
    command: &'static str,
    what: &'static str,
    v: OsString,
) -> Result<PathBuf, UsageError> {
    if v == OsStr::new("-") {
        return Err(UsageError::NoStream { command, what });
    }
    Ok(PathBuf::from(v))
}

/// What a format populates the filesystem from. At most one is given; without either the
/// filesystem is empty but for `/lost+found`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Contents {
    /// A tar archive: a named file, or the standard input.
    Tar(Stream),
    /// A directory tree on this host.
    Dir(PathBuf),
}

/// How large the filesystem is: a size named outright, or one found from what goes in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Size {
    /// The byte count `--size` named.
    Bytes(u64),
    /// `--size auto`: a filesystem sized to hold the contents with the room `--slack` asks for
    /// left free.
    Fit(Slack),
}

/// `ferrosys format`: everything the filesystem's bytes are a function of.
///
/// Every input is here, and nothing else is read: the clock (`time`), the size, the
/// contents (`contents`, `owner`), and — in [`target`](Self::target) — the family to write
/// and everything only that family takes. Two runs given the same values write the same
/// bytes.
///
/// The split is where it is because the fields above it are the questions every family
/// answers and the ones below it are not: an ext filesystem has a UUID, a feature set, and a
/// journal, and a FAT volume has none of the three. Flattening them together would put a
/// dozen fields in front of a caller that mean nothing for the family it named.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FormatArgs {
    /// The file to write. It must be a regular file.
    pub out: PathBuf,
    /// How large the filesystem is.
    pub size: Size,
    /// The filesystem's creation and write time, for a family whose format records one.
    ///
    /// [`None`] exactly when the family has no field for an instant — exFAT — where the
    /// parser refuses the flag rather than requiring it. Every family that records times
    /// reads the value through [`stamp`](Self::stamp).
    pub time: Option<Timestamp>,
    /// What to populate the filesystem from, or `None` for an empty one.
    pub contents: Option<Contents>,
    /// The user and group every entry is owned by, overriding what a walked directory
    /// tree records, or `None` to keep the host's.
    pub owner: Option<(u32, u32)>,
    /// Print the geometry the format realized as JSON.
    pub json: bool,
    /// Replace a file already at the destination, which is refused otherwise.
    pub force: bool,
    /// Report the geometry the format would realize and write nothing.
    pub dry_run: bool,
    /// Which family to write, and the inputs only that family takes.
    pub target: Target,
    /// Write a manifest of the image and what it was made from, or hold the run to one.
    pub manifest: Option<ManifestRequest>,
    /// The digests `--digest` names, which a manifest records beside each SHA-256.
    pub digests: Vec<DigestAlgorithm>,
    /// The arguments that asked for the image and for what a manifest records of it, as given
    /// and in order: every one but the destination and the four that decide how the run reports,
    /// whether it replaces the destination, and where its manifest is, which are `--json`,
    /// `--force`, `--manifest` and `--check-manifest`. What a manifest records of the request.
    pub arguments: Vec<OsString>,
    /// `SOURCE_DATE_EPOCH`, as given, where it supplied the time.
    pub source_date_epoch: Option<OsString>,
}

/// What a run does with a manifest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ManifestRequest {
    /// Write one here once the run has done what it records.
    Write(Stream),
    /// Hold what the run did to the one at this path.
    Check(PathBuf),
}

impl ManifestRequest {
    /// This request with a file that is the standard output by another name, as `/dev/stdout`
    /// is, taken for the standard output.
    pub fn settled(self) -> Self {
        match self {
            Self::Write(Stream::File(path)) if crate::dest::is_standard_output(&path) => {
                Self::Write(Stream::Std)
            }
            other => other,
        }
    }
}

impl FormatArgs {
    /// The instant the parser guaranteed for this family.
    ///
    /// The parser requires `--time` (or `SOURCE_DATE_EPOCH`) for every family whose
    /// format records an instant and refuses it for the one whose format does not, so a
    /// formatter that records times reads it here and an absent value is unreachable
    /// from any command line the parser accepts.
    #[must_use]
    pub fn stamp(&self) -> Timestamp {
        self.time
            .expect("the parser requires --time for a family that records times")
    }
}

/// Which family a format writes, and everything only that family takes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Target {
    /// An ext2, ext3, or ext4 filesystem.
    Ext(Box<ExtTarget>),
    /// A FAT12, FAT16, or FAT32 volume.
    Fat(FatTarget),
    /// An exFAT volume.
    ExFat(ExFatTarget),
    /// A btrfs filesystem.
    Btrfs(Box<BtrfsTarget>),
    /// An APFS container.
    Apfs(Box<ApfsTarget>),
}

/// What only an ext format takes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtTarget {
    /// The filesystem UUID.
    pub uuid: [u8; 16],
    /// The feature profile, with the block and inode sizes already folded in.
    pub feature: FeatureSet,
    /// What the kernel does on a detected filesystem error (`s_errors`).
    pub errors: ErrorBehavior,
    /// How many inodes to provide.
    pub inodes: InodeCount,
    /// The share of blocks held back for the super-user.
    pub reserved: ReservedRatio,
    /// The volume label (`s_volume_name`), NUL-padded; all zero when unlabelled.
    pub volume_name: [u8; 16],
    /// How much reserved descriptor headroom to build in.
    pub grow: GrowReservation,
    /// How large the journal is.
    pub journal: JournalSize,
    /// A time forced onto every inode, overriding the source's.
    pub fixed_time: Option<Timestamp>,
    /// The directory-hash algorithm.
    pub hash_version: HashVersion,
    /// Whether a name's bytes are hashed as signed or unsigned.
    pub hash_signedness: HashSignedness,
    /// The 16-byte directory-hash seed. Defaults to the UUID's bytes.
    pub hash_seed: [u8; 16],
    /// Which properties of the source the build may lose. Empty by default, so a build that
    /// would drop something fails and names it. What ext has nowhere to put is an extended
    /// attribute named outside its namespaces, and what a 128-byte inode ends before.
    pub accepted_loss: AcceptedLoss,
}

/// What only a FAT format takes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FatTarget {
    /// Which of the three types the geometry must derive to. Nothing in a FAT image records
    /// the type, so this states what the derivation must arrive at rather than what to write
    /// down.
    pub request: FatTypeRequest,
    /// The volume serial number the boot sector records — this family's identity field, as
    /// the UUID is ext's.
    pub volume_id: u32,
    /// The volume label, or `None` for an unnamed volume.
    pub label: Option<VolumeLabel>,
    /// Which properties of the source the build may lose. Empty by default, so a build that
    /// would drop something fails and names it.
    pub accepted_loss: AcceptedLoss,
    /// What a read of the image would fill an owner and a mode with, which is the point a
    /// loss is measured against: a value that survives the round trip was not lost.
    pub synthesis: Synthesis,
}

/// What only an exFAT format takes.
///
/// Shorter than either of its neighbours, and that is the family rather than an omission: an
/// exFAT volume records one identity, one name, and its geometry, and the geometry follows
/// from the size. There is no feature set to compose, no second name for a file to derive,
/// and no variant to aim a derivation at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExFatTarget {
    /// The volume serial number the boot region records — this family's identity field, as
    /// the UUID is ext's and the volume id is FAT's.
    pub volume_serial: u32,
    /// The volume label. Unnamed is a label of no code units rather than no label: the format
    /// writes the entry on every volume.
    pub label: ExFatVolumeLabel,
    /// Which properties of the source the build may lose. Empty by default, so a build that
    /// would drop something fails and names it.
    pub accepted_loss: AcceptedLoss,
    /// What a read of the image would fill an owner and a mode with, which is the point a
    /// loss is measured against: a value that survives the round trip was not lost.
    pub synthesis: Synthesis,
}

/// What only a btrfs format takes.
///
/// Longer than any of its neighbours, and the length is the format rather than a taste for
/// options. Two things account for all of it. A btrfs records **five** identifiers where the
/// other three record one, so a filesystem whose bytes a caller can reproduce is one that
/// states all five. And the layout a caller asks for is a filesystem's own — the size of a
/// sector, the size of a tree block, how each kind of block group is replicated, and which of
/// the source's directories are subvolume roots — where the other families derive theirs from
/// the volume's size and have nothing left to be asked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BtrfsTarget {
    /// The filesystem's own id, which is what a mount by identifier names and what every
    /// device of it records. This family's identity field, as the UUID is ext's.
    pub fsid: [u8; 16],
    /// The id every tree block is stamped with, where it is to differ from the one a person
    /// sees, or `None` for a filesystem whose two ids are one.
    pub metadata_uuid: Option<[u8; 16]>,
    /// The chunk tree's own id, which every tree block and every device extent repeats.
    pub chunk_tree_uuid: [u8; 16],
    /// The device's own id, which the device record and every chunk copy name.
    pub device_uuid: [u8; 16],
    /// The top-level subvolume's own id, which the UUID tree is keyed by.
    pub subvolume_uuid: [u8; 16],
    /// The name the filesystem is known by. Unnamed is the field's padding rather than a name
    /// of no bytes: the two are the same on disk.
    pub label: BtrfsVolumeLabel,
    /// The smallest addressable unit of file data, or `None` for the planner's default.
    pub sector_size: Option<u32>,
    /// The size of a tree block, or `None` for the planner's default.
    pub node_size: Option<u32>,
    /// The algorithm every checksum of the filesystem is in.
    pub checksum: BtrfsChecksum,
    /// How metadata and system block groups are replicated.
    pub metadata_profile: BtrfsProfile,
    /// How data block groups are replicated.
    pub data_profile: BtrfsProfile,
    /// The two feature words the filesystem will advertise.
    ///
    /// Seeded from what this crate writes when a caller names nothing, and moved by `-O`. The
    /// word each name belongs to is decided by the name, so the pair travels together.
    pub features: BtrfsFeatures,
    /// Which of the source's directories become subvolumes of their own, keyed by path
    /// because a subvolume root is a directory and its subvolume-ness is a layout instruction
    /// rather than a kind of entry.
    pub subvolumes: Vec<SubvolumeRequest>,
    /// Which subvolume a mount that was told none resolves to, or `None` for the top-level
    /// one every btrfs starts with.
    pub default_subvolume: Option<Vec<u8>>,
}

/// What only an APFS format takes.
///
/// A container records an identifier of its own and one for each volume in it, and each volume
/// a name and how it compares names, so a volume is one directive carrying all three rather
/// than three flags that would have to agree on which volume they meant. What remains is the
/// container's: its block size, the release whose shape it is written in, and the program
/// every volume records as having formatted it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ApfsTarget {
    /// The container's identifier. This family's identity field, as the UUID is ext's.
    pub container_uuid: [u8; 16],
    /// The volumes, in slot order: at least one, and the first holds the contents.
    pub volumes: Vec<ApfsVolumeRequest>,
    /// The size of every block.
    pub block_size: ApfsBlockSize,
    /// The macOS release whose shape the container is written in.
    pub profile: ReleaseProfile,
    /// The program every volume records as having formatted it.
    pub formatted_by: ProgramName,
    /// The System and Data volumes joined as a volume group, where two are.
    pub volume_group: Option<VolumeGroup>,
    /// The directory tree each volume after the first holds, by slot, where it holds one.
    pub volume_dirs: Vec<(u32, PathBuf)>,
    /// The firmlink list the group's System volume is given, where it is given one.
    pub firmlinks: Option<PathBuf>,
}

/// Where in the image the filesystem a verb reads is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    /// The bytes `--offset` and `--length` name: from `offset`, for `length` bytes or to the
    /// image's end.
    Bytes {
        /// Where the filesystem begins within the image.
        offset: u64,
        /// How many bytes from the offset on are the filesystem's, or `None` for the rest of
        /// the image.
        length: Option<u64>,
    },
    /// The partition `--partition` names: the one the partition table at the image's start
    /// numbers so.
    Partition(u32),
}

impl Default for Region {
    /// The whole image.
    fn default() -> Self {
        Region::Bytes {
            offset: 0,
            length: None,
        }
    }
}

/// The options that name a region, and the block a table in it counts in, as one verb's
/// command line gives them.
#[derive(Default)]
struct RegionOptions {
    offset: Option<u64>,
    length: Option<u64>,
    partition: Option<u32>,
    block_size: Option<LogicalBlock>,
}

impl RegionOptions {
    /// Read the value of `--offset`, `--length`, `--partition` or `--block-size`, which `name`
    /// is.
    fn take(
        &mut self,
        args: &mut Args,
        name: &str,
        flag: &str,
        attached: Option<OsString>,
    ) -> Result<(), UsageError> {
        let value = args.value(flag, attached)?;
        match name {
            "offset" => self.offset = Some(parse::size(&value).map_err(value_err(flag))?),
            "length" => self.length = Some(parse::size(&value).map_err(value_err(flag))?),
            "block-size" => {
                self.block_size = Some(parse::logical_block(&value).map_err(value_err(flag))?);
            }
            _ => self.partition = Some(parse::partition(&value).map_err(value_err(flag))?),
        }
        Ok(())
    }

    /// The region named, for `command`. A partition is a region already, so it is named alone.
    fn region(&self, command: &'static str) -> Result<Region, UsageError> {
        match *self {
            RegionOptions {
                partition: Some(number),
                offset: None,
                length: None,
                ..
            } => Ok(Region::Partition(number)),
            RegionOptions {
                partition: Some(_), ..
            } => Err(UsageError::PartitionWithBytes { command }),
            RegionOptions { offset, length, .. } => Ok(Region::Bytes {
                offset: offset.unwrap_or(0),
                length,
            }),
        }
    }
}

/// `ferrosys inspect`: what to report on, and what counts as a failing verdict.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InspectArgs {
    /// The image to read.
    pub image: PathBuf,
    /// Where the filesystem is within it.
    pub region: Region,
    /// The logical block a partition table in the image counts in, named with `--block-size`.
    pub block_size: Option<LogicalBlock>,
    /// The family to read the image as, named with `-t`, or `None` for the one detection
    /// finds.
    pub family: Option<Family>,
    /// Report as JSON rather than as text.
    pub json: bool,
    /// Report the scan's findings as a SARIF log, and nothing else.
    pub sarif: bool,
    /// Report each block group's descriptor.
    pub groups: bool,
    /// Report the superblock alone, without scanning the image.
    pub quick: bool,
    /// Read every file's data as part of the scan, holding it to the checksums the filesystem
    /// records for it.
    pub data: bool,
    /// The severity at which the scan's findings make the filesystem bad, or `None` when
    /// nothing does.
    pub fail_on: Option<Severity>,
    /// What is asked of the read that one family alone answers.
    pub choice: FamilyChoice,
}

/// What a read is asked for that one family alone answers, each refused by name for an image of
/// any other family once it has been classified.
///
/// An APFS container holds several volumes, each a filesystem of its own, and none of the other
/// families holds more than one. A FAT volume's short names are bytes of a code page it does
/// not record. Its times are of a zone it does not record, as an exFAT volume's may be. An ext
/// filesystem's journal holds writes a read can apply or leave.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct FamilyChoice {
    /// A volume by name, or by slot number where no volume has that name. `None` reads the
    /// first volume this tool reads, passing over one before it that this tool refuses.
    pub volume: Option<Vec<u8>>,
    /// A snapshot of that volume, by name. `None` reads the volume as it is.
    pub snapshot: Option<Vec<u8>>,
    /// The code page a FAT volume's short names are read in, where one is named.
    pub charset: Option<ShortNameCharset>,
    /// Read an ext filesystem's blocks as the image holds them, with a journal that needs
    /// recovery left unapplied.
    pub no_replay: bool,
    /// The byte of the superblock copy an ext filesystem is opened by, from its first byte.
    /// `None` opens by the first superblock.
    pub superblock: Option<u64>,
    /// Read an APFS container at its newest whole checkpoint, whether macOS loads it or not.
    pub newest_checkpoint: bool,
    /// The zone the clock that wrote a FAT or exFAT volume's times was set to.
    pub clock_zone: Option<ClockZone>,
    /// How many seconds that clock was ahead of the right time.
    pub clock_error: Option<i64>,
}

impl FamilyChoice {
    /// Whether `name` is an option this holds.
    fn is_one(name: &str) -> bool {
        [
            "volume",
            "snapshot",
            "charset",
            "no-replay",
            "superblock",
            "newest-checkpoint",
        ]
        .contains(&name)
    }

    /// The option that chose a volume or a snapshot of one, where either did.
    pub fn volume_option(&self) -> Option<&'static str> {
        if self.volume.is_some() {
            Some("--volume")
        } else if self.snapshot.is_some() {
            Some("--snapshot")
        } else {
            None
        }
    }

    /// The option that said something of the clock a volume's times were written by, where
    /// either did.
    pub fn clock_option(&self) -> Option<&'static str> {
        if self.clock_zone.is_some() {
            Some("--clock-zone")
        } else {
            self.clock_error.map(|_| "--clock-error")
        }
    }

    /// The clock the two options describe.
    pub fn clock(&self) -> WriterClock {
        WriterClock::new()
            .zone(self.clock_zone.unwrap_or_default())
            .ahead(self.clock_error.unwrap_or_default())
    }

    /// Read the option `name` is, one of those [`is_one`](Self::is_one) takes.
    fn take(
        &mut self,
        args: &mut Args,
        name: &str,
        flag: &str,
        attached: Option<OsString>,
    ) -> Result<(), UsageError> {
        let alone = match name {
            "no-replay" => Some(&mut self.no_replay),
            "newest-checkpoint" => Some(&mut self.newest_checkpoint),
            _ => None,
        };
        if let Some(given) = alone {
            Args::no_value(flag, attached)?;
            *given = true;
            return Ok(());
        }
        let value = args.value(flag, attached)?;
        match name {
            "volume" => self.volume = Some(os::bytes(&value).to_vec()),
            "snapshot" => self.snapshot = Some(os::bytes(&value).to_vec()),
            "superblock" => self.superblock = Some(parse::size(&value).map_err(value_err(flag))?),
            _ => self.charset = Some(parse::charset(&value).map_err(value_err(flag))?),
        }
        Ok(())
    }
}

/// `ferrosys detect`: which image to classify, and where the filesystem begins in it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DetectArgs {
    /// The image to classify.
    pub image: PathBuf,
    /// Where the filesystem is within it.
    pub region: Region,
    /// The logical block a partition table in the image counts in, named with `--block-size`.
    pub block_size: Option<LogicalBlock>,
    /// The family to read the image as, named with `-t`, or `None` for the one detection
    /// finds.
    pub family: Option<Family>,
    /// Report as JSON rather than as one line of text.
    pub json: bool,
}

/// `ferrosys identity`: what an existing filesystem becomes known by.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IdentityArgs {
    /// The image to rewrite, opened for reading and writing.
    pub image: PathBuf,
    /// Where the filesystem is within the file: a partition of a whole-disk image, or the
    /// whole file. Nothing past it is read or written.
    pub region: Region,
    /// The logical block a partition table in the image counts in, named with `--block-size`.
    pub block_size: Option<LogicalBlock>,
    /// Whether `-t ext` named ext as the filesystem to rewrite, whatever else claims the
    /// image.
    pub named_ext: bool,
    /// The new filesystem UUID, or `None` to leave it.
    pub uuid: Option<[u8; 16]>,
    /// The new volume label, NUL-padded, or `None` to leave it.
    pub volume_name: Option<[u8; 16]>,
    /// Record the seed the current UUID implies and set `metadata_csum_seed`, so a UUID
    /// change leaves the filesystem's metadata checksums valid.
    pub set_checksum_seed: bool,
    /// Report what the rewrite wrote as JSON rather than as text.
    pub json: bool,
}

/// `ferrosys extract`: what to read the filesystem's contents into.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtractArgs {
    /// The image to read.
    pub image: PathBuf,
    /// Where the filesystem is within it.
    pub region: Region,
    /// The logical block a partition table in the image counts in, named with `--block-size`.
    pub block_size: Option<LogicalBlock>,
    /// The family to read the image as, named with `-t`, or `None` for the one detection
    /// finds.
    pub family: Option<Family>,
    /// What to produce.
    pub mode: ExtractMode,
    /// The largest file a read will return, or `None` to derive it from the image's own
    /// length. A file past it is an error rather than a truncated one.
    ///
    /// There is no spelling for "no cap", and none is needed: the cap is a size, so a caller
    /// who means to read a sparse file of a given size names that size.
    pub max_file_bytes: Option<u64>,
    /// Replace a file already where `--manifest` writes, which is refused otherwise.
    pub force: bool,
    /// The arguments as given and in order, but the image's path, `--manifest`,
    /// `--check-manifest` and `--force`: what a manifest records of the request.
    pub arguments: Vec<OsString>,
    /// The most the run writes as file content and attribute values, summed over the tree, or
    /// `None` to derive it from the image's own length.
    pub max_total_bytes: Option<u64>,
    /// Write `--to-tar`'s archive to a sibling temporary file and rename it over the
    /// destination once the walk is complete, so the destination never holds a partial
    /// archive.
    pub atomic: bool,
    /// What to record for a property the filesystem being read has no field for.
    ///
    /// Every ext filesystem records ownership, permission bits, and times, so this changes
    /// nothing about an ext image. It is the answer for a format that records none of them,
    /// where something has to be assumed before a host file can be created — and the
    /// defaults are the conservative ones, so a tree extracted with nothing named never
    /// lands more permissive than it was asked to be.
    pub synthesis: Synthesis,
    /// Refuse an image the reader cannot hold to its format, rather than interpreting it
    /// best-effort.
    ///
    /// Extraction writes what it read somewhere, so an image carrying a deviation this
    /// reader does not follow produces output that looks complete and is not. Without this
    /// the read falls back to a lenient one, which is what makes a damaged image
    /// recoverable, and says on the standard error which deviation it decided to interpret
    /// through.
    pub strict: bool,
    /// What is asked of the read that one family alone answers.
    pub choice: FamilyChoice,
    /// The digests `--digest` names, which a manifest records beside each SHA-256. A body
    /// file's MD5 is its [`Listing`]'s.
    pub digests: Vec<DigestAlgorithm>,
    /// Read the entries a FAT or exFAT volume holds for what was deleted from it, rather than
    /// the live tree.
    pub deleted: bool,
    /// Read the files of an ext filesystem that no path reaches, rather than its own tree.
    pub unreached: bool,
    /// The list of the image's bytes that are not to be taken for the medium's own.
    pub bad_ranges: Option<PathBuf>,
    /// The list of the paths the run is of, or `None` for the whole tree.
    pub paths_from: Option<Stream>,
}

/// The one thing an extract produces. Exactly one is asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ExtractMode {
    /// Write the whole tree as a tar archive.
    ToTar(Stream),
    /// Write the whole tree into a directory on this host.
    ToDir {
        /// The destination directory.
        path: PathBuf,
        /// Write what an unprivileged process may rather than failing on what it may not.
        skip_privileged: bool,
        /// Write what the destination will hold rather than failing on what it will not.
        skip_unsupported: bool,
    },
    /// Write one file's bytes, and nothing else.
    Cat(Asked),
    /// Report everything one inode records, extended attributes included.
    Stat {
        /// Which one, by a path inside the image or by its number.
        target: Asked,
        /// Report as JSON rather than as text.
        json: bool,
    },
    /// List the tree.
    List {
        /// How the listing is written.
        form: Listing,
        /// The one inode whose names are listed, or `None` for every name in the tree.
        inode: Option<InodeId>,
    },
    /// List the names in an ext filesystem's directory blocks that no inode leads to.
    LostNames {
        /// Report as JSON rather than as text.
        json: bool,
    },
    /// Record the tree, and the bytes it is read from, in a manifest, or hold the run to one.
    Manifest(ManifestRequest),
}

/// The one node `--cat` and `--stat`, and `--cat-inode` and `--stat-inode`, are asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Asked {
    /// What a path inside the image names.
    Path(Vec<u8>),
    /// An inode by its number, whatever names reach it and whether or not any does.
    Inode(InodeId),
}

impl Asked {
    /// What a message calls the node: its path, or its number.
    pub fn label(&self) -> Vec<u8> {
        match self {
            Asked::Path(path) => path.clone(),
            Asked::Inode(inode) => format!("inode {inode}").into_bytes(),
        }
    }
}

/// An inode as the command line numbers it: `N`, or `SUBVOLUME:N` for a btrfs, which numbers
/// its inodes in each subvolume apart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InodeId {
    /// The subvolume the number is one of, where one is named.
    pub subvolume: Option<u64>,
    /// The number, as `--stat` and `--list --json` report it.
    pub number: u64,
}

impl std::fmt::Display for InodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(subvolume) = self.subvolume {
            write!(f, "{subvolume}:")?;
        }
        write!(f, "{}", self.number)
    }
}

/// How `extract --list` writes a listing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Listing {
    /// A line per name, for a person.
    Text,
    /// One JSON document.
    Json,
    /// The body file a timeline is built from, a line per name.
    Bodyfile {
        /// Read each file, and give its MD5 in the field the format has for one.
        md5: bool,
    },
}

/// A command line that cannot be understood.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum UsageError {
    /// No subcommand was given.
    #[error("no command given")]
    NoCommand,
    /// The first argument names no subcommand.
    #[error("{0}: not a command")]
    UnknownCommand(String),
    /// An option this subcommand does not take.
    #[error(fmt = fmt_unknown_flag)]
    UnknownFlag {
        /// The subcommand it was given to, or empty when the tokenizer rejected the
        /// token before any subcommand claimed it.
        command: &'static str,
        /// The offending option.
        flag: String,
    },
    /// An option that takes a value was given none.
    #[error("{0} needs a value")]
    MissingValue(String),
    /// An option that takes no value was given one.
    #[error("{0} takes no value")]
    UnexpectedValue(String),
    /// A required option was not given.
    #[error("{command}: {flag} is required")]
    MissingRequired {
        /// The subcommand.
        command: &'static str,
        /// The option that must be given.
        flag: &'static str,
    },
    /// A required argument was not given.
    #[error("{command}: no {what} given")]
    MissingArgument {
        /// The subcommand.
        command: &'static str,
        /// What was expected.
        what: &'static str,
    },
    /// More arguments were given than the subcommand takes.
    #[error("{command}: unexpected argument {value}")]
    UnexpectedArgument {
        /// The subcommand.
        command: &'static str,
        /// The offending argument.
        value: String,
    },
    /// An option's value is not one the option takes.
    #[error("{flag}: {source}")]
    Value {
        /// The option.
        flag: String,
        /// Why its value was refused.
        #[source]
        source: ValueError,
    },
    /// The requested features cannot be written together.
    #[error(transparent)]
    Feature(#[from] FeatureError),
    /// `format` was given two things to populate the filesystem from.
    #[error("format: give at most one of --from-tar or --from-dir")]
    TwoSources,
    /// `--slack` was given to a format whose size was named outright.
    #[error(
        "format: --slack is the room to leave in a filesystem sized to its contents, so \
         it goes with --size auto"
    )]
    SlackWithoutFit,
    /// `--owner` was given to a format with no directory tree to apply it to.
    #[error(
        "format: --owner replaces the ownership a walked directory tree records, so it \
         goes with --from-dir or --volume-from-dir"
    )]
    OwnerWithoutDir,
    /// `--firmlinks` was given to a format joining no volumes as a group.
    #[error(
        "format: --firmlinks marks directories of a volume group's System volume, so it goes \
         with --volume-group"
    )]
    FirmlinksWithoutGroup,
    /// `--volume-from-dir` named the first volume, which holds `--from-dir`'s or
    /// `--from-tar`'s tree.
    #[error(
        "format: --volume-from-dir 0: the first volume holds the tree --from-dir or \
         --from-tar gives"
    )]
    VolumeDirFirstSlot,
    /// `--volume-from-dir` named a slot no `--volume` fills.
    #[error("format: --volume-from-dir names slot {slot}, and the container has {volumes} volumes")]
    VolumeDirSlot {
        /// The slot named.
        slot: u32,
        /// How many volumes the line names.
        volumes: usize,
    },
    /// Two of the container's identifiers, among `--container-uuid`, `--volume` and
    /// `--root-snapshot`, are one.
    #[error("format: {first} and {second} both name {uuid}: each needs an identifier of its own")]
    IdentifierRepeated {
        /// The identifier both name.
        uuid: String,
        /// The first flag that names it.
        first: String,
        /// The flag after it that names it too.
        second: String,
    },
    /// `--volume-group` named a slot no `--volume` fills.
    #[error("format: --volume-group names slot {slot}, and the container has {volumes} volumes")]
    VolumeGroupSlot {
        /// The slot named.
        slot: u32,
        /// How many volumes the line names.
        volumes: usize,
    },
    /// `--volume-group` named one slot for both its volumes.
    #[error("format: --volume-group names slot {slot} for both its System and its Data volume")]
    VolumeGroupOneSlot {
        /// The slot named.
        slot: u32,
    },
    /// `--volume-from-dir` named one slot twice.
    #[error("format: --volume-from-dir names slot {slot} twice")]
    VolumeDirTwice {
        /// The slot named.
        slot: u32,
    },
    /// An option belonging to one family, or to a class of them, was given to a format
    /// writing another.
    ///
    /// Refused rather than passed over: an ext filesystem has no volume serial number and a
    /// FAT volume has no journal, so a line naming both has said two things that cannot both
    /// be honoured, and carrying on would write an image built differently from the one that
    /// was asked for.
    ///
    /// `family` is a list because an option can belong to more than one: FAT and exFAT record
    /// a name, a few attribute bits and some times and nothing else, so what a read of the
    /// image assumes is a question both answer and ext answers for neither.
    #[error("format: {flag} is an option of {family}, and this format writes {named}")]
    FlagNotForFamily {
        /// The offending option, as it is spelled.
        flag: &'static str,
        /// The family the option belongs to, or the families where more than one shares it,
        /// as a phrase: `the ext family`, or `the fat and exfat families`.
        family: String,
        /// The filesystem the command line named.
        named: &'static str,
    },
    /// Two `--subvol` directives named one identifier.
    ///
    /// Refused here rather than by the writer, because the UUID tree is keyed by that
    /// identifier: two subvolumes sharing one produce a tree with a repeated key, and what
    /// comes back from further down is a fact about a tree rather than about the two flags
    /// that caused it.
    #[error(
        "format: --subvol named {uuid} twice, for {first} and for {second}: a subvolume's \
         identifier is what the UUID tree is keyed by, so each needs its own"
    )]
    SubvolumeUuidRepeated {
        /// The identifier both directives named.
        uuid: String,
        /// The path of the first directive that named it.
        first: String,
        /// The path of the second.
        second: String,
    },
    /// `extract` was told to produce nothing, or more than one thing.
    #[error(
        "extract: give exactly one of --to-tar, --to-dir, --cat, --cat-inode, --stat, \
         --stat-inode, --list, --list-inode, --lost-names, --manifest, or --check-manifest"
    )]
    ExtractMode,
    /// `--skip-privileged` was given to an extract that writes no tree it could apply to.
    #[error("extract: --skip-privileged applies to --to-dir")]
    SkipPrivilegedWithoutDir,
    /// `--skip-unsupported` was given to an extract that writes no tree it could apply to.
    #[error("extract: --skip-unsupported applies to --to-dir")]
    SkipUnsupportedWithoutDir,
    /// `--json` was given to an extract that produces bytes, which have no JSON form.
    #[error("extract: --json applies to --list, --stat and --lost-names")]
    JsonWithoutReport,
    /// `--deleted` was given with an option that names one node, by a path or by its number.
    #[error(
        "extract: --deleted reads every deleted entry, and no path or number names one, so it \
         applies to \
         --list, --to-tar, --to-dir, --manifest and --check-manifest"
    )]
    DeletedWithPath,
    /// `--unreached` was given with an option that names a node by its number.
    #[error(
        "extract: --unreached reads a tree of the files no path reaches, by the paths --list gives \
         them; --stat-inode and --cat-inode read any inode by its number without it"
    )]
    UnreachedWithInode,
    /// `--deleted` and `--unreached` were given together.
    #[error("extract: --deleted and --unreached each name the tree to read; give one")]
    UnreachedWithDeleted,
    /// `--lost-names` was given with an option that names or chooses a tree.
    #[error(
        "extract: --lost-names lists names that are in no tree, so --deleted, --unreached and \
         --paths-from do not go with it"
    )]
    LostNamesWithTree,
    /// `--paths-from` was given with an option that names one node of its own.
    #[error(
        "extract: --paths-from chooses what of a tree is read, so it applies to --list, --to-tar, \
         --to-dir, --manifest and --check-manifest"
    )]
    PathsWithoutTree,
    /// `--bodyfile` was given to an extract that lists nothing.
    #[error("extract: --bodyfile is a form of --list")]
    BodyfileWithoutList,
    /// `--list` was given `--json` and `--bodyfile`, two forms of one listing.
    #[error("extract: --json and --bodyfile are two forms of a listing; give one")]
    BodyfileWithJson,
    /// `--digest` was given to a run that records none.
    #[error("{command}: --digest names what {where_to} records")]
    DigestWithoutRecord {
        /// The command it was given to.
        command: &'static str,
        /// The options that record a digest.
        where_to: &'static str,
    },
    /// `--digest` asked a body file for a digest other than the one it has a field for.
    #[error("extract: a body file holds one digest, the MD5, so --bodyfile takes --digest md5")]
    BodyfileDigest,
    /// `--max-total-bytes` was given to an extract that reads neither the files of a tree nor
    /// writes their attributes.
    #[error(
        "extract: --max-total-bytes bounds what a whole tree is written out or read as, so it \
         applies to --to-tar, --to-dir, --list --json, --list --bodyfile --digest md5, \
         --manifest and --check-manifest"
    )]
    TotalBytesWithoutTree,
    /// `identity -t` named a family whose identity this command does not rewrite.
    #[error(
        "identity: rewrites the identity of an ext filesystem, so -t takes ext and not {family}"
    )]
    IdentityOfAnother {
        /// The family that was named.
        family: &'static str,
    },
    /// `--atomic` was given to an extract that writes no file it could rename into place.
    #[error("extract: --atomic applies to --to-tar FILE")]
    AtomicWithoutFile,
    /// `format --force` decides whether the destination is replaced, and `--dry-run` never
    /// writes one.
    #[error("format: --force replaces the destination, and --dry-run writes none")]
    ForceWithDryRun,
    /// `extract --force` decides whether a manifest replaces a file, and the run writes no
    /// manifest to one.
    #[error("extract: --force applies to --manifest FILE")]
    ForceWithoutManifest,
    /// `format` was given `--manifest` and `--check-manifest`, which do two different things
    /// with one manifest.
    #[error(
        "format: --manifest writes a manifest and --check-manifest holds the run to one; give one"
    )]
    TwoManifests,
    /// `format --manifest` or `--check-manifest` with `--dry-run`, which writes no image for a
    /// manifest to record.
    #[error("format: a manifest records the image a run writes, and --dry-run writes none")]
    ManifestWithDryRun,
    /// `format --manifest -` with `--json`, which writes the receipt to the standard output too.
    #[error(
        "format: --manifest - and --json both write the standard output, and a manifest holds \
         the receipt --json prints; give one, or name a file"
    )]
    ManifestWithJson,
    /// `-` was given where a file alone is read or written.
    #[error("{command}: {what} is a file, and - is the standard stream; ./- names a file called -")]
    NoStream {
        /// The command it was given to.
        command: &'static str,
        /// The option or the argument it was given as.
        what: &'static str,
    },
    /// An ext option that sizes a structure the filesystem asked for has no feature for.
    #[error(
        "format: {option} decides {decides}, and this filesystem is asked for without {feature}"
    )]
    WithoutFeature {
        /// The option.
        option: &'static str,
        /// What it decides.
        decides: &'static str,
        /// The feature that puts it there, as `-O` names it.
        feature: &'static str,
    },
    /// `--max-file-bytes` was given to an extract that reads no file.
    #[error(
        "extract: --max-file-bytes bounds a file that is read, and --stat, --lost-names and --list \
         without --digest read none"
    )]
    FileBytesWithoutFile,
    /// `--assume-owner` or `--assume-modes` was given to an extract that writes one file's bytes.
    #[error(
        "extract: --assume-owner and --assume-modes are of what a node is recorded with, and \
         --cat and --cat-inode write a file's bytes alone"
    )]
    AssumedWithoutMetadata,
    /// `--clock-zone` or `--clock-error` was given to an extract that writes one file's bytes.
    #[error(
        "extract: {option} is of the times a node is recorded with, and --cat and --cat-inode \
         write a file's bytes alone"
    )]
    ClockWithoutTimes {
        /// The option given.
        option: &'static str,
    },
    /// `inspect` was given both `--json` and `--sarif`, two different output formats.
    #[error("inspect: --sarif and --json are different output formats; give one")]
    SarifWithJson,
    /// `inspect --sarif` reports scan findings, which `--quick` skips.
    #[error("inspect: --sarif reports scan findings, which --quick skips")]
    SarifWithQuick,
    /// `inspect --sarif` reports scan findings, and has no place to put a group table.
    #[error("inspect: --sarif reports scan findings; --groups has no place in one")]
    SarifWithGroups,
    /// `inspect --fail-on` is a verdict on the scan, which `--quick` skips — so together
    /// they are a gate that cannot fire.
    #[error("inspect: --fail-on is a verdict on the scan, which --quick skips")]
    FailOnWithQuick,
    /// `inspect --data` widens the scan, which `--quick` skips.
    #[error("inspect: --data widens the scan to file data, and --quick skips the scan")]
    DataWithQuick,
    /// `--partition` was given with `--offset` or `--length`, which name a region too.
    #[error("{command}: --partition names a region, and so do --offset and --length; give one")]
    PartitionWithBytes {
        /// The subcommand.
        command: &'static str,
    },
    /// A value this platform cannot name a file with.
    #[error("{0}: the value is not text this platform can name a file with")]
    NotAFilename(String),
}

/// Render [`UsageError::UnknownFlag`], omitting the `command:` prefix when the command
/// is empty — the tokenizer rejects a malformed token before any subcommand claims it,
/// and a leading `: ` would read as a stray colon under the tool-name prefix.
fn fmt_unknown_flag(
    command: &str,
    flag: &str,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    if command.is_empty() {
        write!(f, "{flag}: not an option")
    } else {
        write!(f, "{command}: {flag}: not an option")
    }
}

/// A single argument, classified.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Arg {
    /// `--name`, or `--name=value` with its value attached.
    Long(String, Option<OsString>),
    /// `-n`, or `-nvalue` with its value attached.
    Short(char, Option<OsString>),
    /// A token that introduces nothing.
    Positional(OsString),
}

/// The argument list, consumed left to right.
struct Args {
    rest: std::vec::IntoIter<OsString>,
    /// Set by `--`: every token after it is positional, whatever it looks like.
    ended: bool,
    /// Every token an option and its value were given in, as given, since a caller last took
    /// them: what a format records of the arguments that asked for its image.
    taken: Vec<OsString>,
}

impl Args {
    fn new(argv: Vec<OsString>) -> Self {
        Self {
            rest: argv.into_iter(),
            ended: false,
            taken: Vec::new(),
        }
    }

    /// The tokens the options read since this was last asked gave, as given.
    fn take_given(&mut self) -> Vec<OsString> {
        std::mem::take(&mut self.taken)
    }

    /// The next argument, classified — unless `--` has ended the options, after which
    /// everything is positional.
    fn next(&mut self) -> Result<Option<Arg>, UsageError> {
        let Some(token) = self.rest.next() else {
            return Ok(None);
        };
        if self.ended {
            return Ok(Some(Arg::Positional(token)));
        }
        let bytes = os::bytes(&token);
        if bytes == b"--" {
            self.ended = true;
            return self.next();
        }
        if let Some(rest) = bytes.strip_prefix(b"--") {
            // The name is what precedes the first `=`; the value is the rest of the
            // token, whatever bytes it holds.
            let (name, value) = match rest.iter().position(|&b| b == b'=') {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            let name = flag_name(name).ok_or_else(|| UsageError::UnknownFlag {
                command: "",
                flag: os::shown(&token),
            })?;
            let value = match value {
                Some(v) => {
                    Some(os::string(v).ok_or_else(|| UsageError::NotAFilename(os::shown(&token)))?)
                }
                None => None,
            };
            self.taken.push(token);
            return Ok(Some(Arg::Long(name, value)));
        }
        // A lone `-` is a value naming the standard stream, not an option.
        if bytes.len() > 1 && bytes[0] == b'-' {
            let letter = char::from(bytes[1]);
            if !letter.is_ascii_alphabetic() {
                return Err(UsageError::UnknownFlag {
                    command: "",
                    flag: os::shown(&token),
                });
            }
            let value = if bytes.len() > 2 {
                Some(
                    os::string(&bytes[2..])
                        .ok_or_else(|| UsageError::NotAFilename(os::shown(&token)))?,
                )
            } else {
                None
            };
            self.taken.push(token);
            return Ok(Some(Arg::Short(letter, value)));
        }
        Ok(Some(Arg::Positional(token)))
    }

    /// The value of the option just returned: the one attached to it, or the next token
    /// verbatim. The token is taken without being classified, so a value that looks like
    /// an option is still that option's value.
    fn value(&mut self, flag: &str, attached: Option<OsString>) -> Result<OsString, UsageError> {
        match attached {
            Some(v) => Ok(v),
            None => {
                let value = self
                    .rest
                    .next()
                    .ok_or_else(|| UsageError::MissingValue(flag.to_string()))?;
                self.taken.push(value.clone());
                Ok(value)
            }
        }
    }

    /// Refuse a value on an option that takes none, so `--json=yes` is a mistake caught
    /// rather than a `yes` silently discarded.
    fn no_value(flag: &str, attached: Option<OsString>) -> Result<(), UsageError> {
        match attached {
            None => Ok(()),
            Some(_) => Err(UsageError::UnexpectedValue(flag.to_string())),
        }
    }
}

/// A long option's name: printable ASCII, as every option this tool defines is. A name that is
/// not is not one of ours, and is reported as the unknown option it is.
fn flag_name(bytes: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(bytes).ok()?;
    (name.is_ascii() && !name.bytes().any(|b| b.is_ascii_control())).then(|| name.to_string())
}

/// Attach an option's name to the reason its value was refused.
fn value_err(flag: &str) -> impl Fn(ValueError) -> UsageError + '_ {
    move |source| UsageError::Value {
        flag: flag.to_string(),
        source,
    }
}

/// Parse a whole command line: the arguments past the program name, and the value of
/// `SOURCE_DATE_EPOCH`, which supplies `format --time` when that option is absent.
///
/// # Errors
///
/// A [`UsageError`] if the arguments name no command, name an option no command takes,
/// omit a required one, or give one a value it cannot hold.
pub fn parse(
    argv: Vec<OsString>,
    source_date_epoch: Option<OsString>,
) -> Result<Command, UsageError> {
    let mut args = Args::new(argv);
    let Some(first) = args.next()? else {
        return Err(UsageError::NoCommand);
    };
    match first {
        Arg::Positional(name) if name == OsStr::new("format") => {
            format(&mut args, source_date_epoch)
        }
        Arg::Positional(name) if name == OsStr::new("inspect") => inspect(&mut args),
        Arg::Positional(name) if name == OsStr::new("extract") => extract(&mut args),
        Arg::Positional(name) if name == OsStr::new("detect") => detect(&mut args),
        Arg::Positional(name) if name == OsStr::new("identity") => identity(&mut args),
        Arg::Positional(name) if name == OsStr::new("help") => help(&mut args),
        // An attached value is refused rather than dropped, here as everywhere: `--help=x`
        // asks for something this option cannot do, and answering it with help would be
        // answering a different question than the one asked.
        Arg::Long(name, attached) if name == "help" => {
            Args::no_value("--help", attached)?;
            Ok(Command::Help(Topic::General))
        }
        Arg::Long(name, attached) if name == "version" => {
            Args::no_value("--version", attached)?;
            Ok(Command::Version)
        }
        Arg::Short('h', attached) => {
            Args::no_value("-h", attached)?;
            Ok(Command::Help(Topic::General))
        }
        Arg::Short('V', attached) => {
            Args::no_value("-V", attached)?;
            Ok(Command::Version)
        }
        Arg::Positional(name) => Err(UsageError::UnknownCommand(os::shown(&name))),
        Arg::Long(name, _) => Err(UsageError::UnknownFlag {
            command: TOOL,
            flag: format!("--{name}"),
        }),
        Arg::Short(letter, _) => Err(UsageError::UnknownFlag {
            command: TOOL,
            flag: format!("-{letter}"),
        }),
    }
}

/// The families an option can belong to, for the refusal that names them.
///
/// A list rather than a word because the unit is not always a family. `FIDELITY` is the two
/// that record a name, a few attribute bits and some times and have nowhere to put anything
/// else: what a read of the image assumes is a question both of them answer identically and
/// ext answers for neither, so an option about it belongs to a *class* of families. That is the same seam the library already shares between the two —
/// one loss accounting, one set of assumptions — reaching the command line.
const EXT: &[&str] = &["ext"];
const FAT: &[&str] = &["fat"];
const EXFAT: &[&str] = &["exfat"];
const BTRFS: &[&str] = &["btrfs"];
const APFS: &[&str] = &["apfs"];
const FIDELITY: &[&str] = &["fat", "exfat"];
/// The families with a property of a source to lose, which is the class `--accept-loss`
/// belongs to: the two above, and ext, which holds everything a source states but an extended
/// attribute named outside the format's namespaces.
const LOSSY: &[&str] = &["ext", "fat", "exfat"];
/// The families whose format records an instant of its own — ext in its superblock, FAT in
/// its label entry, btrfs in its subvolume items, APFS in every volume's superblock — which is
/// the class `--time` belongs to. exFAT has no field for one anywhere: every time on such a
/// volume belongs to an entry and comes from the source that named it.
const TIMED: &[&str] = &["ext", "fat", "btrfs", "apfs"];
/// The two families a caller gives one block size for every block of, which is the class
/// `--block-size` belongs to. btrfs states two sizes, a sector's and a tree block's, and the
/// FATs derive theirs from the volume's size.
const BLOCK_SIZED: &[&str] = &["ext", "apfs"];
/// The families that record one name for the whole filesystem, which is the class `--label`
/// belongs to. An APFS container records none: each volume has a name of its own, given with
/// its identifier in `--volume`.
const LABELLED: &[&str] = &["ext", "fat", "exfat", "btrfs"];
/// The two families whose on-disk format carries feature words a caller names, which is the
/// class `-O` belongs to. The other two record a fixed structure and have no word to set.
const FEATURES: &[&str] = &["ext", "btrfs"];

/// The families a list names, as a refusal spells them.
///
/// The whole phrase rather than the names alone, because the number is part of the grammar:
/// one family is *the fat family* and two are *the fat and exfat families*, and a message
/// that appended a fixed word to a list would say one of the two wrongly.
fn families(names: &[&str]) -> String {
    match names {
        [one] => format!("the {one} family"),
        [rest @ .., last] => format!("the {} and {last} families", rest.join(", ")),
        [] => String::new(),
    }
}

/// `ferrosys help [COMMAND]`: the tool's own help, or the help of the one subcommand named.
///
/// A word that is no subcommand is refused as one typed first would be, and so is anything
/// after the topic: answering with the general help would be answering a question other than
/// the one asked.
fn help(args: &mut Args) -> Result<Command, UsageError> {
    const CMD: &str = "help";
    let topic = match args.next()? {
        None => Topic::General,
        Some(Arg::Positional(name)) => match name.to_str() {
            Some("format") => Topic::Format,
            Some("inspect") => Topic::Inspect,
            Some("extract") => Topic::Extract,
            Some("detect") => Topic::Detect,
            Some("identity") => Topic::Identity,
            _ => {
                return Err(UsageError::UnknownCommand(os::shown(&name)));
            }
        },
        Some(Arg::Long(name, _)) => {
            return Err(UsageError::UnknownFlag {
                command: CMD,
                flag: format!("--{name}"),
            });
        }
        Some(Arg::Short(letter, _)) => {
            return Err(UsageError::UnknownFlag {
                command: CMD,
                flag: format!("-{letter}"),
            });
        }
    };
    match args.next()? {
        None => Ok(Command::Help(topic)),
        Some(Arg::Positional(value)) => Err(UsageError::UnexpectedArgument {
            command: CMD,
            value: os::shown(&value),
        }),
        Some(Arg::Long(name, _)) => Err(UsageError::UnknownFlag {
            command: CMD,
            flag: format!("--{name}"),
        }),
        Some(Arg::Short(letter, _)) => Err(UsageError::UnknownFlag {
            command: CMD,
            flag: format!("-{letter}"),
        }),
    }
}

/// `ferrosys format [options] OUT`.
fn format(args: &mut Args, source_date_epoch: Option<OsString>) -> Result<Command, UsageError> {
    const CMD: &str = "format";
    let mut out: Option<PathBuf> = None;
    let mut size: Option<u64> = None;
    // Whether the size is to be found from the contents (`--size auto`) rather than named.
    let mut fit = false;
    let mut slack: Option<Slack> = None;
    let mut uuid: Option<[u8; 16]> = None;
    let mut volume_id: Option<u32> = None;
    let mut volume_serial: Option<u32> = None;
    // btrfs's five identifiers. Only the first is required — a filesystem with no id for
    // itself is nothing a caller can have meant — and the rest default to zero, which is a
    // legitimate value and an obviously unset one.
    let mut fsid: Option<[u8; 16]> = None;
    let mut metadata_uuid: Option<[u8; 16]> = None;
    let mut chunk_tree_uuid = [0u8; 16];
    let mut device_uuid = [0u8; 16];
    let mut subvolume_uuid = [0u8; 16];
    let mut sector_size: Option<u32> = None;
    let mut node_size: Option<u32> = None;
    let mut checksum = ferrosys::btrfs::DEFAULT_CHECKSUM;
    let mut metadata_profile = ferrosys::btrfs::DEFAULT_METADATA_PROFILE;
    let mut data_profile = ferrosys::btrfs::DEFAULT_DATA_PROFILE;
    let mut subvolumes: Vec<SubvolumeRequest> = Vec::new();
    let mut default_subvolume: Option<Vec<u8>> = None;
    // APFS's: the container's identifier, required like every family's, and its volumes, of
    // which at least one is.
    let mut container_uuid: Option<[u8; 16]> = None;
    let mut apfs_volumes: Vec<ApfsVolumeRequest> = Vec::new();
    let mut root_snapshot: Option<RootSnapshot> = None;
    let mut volume_group: Option<VolumeGroup> = None;
    let mut volume_dirs: Vec<(u32, PathBuf)> = Vec::new();
    let mut firmlinks: Option<PathBuf> = None;
    let mut profile = ReleaseProfile::default();
    let mut formatted_by = ProgramName::default();
    let mut time: Option<i64> = None;
    let mut from_tar: Option<Stream> = None;
    let mut from_dir: Option<PathBuf> = None;
    let mut owner: Option<(u32, u32)> = None;
    // The family and everything only one family takes are composed once the whole line is
    // read (below), not applied in place as options arrive. So the base type (`-t`), the size
    // overrides, and the `-O` deltas take effect in a fixed order — type seeds, sizes
    // override, `-O` lists layer on last — rather than in the order they happen to appear.
    // This is the order `mke2fs -t … -O …` composes in, and it is what makes `-t`
    // position-independent for the family it names as much as for the features it seeds.
    let mut fs_type: Option<FsType> = None;
    let mut block_size: Option<u32> = None;
    let mut inode_size: Option<u16> = None;
    let mut feature_ops: Vec<OsString> = Vec::new();
    let mut errors = ErrorBehavior::default();
    let mut inodes = InodeCount::default();
    let mut reserved = ReservedRatio::default();
    // The label as typed. It is validated once the family is known: an ext label is sixteen
    // bytes of anything and a FAT label is eleven ASCII characters, so the same
    // argument is two different values and neither can be built before `-t` is read.
    let mut label: Option<Vec<u8>> = None;
    let mut grow: Option<GrowReservation> = None;
    let mut journal: Option<JournalSize> = None;
    let mut fixed_time: Option<i64> = None;
    let mut hash_version = HashVersion::default();
    let mut hash_signedness = HashSignedness::default();
    let mut hash_seed: Option<[u8; 16]> = None;
    let mut accepted_loss = AcceptedLoss::NONE;
    let mut synthesis = Synthesis::new();
    let mut json = false;
    let mut force = false;
    let mut dry_run = false;
    let mut write_manifest: Option<Stream> = None;
    let mut check_manifest: Option<PathBuf> = None;
    let mut digests: Vec<DigestAlgorithm> = Vec::new();
    // The arguments that ask for the image, as given, which a manifest records.
    let mut arguments: Vec<OsString> = Vec::new();
    // Every option seen that does not belong to every family, with the families it does
    // belong to, so naming one with another family's type is refused by name rather than
    // passed over. Recorded rather than checked on the spot, because `-t` may come after the
    // option it disqualifies.
    let mut family_only: Vec<(&'static str, &'static [&'static str])> = Vec::new();

    while let Some(arg) = args.next()? {
        // Whether this argument asks for something of the image, rather than of how the run
        // reports and what it writes beside it.
        let mut asks = true;
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                match name.as_str() {
                    "help" => {
                        Args::no_value(&flag, attached)?;
                        return Ok(Command::Help(Topic::Format));
                    }
                    // `auto` is the one value that is not a byte count: it asks for the
                    // size to be found from the contents rather than named. The two are one
                    // setting, so the last `--size` given wins whichever form it takes.
                    "size" => {
                        let value = args.value(&flag, attached)?;
                        if value == "auto" {
                            (size, fit) = (None, true);
                        } else {
                            size = Some(parse::size(&value).map_err(value_err(&flag))?);
                            fit = false;
                        }
                    }
                    "slack" => {
                        slack = Some(
                            parse::slack(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "uuid" => {
                        family_only.push(("--uuid", EXT));
                        uuid = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // A FAT volume's identity: a 32-bit serial number, not a 128-bit UUID.
                    // Each family names its own rather than one flag being truncated into
                    // whatever the format has room for.
                    "volume-id" => {
                        family_only.push(("--volume-id", FAT));
                        volume_id = Some(
                            parse::hex32(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // An exFAT volume's identity, a flag of its own: the field is
                    // `VolumeSerialNumber`, in a structure of this format, and FAT's `BS_VolID`
                    // is a field of another. The two have one width and are two fields.
                    "volume-serial" => {
                        family_only.push(("--volume-serial", EXFAT));
                        volume_serial = Some(
                            parse::hex32(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // btrfs's identity, a flag of its own: the field is `fsid`, of this format,
                    // and a filesystem carries four more identifiers beside it.
                    "fsid" => {
                        family_only.push(("--fsid", BTRFS));
                        fsid = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // The id every tree block is stamped with. Setting it is what makes the
                    // id a person sees changeable without rewriting every block, and it is
                    // what the feature bit recording that state follows from.
                    "metadata-uuid" => {
                        family_only.push(("--metadata-uuid", BTRFS));
                        metadata_uuid = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "chunk-tree-uuid" => {
                        family_only.push(("--chunk-tree-uuid", BTRFS));
                        chunk_tree_uuid = parse::hex16(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "device-uuid" => {
                        family_only.push(("--device-uuid", BTRFS));
                        device_uuid = parse::hex16(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "subvolume-uuid" => {
                        family_only.push(("--subvolume-uuid", BTRFS));
                        subvolume_uuid = parse::hex16(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    // The geometry a btrfs is planned at. The other families derive theirs
                    // from the volume's size and have nothing here.
                    "sector-size" => {
                        family_only.push(("--sector-size", BTRFS));
                        sector_size = parse::btrfs_block_size(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "node-size" => {
                        family_only.push(("--node-size", BTRFS));
                        node_size = parse::btrfs_block_size(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "checksum" => {
                        family_only.push(("--checksum", BTRFS));
                        checksum = parse::btrfs_checksum(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "metadata-profile" => {
                        family_only.push(("--metadata-profile", BTRFS));
                        metadata_profile = parse::btrfs_profile(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "data-profile" => {
                        family_only.push(("--data-profile", BTRFS));
                        data_profile = parse::btrfs_profile(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    // Which of the source's directories are subvolume roots. Repeatable and
                    // accumulating, because a filesystem has as many as the caller names and
                    // a last-one-wins setting would silently build one subvolume of several.
                    "subvol" => {
                        family_only.push(("--subvol", BTRFS));
                        subvolumes.push(
                            parse::subvolume(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // Which subvolume a mount told none resolves to, named by the path it was
                    // asked for rather than by the id it will be given — the id is decided
                    // while the tree is built and is not something a caller can know.
                    "default-subvol" => {
                        let value = args.value(&flag, attached)?;
                        family_only.push(("--default-subvol", BTRFS));
                        default_subvolume = Some(os::bytes(&value).to_vec());
                    }
                    // APFS's identity, a flag of its own: the field is the container
                    // superblock's, and every volume in it records an identifier of its own
                    // beside it, which `--volume` states.
                    "container-uuid" => {
                        family_only.push(("--container-uuid", APFS));
                        container_uuid = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // The volumes of an APFS container, in slot order. Repeatable and
                    // accumulating, as `--subvol` is: a container holds as many as the caller
                    // names.
                    "volume" => {
                        family_only.push(("--volume", APFS));
                        apfs_volumes.push(
                            parse::apfs_volume(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // The snapshot the first volume is formatted with and roots from. One
                    // volume holds the contents, so one snapshot of it is what a root needs.
                    "root-snapshot" => {
                        family_only.push(("--root-snapshot", APFS));
                        root_snapshot = Some(
                            parse::apfs_root_snapshot(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // Two volumes joined as a group, by slot: the System volume's, then the
                    // Data volume's.
                    "volume-group" => {
                        family_only.push(("--volume-group", APFS));
                        volume_group = Some(
                            parse::apfs_volume_group(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // A tree for a volume after the first, by slot. Repeatable, one per
                    // volume, as `--volume` is.
                    "volume-from-dir" => {
                        family_only.push(("--volume-from-dir", APFS));
                        volume_dirs.push(
                            parse::apfs_volume_dir(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "firmlinks" => {
                        family_only.push(("--firmlinks", APFS));
                        firmlinks = Some(PathBuf::from(args.value(&flag, attached)?));
                    }
                    "profile" => {
                        family_only.push(("--profile", APFS));
                        profile = parse::apfs_profile(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "formatted-by" => {
                        family_only.push(("--formatted-by", APFS));
                        formatted_by = parse::program_name(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "time" => {
                        family_only.push(("--time", TIMED));
                        time = Some(
                            parse::seconds(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "from-tar" => from_tar = Some(Stream::from_value(args.value(&flag, attached)?)),
                    "from-dir" => from_dir = Some(PathBuf::from(args.value(&flag, attached)?)),
                    "owner" => {
                        owner = Some(
                            parse::owner(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // The base type names the family and seeds whatever that family
                    // composes from. `--type` and `-t` name the same thing, and the last one
                    // given wins. `-O` and the size options layer on top of it when the
                    // feature set is composed below.
                    "type" => {
                        fs_type = Some(
                            parse::fs_type(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "block-size" => {
                        family_only.push(("--block-size", BLOCK_SIZED));
                        block_size = Some(
                            parse::count_u32(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "inode-size" => {
                        family_only.push(("--inode-size", EXT));
                        let v = parse::count_u32(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        inode_size = Some(u16::try_from(v).map_err(|_| UsageError::Value {
                            flag: flag.clone(),
                            source: ValueError::OutOfRange(v.to_string()),
                        })?);
                    }
                    // The two inode knobs share one setting, last one wins: `--inodes` names
                    // the count outright, `--bytes-per-inode` names the density it derives
                    // from. Either overrides the size-driven default.
                    "inodes" => {
                        family_only.push(("--inodes", EXT));
                        let count = parse::count_u32(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        inodes = InodeCount::Count(count);
                    }
                    "bytes-per-inode" => {
                        family_only.push(("--bytes-per-inode", EXT));
                        inodes = parse::bytes_per_inode(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "reserved-percent" => {
                        family_only.push(("--reserved-percent", EXT));
                        reserved = parse::reserved_percent(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    // A label is bytes, not text — an ext field holds sixteen of them and
                    // the reader reports whatever is there — so it is taken as the argument's
                    // bytes, as a path inside the image is. What fits is the family's
                    // question, asked once `-t` is known.
                    "label" => {
                        family_only.push(("--label", LABELLED));
                        let value = args.value(&flag, attached)?;
                        label = Some(os::bytes(&value).to_vec());
                    }
                    // Which properties of the source the build may lose. A FAT directory
                    // entry has no field for an owner, a mode, a symbolic link, a second
                    // name, a device number, or an extended attribute, so a tree carrying any
                    // of them is refused until the caller has said which may go. An ext
                    // filesystem stores an attribute's namespace as an index, so a tree
                    // carrying a name outside the indexed ones is refused the same way.
                    "accept-loss" => {
                        family_only.push(("--accept-loss", LOSSY));
                        accepted_loss = parse::accepted_loss(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    // The point a loss is measured against: what a read of the image would
                    // fill an owner and a mode with. A value that survives the round trip was
                    // not lost, so these are what make a root-owned, conventionally moded
                    // tree go into a FAT image faithfully.
                    "assume-owner" => {
                        family_only.push(("--assume-owner", FIDELITY));
                        let (uid, gid) = parse::owner(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        synthesis = synthesis.owner(uid, gid);
                    }
                    "assume-modes" => {
                        family_only.push(("--assume-modes", FIDELITY));
                        let (file, dir) = parse::modes(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        synthesis = synthesis.modes(file, dir);
                    }
                    "grow" => {
                        family_only.push(("--grow", EXT));
                        grow = Some(
                            parse::grow(&args.value(&flag, attached)?).map_err(value_err(&flag))?,
                        );
                    }
                    "journal" => {
                        family_only.push(("--journal", EXT));
                        journal = Some(
                            parse::journal(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "errors" => {
                        family_only.push(("--errors", EXT));
                        errors = parse::error_behavior(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "fixed-time" => {
                        family_only.push(("--fixed-time", EXT));
                        fixed_time = Some(
                            parse::seconds(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "hash" => {
                        family_only.push(("--hash", EXT));
                        hash_version = parse::hash_version(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "hash-signedness" => {
                        family_only.push(("--hash-signedness", EXT));
                        hash_signedness = parse::hash_signedness(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                    }
                    "hash-seed" => {
                        family_only.push(("--hash-seed", EXT));
                        hash_seed = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "json" => {
                        Args::no_value(&flag, attached)?;
                        json = true;
                        asks = false;
                    }
                    "force" => {
                        Args::no_value(&flag, attached)?;
                        force = true;
                        asks = false;
                    }
                    "dry-run" => {
                        Args::no_value(&flag, attached)?;
                        dry_run = true;
                    }
                    "manifest" => {
                        write_manifest = Some(Stream::from_value(args.value(&flag, attached)?));
                        asks = false;
                    }
                    "check-manifest" => {
                        let path = args.value(&flag, attached)?;
                        check_manifest = Some(file_alone(CMD, "--check-manifest", path)?);
                        asks = false;
                    }
                    "digest" => {
                        digests.extend(
                            parse::digests(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    _ => {
                        return Err(UsageError::UnknownFlag { command: CMD, flag });
                    }
                }
            }
            // `-O` and `-t` are read here but applied below, once the whole line is known:
            // the family's baseline seeds the set and every `-O` list layers on top, left to
            // right, so two `-O`s compose and the last element to name a feature wins. Which
            // baseline, and which vocabulary the names are written in, is the family's — so
            // neither can be resolved until `-t` has been read.
            Arg::Short('O', attached) => {
                family_only.push(("-O", FEATURES));
                feature_ops.push(args.value("-O", attached)?);
            }
            Arg::Short('t', attached) => {
                fs_type =
                    Some(parse::fs_type(&args.value("-t", attached)?).map_err(value_err("-t"))?);
            }
            Arg::Short('h', attached) => {
                Args::no_value("-h", attached)?;
                return Ok(Command::Help(Topic::Format));
            }
            Arg::Short(letter, _) => {
                return Err(UsageError::UnknownFlag {
                    command: CMD,
                    flag: format!("-{letter}"),
                });
            }
            Arg::Positional(value) => {
                if out.is_some() {
                    return Err(UsageError::UnexpectedArgument {
                        command: CMD,
                        value: os::shown(&value),
                    });
                }
                out = Some(file_alone(CMD, "the output", value)?);
            }
        }
        // The destination is positional, and so is never among what an option gave.
        let given = args.take_given();
        if asks {
            arguments.extend(given);
        }
    }

    // The family, and with it which of the options above apply at all. `-t` names it and
    // ext4 is what an unnamed one means.
    let fs_type = fs_type.unwrap_or_default();
    // The time comes from the option, or from SOURCE_DATE_EPOCH, and from nowhere else:
    // the tool does not read the clock, so an absent time is a missing input rather than
    // "now" — for the families whose format records an instant. For the family whose
    // format does not, the flag is refused below with the rest of `family_only`, and the
    // ambient variable is left unread: an input the format has no field for is not an
    // input this command is missing.
    let mut time_from_environment = None;
    let time = match time {
        Some(t) => Some(t),
        None if !TIMED.contains(&fs_type.family()) => None,
        None => match source_date_epoch {
            Some(v) => {
                let t = parse::seconds(&v).map_err(value_err("SOURCE_DATE_EPOCH"))?;
                time_from_environment = Some(v);
                Some(t)
            }
            None => {
                return Err(UsageError::MissingRequired {
                    command: CMD,
                    flag: "--time (or SOURCE_DATE_EPOCH)",
                });
            }
        },
    };
    // An option belonging to the family that was not named is refused rather than passed
    // over. Silently ignoring `--journal` on a FAT format would report a volume built the
    // way it was asked for when it was not.
    for (flag, family) in &family_only {
        if !family.contains(&fs_type.family()) {
            return Err(UsageError::FlagNotForFamily {
                flag,
                family: families(family),
                named: fs_type.name(),
            });
        }
    }
    // `--size auto` and a named size are one setting; `--slack` modifies only the first,
    // since a size that was named has no room to find.
    let size = match (size, fit) {
        (_, true) => Size::Fit(slack.unwrap_or_default()),
        (Some(bytes), false) => {
            if slack.is_some() {
                return Err(UsageError::SlackWithoutFit);
            }
            Size::Bytes(bytes)
        }
        (None, false) => {
            return Err(UsageError::MissingRequired {
                command: CMD,
                flag: "--size",
            });
        }
    };
    let out = out.ok_or(UsageError::MissingArgument {
        command: CMD,
        what: "output file",
    })?;
    // One source of contents, or none. Two would be a merge, which nothing here decides
    // the rules for.
    let contents = match (from_tar, from_dir) {
        (None, None) => None,
        (Some(stream), None) => Some(Contents::Tar(stream)),
        (None, Some(path)) => Some(Contents::Dir(path)),
        (Some(_), Some(_)) => return Err(UsageError::TwoSources),
    };
    // An archive carries its own ownership and an empty filesystem has nothing to own, so
    // an override with nothing to override is a mistake caught rather than ignored.
    if owner.is_some() && !matches!(contents, Some(Contents::Dir(_))) && volume_dirs.is_empty() {
        return Err(UsageError::OwnerWithoutDir);
    }
    // `--force` is about whether the destination is replaced, and `--dry-run` never writes one:
    // the run reports the plan and returns before the destination is touched. Together they
    // are a flag that decides nothing, refused for the same reason as every other inert
    // pairing — an accepted flag that changes nothing reads as one that worked.
    if force && dry_run {
        return Err(UsageError::ForceWithDryRun);
    }
    // A manifest records the image a run writes, so a run that writes none has nothing for
    // one to record or be held to.
    let manifest = match (write_manifest, check_manifest) {
        (None, None) => None,
        (Some(to), None) => Some(ManifestRequest::Write(to)),
        (None, Some(path)) => Some(ManifestRequest::Check(path)),
        (Some(_), Some(_)) => return Err(UsageError::TwoManifests),
    };
    if manifest.is_some() && dry_run {
        return Err(UsageError::ManifestWithDryRun);
    }
    if json && manifest == Some(ManifestRequest::Write(Stream::Std)) {
        return Err(UsageError::ManifestWithJson);
    }
    if manifest.is_none() && !digests.is_empty() {
        return Err(UsageError::DigestWithoutRecord {
            command: CMD,
            where_to: "--manifest or --check-manifest",
        });
    }
    // Now that the family is settled, build what only it takes.
    let target = match fs_type {
        FsType::Ext(profile) => {
            // Compose the feature set: the base profile seeds it (ext4 when no `-t` was
            // given), the size options override, and the `-O` lists layer on last, left to
            // right. A combination that must never reach disk is a request that cannot be
            // honoured, so it is refused here, by the name of the conflict, rather than deep
            // in the planner.
            let mut feature = profile.feature_set();
            if let Some(block_size) = block_size {
                feature.block_size = block_size;
            }
            if let Some(inode_size) = inode_size {
                feature.inode_size = inode_size;
            }
            for op in &feature_ops {
                feature = parse::features(feature, op).map_err(value_err("-O"))?;
            }
            feature.validate()?;
            // Each of the two sizes a structure a feature puts there, so without the feature it
            // would be accepted and decide nothing.
            if matches!(journal, Some(JournalSize::Blocks(_))) && !feature.has_journal() {
                return Err(UsageError::WithoutFeature {
                    option: "--journal N",
                    decides: "how large the journal is",
                    feature: "has_journal",
                });
            }
            if grow == Some(GrowReservation::Max) && !feature.has_resize_inode() {
                return Err(UsageError::WithoutFeature {
                    option: "--grow max",
                    decides: "how many descriptor blocks are reserved",
                    feature: "resize_inode",
                });
            }

            let uuid = uuid.ok_or(UsageError::MissingRequired {
                command: CMD,
                flag: "--uuid",
            })?;
            let volume_name = match &label {
                Some(bytes) => parse::label(bytes).map_err(value_err("--label"))?,
                None => [0u8; 16],
            };
            Target::Ext(Box::new(ExtTarget {
                uuid,
                feature,
                errors,
                inodes,
                reserved,
                volume_name,
                grow: grow.unwrap_or_default(),
                journal: journal.unwrap_or_default(),
                fixed_time: fixed_time.map(Timestamp::from_secs),
                hash_version,
                hash_signedness,
                // The seed defaults to the UUID's bytes: an identity the caller already
                // supplied, rather than one the tool would have to invent from a random
                // source it does not have.
                hash_seed: hash_seed.unwrap_or(uuid),
                accepted_loss,
            }))
        }
        FsType::Fat(request) => {
            let volume_id = volume_id.ok_or(UsageError::MissingRequired {
                command: CMD,
                flag: "--volume-id",
            })?;
            // An empty label is no label: the volume is formatted without one.
            let label = match &label {
                Some(bytes) if bytes.is_empty() => None,
                Some(bytes) => Some(parse::fat_label(bytes).map_err(value_err("--label"))?),
                None => None,
            };
            Target::Fat(FatTarget {
                request,
                volume_id,
                label,
                accepted_loss,
                synthesis,
            })
        }
        FsType::ExFat => {
            let volume_serial = volume_serial.ok_or(UsageError::MissingRequired {
                command: CMD,
                flag: "--volume-serial",
            })?;
            // An exFAT label is up to eleven UTF-16 code units, so the same bytes that make a
            // sixteen-byte ext field and an eleven-byte FAT one in the OEM character set are
            // a third value here — which is why a label is carried as the argument's bytes
            // until the family is known.
            let label = match &label {
                Some(bytes) => parse::exfat_label(bytes).map_err(value_err("--label"))?,
                // What an unnamed volume carries: the format writes the entry either way,
                // with a character count of zero.
                None => ExFatVolumeLabel::UNNAMED,
            };
            Target::ExFat(ExFatTarget {
                volume_serial,
                label,
                accepted_loss,
                synthesis,
            })
        }
        FsType::Btrfs => {
            let fsid = fsid.ok_or(UsageError::MissingRequired {
                command: CMD,
                flag: "--fsid",
            })?;
            // A btrfs label is bytes and the field records no encoding, so the argument's own
            // bytes are what reaches the superblock — which is a fourth answer to one question
            // and the reason a label is carried untyped until `-t` is read.
            let label = match &label {
                Some(bytes) => parse::btrfs_label(bytes).map_err(value_err("--label"))?,
                None => BtrfsVolumeLabel::UNNAMED,
            };
            // Two subvolumes sharing an identifier make a UUID tree with a repeated key, which
            // is a filesystem no driver expects and no checker accepts. Caught by the name the
            // caller typed rather than by the tree that came out of it.
            for (at, request) in subvolumes.iter().enumerate() {
                if let Some(other) = subvolumes[..at]
                    .iter()
                    .find(|earlier| earlier.uuid == request.uuid)
                {
                    return Err(UsageError::SubvolumeUuidRepeated {
                        uuid: crate::render::uuid(&request.uuid),
                        first: crate::render::printable(&other.path),
                        second: crate::render::printable(&request.path),
                    });
                }
            }
            // The words this crate writes when a caller names none, moved by each `-O` list
            // in turn. A combination the format does not define — a block-group tree without
            // the free-space tree it rests on, a feature nothing here writes — is refused by
            // the planner, which names the conflict; what is caught here is a *word* no
            // feature of this family goes by.
            let mut features = BtrfsFeatures {
                incompat: DEFAULT_INCOMPAT,
                compat_ro: DEFAULT_COMPAT_RO,
            };
            for op in &feature_ops {
                features = parse::features(features, op).map_err(value_err("-O"))?;
            }
            Target::Btrfs(Box::new(BtrfsTarget {
                fsid,
                // Normalized the way the library writes it: an id equal to the filesystem's
                // describes the one-id state, so the summary and receipt must not report a
                // distinct metadata id the image does not carry.
                metadata_uuid: metadata_uuid.filter(|uuid| *uuid != fsid),
                chunk_tree_uuid,
                device_uuid,
                subvolume_uuid,
                label,
                sector_size,
                node_size,
                checksum,
                metadata_profile,
                data_profile,
                features,
                subvolumes,
                default_subvolume,
            }))
        }
        FsType::Apfs => {
            let container_uuid = container_uuid.ok_or(UsageError::MissingRequired {
                command: CMD,
                flag: "--container-uuid",
            })?;
            // A container is formatted with at least one volume: it is the second transaction
            // that adds them, and a container without one has nothing a mount can open.
            if apfs_volumes.is_empty() {
                return Err(UsageError::MissingRequired {
                    command: CMD,
                    flag: "--volume",
                });
            }
            // Every identifier in a container is its own: the container's, each volume's and
            // the root snapshot's. Caught by the flags the caller typed, as two subvolumes
            // sharing one are.
            let mut identifiers = vec![("--container-uuid".to_string(), container_uuid)];
            for volume in &apfs_volumes {
                identifiers.push((format!("--volume {}", volume.name.as_str()), volume.uuid));
            }
            if let Some(snapshot) = &root_snapshot {
                identifiers.push((
                    format!("--root-snapshot {}", snapshot.name()),
                    snapshot.uuid(),
                ));
            }
            for (at, (second, uuid)) in identifiers.iter().enumerate() {
                if let Some((first, _)) = identifiers[..at].iter().find(|(_, u)| u == uuid) {
                    return Err(UsageError::IdentifierRepeated {
                        uuid: crate::render::uuid(uuid),
                        first: first.clone(),
                        second: second.clone(),
                    });
                }
            }
            if let Some(snapshot) = root_snapshot {
                apfs_volumes[0] = apfs_volumes[0].clone().root_snapshot(snapshot);
            }
            // A group joins two of the volumes the line names.
            if let Some(group) = volume_group {
                for slot in [group.system, group.data] {
                    if slot as usize >= apfs_volumes.len() {
                        return Err(UsageError::VolumeGroupSlot {
                            slot,
                            volumes: apfs_volumes.len(),
                        });
                    }
                }
                if group.system == group.data {
                    return Err(UsageError::VolumeGroupOneSlot { slot: group.system });
                }
            }
            // Each tree goes to a volume the line names and the first does not hold, once:
            // the first holds the tree --from-dir or --from-tar gives.
            for (i, (slot, _)) in volume_dirs.iter().enumerate() {
                if *slot == 0 {
                    return Err(UsageError::VolumeDirFirstSlot);
                }
                if *slot as usize >= apfs_volumes.len() {
                    return Err(UsageError::VolumeDirSlot {
                        slot: *slot,
                        volumes: apfs_volumes.len(),
                    });
                }
                if volume_dirs[..i].iter().any(|(earlier, _)| earlier == slot) {
                    return Err(UsageError::VolumeDirTwice { slot: *slot });
                }
            }
            if firmlinks.is_some() && volume_group.is_none() {
                return Err(UsageError::FirmlinksWithoutGroup);
            }
            let block_size = match block_size {
                Some(bytes) => parse::apfs_block_size(bytes).map_err(value_err("--block-size"))?,
                None => ApfsBlockSize::default(),
            };
            Target::Apfs(Box::new(ApfsTarget {
                container_uuid,
                volumes: apfs_volumes,
                block_size,
                profile,
                formatted_by,
                volume_group,
                volume_dirs,
                firmlinks,
            }))
        }
    };

    Ok(Command::Format(Box::new(FormatArgs {
        out,
        size,
        time: time.map(Timestamp::from_secs),
        contents,
        owner,
        json,
        force,
        dry_run,
        target,
        manifest,
        digests,
        arguments,
        source_date_epoch: time_from_environment,
    })))
}

/// `ferrosys inspect [options] IMAGE`.
fn inspect(args: &mut Args) -> Result<Command, UsageError> {
    const CMD: &str = "inspect";
    let mut image: Option<PathBuf> = None;
    let mut region = RegionOptions::default();
    let mut family: Option<Family> = None;
    let mut json = false;
    let mut sarif = false;
    let mut groups = false;
    let mut quick = false;
    let mut data = false;
    // Integrity by default: a filesystem is bad when its own bytes contradict each other —
    // a checksum that does not match what it covers — or when a structure the reader must
    // follow cannot be. That is the line between a filesystem that is sound and one that
    // is not.
    //
    // The threshold below it, `conformance`, means something else: valid ext4, but not the
    // form *this* tool writes. A filesystem another formatter made is exactly that, and it
    // is not thereby broken. Faulting it would make `inspect` a check on its own output
    // rather than on ext4, so `conformance` is an opt-in self-check and not the default.
    let mut fail_on = Some(Severity::Integrity);
    // Whether the threshold above was *asked for*, which the value alone cannot say: the
    // default and an explicit `--fail-on integrity` are the same `Some(Integrity)`. The
    // pairing check below needs to tell them apart, because refusing the default would refuse
    // every `--quick` run there is.
    let mut fail_on_given = false;
    let mut choice = FamilyChoice::default();

    while let Some(arg) = args.next()? {
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                match name.as_str() {
                    "help" => {
                        Args::no_value(&flag, attached)?;
                        return Ok(Command::Help(Topic::Inspect));
                    }
                    name if FamilyChoice::is_one(name) => {
                        choice.take(args, name, &flag, attached)?;
                    }
                    "offset" | "length" | "partition" | "block-size" => {
                        region.take(args, &name, &flag, attached)?;
                    }
                    "fail-on" => {
                        fail_on = parse::fail_on(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        fail_on_given = true;
                    }
                    "json" => {
                        Args::no_value(&flag, attached)?;
                        json = true;
                    }
                    "sarif" => {
                        Args::no_value(&flag, attached)?;
                        sarif = true;
                    }
                    "groups" => {
                        Args::no_value(&flag, attached)?;
                        groups = true;
                    }
                    "quick" => {
                        Args::no_value(&flag, attached)?;
                        quick = true;
                    }
                    "data" => {
                        Args::no_value(&flag, attached)?;
                        data = true;
                    }
                    _ => {
                        return Err(UsageError::UnknownFlag { command: CMD, flag });
                    }
                }
            }
            Arg::Short('t', attached) => {
                family =
                    Some(parse::family(&args.value("-t", attached)?).map_err(value_err("-t"))?);
            }
            Arg::Short('h', attached) => {
                Args::no_value("-h", attached)?;
                return Ok(Command::Help(Topic::Inspect));
            }
            Arg::Short(letter, _) => {
                return Err(UsageError::UnknownFlag {
                    command: CMD,
                    flag: format!("-{letter}"),
                });
            }
            Arg::Positional(value) => {
                if image.is_some() {
                    return Err(UsageError::UnexpectedArgument {
                        command: CMD,
                        value: os::shown(&value),
                    });
                }
                image = Some(PathBuf::from(value));
            }
        }
    }

    let image = image.ok_or(UsageError::MissingArgument {
        command: CMD,
        what: "image",
    })?;
    // SARIF is a findings dialect: it projects the scan, not the description JSON and text
    // report. So it selects a different output format from --json, it needs the scan
    // --quick would skip, and it has nowhere to render the group table --groups asks for.
    // The last is refused rather than ignored for the same reason as the first two: an
    // accepted flag that changes nothing reads as one that worked, and here it would also
    // let a descriptor read error abort a run before any SARIF was emitted — the inert
    // flag suppressing the very document the caller asked for.
    if sarif && json {
        return Err(UsageError::SarifWithJson);
    }
    if sarif && quick {
        return Err(UsageError::SarifWithQuick);
    }
    if sarif && groups {
        return Err(UsageError::SarifWithGroups);
    }
    // `--fail-on` is a verdict on the scan, and `--quick` is the flag that skips the scan.
    // Together they are a gate that looks armed and cannot fire: a CI step reading
    // `--quick --fail-on structural` exits zero on a filesystem whose bytes are destroyed.
    // That is the one inert pairing with a consequence, so it is refused like the rest.
    if quick && fail_on_given {
        return Err(UsageError::FailOnWithQuick);
    }
    // The same shape: `--data` asks the scan to read more, and there is no scan for it to
    // widen. Accepted together it would read as a data check that passed.
    if quick && data {
        return Err(UsageError::DataWithQuick);
    }
    Ok(Command::Inspect(InspectArgs {
        image,
        region: region.region(CMD)?,
        block_size: region.block_size,
        family,
        json,
        sarif,
        groups,
        quick,
        data,
        fail_on,
        choice,
    }))
}

/// `ferrosys detect [options] IMAGE`.
fn detect(args: &mut Args) -> Result<Command, UsageError> {
    const CMD: &str = "detect";
    let mut image: Option<PathBuf> = None;
    let mut region = RegionOptions::default();
    let mut family: Option<Family> = None;
    let mut json = false;

    while let Some(arg) = args.next()? {
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                match name.as_str() {
                    "help" => {
                        Args::no_value(&flag, attached)?;
                        return Ok(Command::Help(Topic::Detect));
                    }
                    "offset" | "length" | "partition" | "block-size" => {
                        region.take(args, &name, &flag, attached)?;
                    }
                    "json" => {
                        Args::no_value(&flag, attached)?;
                        json = true;
                    }
                    _ => {
                        return Err(UsageError::UnknownFlag { command: CMD, flag });
                    }
                }
            }
            Arg::Short('t', attached) => {
                family =
                    Some(parse::family(&args.value("-t", attached)?).map_err(value_err("-t"))?);
            }
            Arg::Short('h', attached) => {
                Args::no_value("-h", attached)?;
                return Ok(Command::Help(Topic::Detect));
            }
            Arg::Short(letter, _) => {
                return Err(UsageError::UnknownFlag {
                    command: CMD,
                    flag: format!("-{letter}"),
                });
            }
            Arg::Positional(value) => {
                if image.is_some() {
                    return Err(UsageError::UnexpectedArgument {
                        command: CMD,
                        value: os::shown(&value),
                    });
                }
                image = Some(PathBuf::from(value));
            }
        }
    }

    let image = image.ok_or(UsageError::MissingArgument {
        command: CMD,
        what: "image",
    })?;
    Ok(Command::Detect(DetectArgs {
        image,
        region: region.region(CMD)?,
        block_size: region.block_size,
        family,
        json,
    }))
}

/// `ferrosys identity [options] IMAGE`.
fn identity(args: &mut Args) -> Result<Command, UsageError> {
    const CMD: &str = "identity";
    let mut image: Option<PathBuf> = None;
    let mut region = RegionOptions::default();
    let mut family: Option<Family> = None;
    let mut uuid: Option<[u8; 16]> = None;
    let mut volume_name: Option<[u8; 16]> = None;
    let mut set_checksum_seed = false;
    let mut json = false;

    while let Some(arg) = args.next()? {
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                match name.as_str() {
                    "help" => {
                        Args::no_value(&flag, attached)?;
                        return Ok(Command::Help(Topic::Identity));
                    }
                    "offset" | "length" | "partition" | "block-size" => {
                        region.take(args, &name, &flag, attached)?;
                    }
                    "uuid" => {
                        uuid = Some(
                            parse::hex16(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    // The label is the argument's bytes, as it is for a format: a label is
                    // a byte field on disk rather than text.
                    "label" => {
                        let value = args.value(&flag, attached)?;
                        volume_name =
                            Some(parse::label(os::bytes(&value)).map_err(value_err(&flag))?);
                    }
                    "set-checksum-seed" => {
                        Args::no_value(&flag, attached)?;
                        set_checksum_seed = true;
                    }
                    "json" => {
                        Args::no_value(&flag, attached)?;
                        json = true;
                    }
                    _ => {
                        return Err(UsageError::UnknownFlag { command: CMD, flag });
                    }
                }
            }
            Arg::Short('t', attached) => {
                family =
                    Some(parse::family(&args.value("-t", attached)?).map_err(value_err("-t"))?);
            }
            Arg::Short('h', attached) => {
                Args::no_value("-h", attached)?;
                return Ok(Command::Help(Topic::Identity));
            }
            Arg::Short(letter, _) => {
                return Err(UsageError::UnknownFlag {
                    command: CMD,
                    flag: format!("-{letter}"),
                });
            }
            Arg::Positional(value) => {
                if image.is_some() {
                    return Err(UsageError::UnexpectedArgument {
                        command: CMD,
                        value: os::shown(&value),
                    });
                }
                image = Some(PathBuf::from(value));
            }
        }
    }

    let image = image.ok_or(UsageError::MissingArgument {
        command: CMD,
        what: "image",
    })?;
    // Ext is the one family this command rewrites, so naming another asks for something it
    // does not do, whatever the image holds.
    if let Some(family) = family
        && family != Family::Ext
    {
        return Err(UsageError::IdentityOfAnother {
            family: family.as_str(),
        });
    }
    // A run that would write nothing is a command line that meant to say something and
    // did not, so it is a usage error rather than a silent success.
    if uuid.is_none() && volume_name.is_none() && !set_checksum_seed {
        return Err(UsageError::MissingRequired {
            command: CMD,
            flag: "--uuid, --label, or --set-checksum-seed",
        });
    }
    Ok(Command::Identity(IdentityArgs {
        image,
        region: region.region(CMD)?,
        block_size: region.block_size,
        named_ext: family.is_some(),
        uuid,
        volume_name,
        set_checksum_seed,
        json,
    }))
}

/// The one node a pair of options asks for, by path or by number, and a refusal where both do.
fn one_target(path: Option<Vec<u8>>, inode: Option<InodeId>) -> Result<Option<Asked>, UsageError> {
    match (path, inode) {
        (None, None) => Ok(None),
        (Some(path), None) => Ok(Some(Asked::Path(path))),
        (None, Some(inode)) => Ok(Some(Asked::Inode(inode))),
        (Some(_), Some(_)) => Err(UsageError::ExtractMode),
    }
}

/// `ferrosys extract [options] IMAGE`.
fn extract(args: &mut Args) -> Result<Command, UsageError> {
    const CMD: &str = "extract";
    let mut image: Option<PathBuf> = None;
    let mut region = RegionOptions::default();
    let mut family: Option<Family> = None;
    let mut to_tar: Option<Stream> = None;
    let mut to_dir: Option<PathBuf> = None;
    let mut skip_privileged = false;
    let mut skip_unsupported = false;
    let mut cat: Option<Vec<u8>> = None;
    let mut cat_inode: Option<InodeId> = None;
    let mut stat: Option<Vec<u8>> = None;
    let mut stat_inode: Option<InodeId> = None;
    let mut list = false;
    let mut list_inode: Option<InodeId> = None;
    let mut json = false;
    let mut bodyfile = false;
    let mut write_manifest: Option<Stream> = None;
    let mut check_manifest: Option<PathBuf> = None;
    let mut max_file_bytes: Option<u64> = None;
    let mut max_total_bytes: Option<u64> = None;
    let mut atomic = false;
    let mut force = false;
    let mut strict = false;
    let mut deleted = false;
    let mut unreached = false;
    let mut lost_names = false;
    let mut bad_ranges: Option<PathBuf> = None;
    let mut paths_from: Option<Stream> = None;
    let mut synthesis = Synthesis::new();
    let mut assumed = false;
    let mut choice = FamilyChoice::default();
    let mut digests: Vec<DigestAlgorithm> = Vec::new();
    // The arguments that ask for the read, as given, which a manifest records.
    let mut arguments: Vec<OsString> = Vec::new();

    while let Some(arg) = args.next()? {
        // Whether this argument asks for something of the read, rather than saying where its
        // manifest goes.
        let mut asks = true;
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                match name.as_str() {
                    "help" => {
                        Args::no_value(&flag, attached)?;
                        return Ok(Command::Help(Topic::Extract));
                    }
                    "manifest" => {
                        write_manifest = Some(Stream::from_value(args.value(&flag, attached)?));
                        asks = false;
                    }
                    "check-manifest" => {
                        let path = args.value(&flag, attached)?;
                        check_manifest = Some(file_alone(CMD, "--check-manifest", path)?);
                        asks = false;
                    }
                    "force" => {
                        Args::no_value(&flag, attached)?;
                        force = true;
                        asks = false;
                    }
                    "bodyfile" => {
                        Args::no_value(&flag, attached)?;
                        bodyfile = true;
                    }
                    "digest" => {
                        digests.extend(
                            parse::digests(&args.value(&flag, attached)?)
                                .map_err(value_err(&flag))?,
                        );
                    }
                    "offset" | "length" | "partition" | "block-size" => {
                        region.take(args, &name, &flag, attached)?;
                    }
                    name if FamilyChoice::is_one(name) => {
                        choice.take(args, name, &flag, attached)?;
                    }
                    // What `inspect` does not take, since it reports no file's times.
                    "clock-zone" => {
                        let zone = parse::clock_zone(&args.value(&flag, attached)?);
                        choice.clock_zone = Some(zone.map_err(value_err(&flag))?);
                    }
                    "clock-error" => {
                        let error = parse::clock_error(&args.value(&flag, attached)?);
                        choice.clock_error = Some(error.map_err(value_err(&flag))?);
                    }
                    "to-tar" => to_tar = Some(Stream::from_value(args.value(&flag, attached)?)),
                    "to-dir" => to_dir = Some(PathBuf::from(args.value(&flag, attached)?)),
                    "skip-privileged" => {
                        Args::no_value(&flag, attached)?;
                        skip_privileged = true;
                    }
                    "skip-unsupported" => {
                        Args::no_value(&flag, attached)?;
                        skip_unsupported = true;
                    }
                    // A path inside the image is a byte string, not text: it is taken as
                    // the bytes the argument holds, and never rendered through a
                    // character encoding on the way in.
                    "cat" => {
                        let value = args.value(&flag, attached)?;
                        cat = Some(os::bytes(&value).to_vec());
                    }
                    // A path inside the image, taken as bytes for the same reason `--cat`'s
                    // is: a name in a filesystem is a byte string, not text.
                    "stat" => {
                        let value = args.value(&flag, attached)?;
                        stat = Some(os::bytes(&value).to_vec());
                    }
                    "cat-inode" | "stat-inode" | "list-inode" => {
                        let inode = parse::inode(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        match name.as_str() {
                            "cat-inode" => cat_inode = Some(inode),
                            "stat-inode" => stat_inode = Some(inode),
                            _ => list_inode = Some(inode),
                        }
                    }
                    "max-file-bytes" => {
                        max_file_bytes = Some(
                            parse::size(&args.value(&flag, attached)?).map_err(value_err(&flag))?,
                        );
                    }
                    "max-total-bytes" => {
                        max_total_bytes = Some(
                            parse::size(&args.value(&flag, attached)?).map_err(value_err(&flag))?,
                        );
                    }
                    "list" => {
                        Args::no_value(&flag, attached)?;
                        list = true;
                    }
                    "json" => {
                        Args::no_value(&flag, attached)?;
                        json = true;
                    }
                    "atomic" => {
                        Args::no_value(&flag, attached)?;
                        atomic = true;
                    }
                    "strict" => {
                        Args::no_value(&flag, attached)?;
                        strict = true;
                    }
                    "deleted" => {
                        Args::no_value(&flag, attached)?;
                        deleted = true;
                    }
                    "unreached" => {
                        Args::no_value(&flag, attached)?;
                        unreached = true;
                    }
                    "lost-names" => {
                        Args::no_value(&flag, attached)?;
                        lost_names = true;
                    }
                    "bad-ranges" => {
                        let path = args.value(&flag, attached)?;
                        bad_ranges = Some(file_alone(CMD, "--bad-ranges", path)?);
                    }
                    "paths-from" => {
                        paths_from = Some(Stream::from_value(args.value(&flag, attached)?));
                    }
                    // What to assume where the filesystem records nothing. Named "assume"
                    // rather than "set", because a value here never overrides what an image
                    // does hold.
                    "assume-owner" => {
                        let (uid, gid) = parse::owner(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        synthesis = synthesis.owner(uid, gid);
                        assumed = true;
                    }
                    "assume-modes" => {
                        let (file, dir) = parse::modes(&args.value(&flag, attached)?)
                            .map_err(value_err(&flag))?;
                        synthesis = synthesis.modes(file, dir);
                        assumed = true;
                    }
                    _ => {
                        return Err(UsageError::UnknownFlag { command: CMD, flag });
                    }
                }
            }
            Arg::Short('t', attached) => {
                family =
                    Some(parse::family(&args.value("-t", attached)?).map_err(value_err("-t"))?);
            }
            Arg::Short('h', attached) => {
                Args::no_value("-h", attached)?;
                return Ok(Command::Help(Topic::Extract));
            }
            Arg::Short(letter, _) => {
                return Err(UsageError::UnknownFlag {
                    command: CMD,
                    flag: format!("-{letter}"),
                });
            }
            Arg::Positional(value) => {
                if image.is_some() {
                    return Err(UsageError::UnexpectedArgument {
                        command: CMD,
                        value: os::shown(&value),
                    });
                }
                image = Some(PathBuf::from(value));
            }
        }
        // The image is positional, and so is never among what an option gave.
        let given = args.take_given();
        if asks {
            arguments.extend(given);
        }
    }

    let image = image.ok_or(UsageError::MissingArgument {
        command: CMD,
        what: "image",
    })?;
    // A manifest is written or held to, and one run does one of those.
    let manifest = match (write_manifest, check_manifest) {
        (None, None) => None,
        (Some(to), None) => Some(ManifestRequest::Write(to)),
        (None, Some(path)) => Some(ManifestRequest::Check(path)),
        (Some(_), Some(_)) => return Err(UsageError::ExtractMode),
    };
    // A listing is a line per name, a JSON document, or a body file, and one of the three.
    if bodyfile && !list && list_inode.is_none() {
        return Err(UsageError::BodyfileWithoutList);
    }
    if bodyfile && json {
        return Err(UsageError::BodyfileWithJson);
    }
    let form = match (json, bodyfile) {
        (true, _) => Listing::Json,
        (false, true) => Listing::Bodyfile {
            md5: !digests.is_empty(),
        },
        (false, false) => Listing::Text,
    };
    let cat = one_target(cat, cat_inode)?;
    let stat = one_target(stat, stat_inode)?;
    if list && list_inode.is_some() {
        return Err(UsageError::ExtractMode);
    }
    let list = list || list_inode.is_some();
    // Exactly one artifact per run: the standard output carries a tar stream, a file's
    // bytes, one path's metadata, or a listing, or the run writes a manifest or holds the
    // image to one, and the tool is told which.
    let mode = match (to_tar, to_dir, cat, stat, list, manifest) {
        (None, None, None, None, false, None) if lost_names => ExtractMode::LostNames { json },
        _ if lost_names => return Err(UsageError::ExtractMode),
        (Some(stream), None, None, None, false, None) => ExtractMode::ToTar(stream),
        (None, Some(path), None, None, false, None) => ExtractMode::ToDir {
            path,
            skip_privileged,
            skip_unsupported,
        },
        (None, None, Some(target), None, false, None) => ExtractMode::Cat(target),
        (None, None, None, Some(target), false, None) => ExtractMode::Stat { target, json },
        (None, None, None, None, true, None) => ExtractMode::List {
            form,
            inode: list_inode,
        },
        (None, None, None, None, false, Some(request)) => ExtractMode::Manifest(request),
        _ => return Err(UsageError::ExtractMode),
    };
    // `--skip-privileged` is about the parts of a tree only a privileged process can write,
    // so it belongs to the mode that writes one. Accepting it elsewhere would promise
    // something no other mode does.
    if skip_privileged && !matches!(mode, ExtractMode::ToDir { .. }) {
        return Err(UsageError::SkipPrivilegedWithoutDir);
    }
    // And `--skip-unsupported` is about what a destination directory will hold. An archive
    // holds every name and attribute a tree carries, so there is nothing for it to skip.
    if skip_unsupported && !matches!(mode, ExtractMode::ToDir { .. }) {
        return Err(UsageError::SkipUnsupportedWithoutDir);
    }
    // JSON is a rendering of a report, so it goes with the two modes that produce one. A
    // tar stream and a file's bytes are not reports and have no JSON form.
    if json
        && !matches!(
            mode,
            ExtractMode::List { .. } | ExtractMode::Stat { .. } | ExtractMode::LostNames { .. }
        )
    {
        return Err(UsageError::JsonWithoutReport);
    }
    // A digest is recorded by a manifest, or by a body file, which has a field for the MD5 and
    // for no other.
    match mode {
        _ if digests.is_empty() => {}
        ExtractMode::Manifest(_) => {}
        ExtractMode::List {
            form: Listing::Bodyfile { .. },
            ..
        } => {
            if digests.iter().any(|&d| d != DigestAlgorithm::Md5) {
                return Err(UsageError::BodyfileDigest);
            }
        }
        _ => {
            return Err(UsageError::DigestWithoutRecord {
                command: CMD,
                where_to: "--manifest, --check-manifest or --list --bodyfile",
            });
        }
    }
    // The budget is of what a whole tree is written out or read as: its files' content and its
    // attributes' values. A manifest reads every file and writes every attribute, and a body
    // file holding MD5s reads every file. A listing that reads none, one path's description and
    // one file's bytes take neither sum.
    if max_total_bytes.is_some()
        && !matches!(
            mode,
            ExtractMode::ToTar(_)
                | ExtractMode::ToDir { .. }
                | ExtractMode::List {
                    form: Listing::Json | Listing::Bodyfile { md5: true },
                    ..
                }
                | ExtractMode::Manifest(_)
        )
    {
        return Err(UsageError::TotalBytesWithoutTree);
    }
    // The cap on a file is of a file that is read, which a listing and a description do not do.
    if max_file_bytes.is_some()
        && matches!(
            mode,
            ExtractMode::Stat { .. }
                | ExtractMode::LostNames { .. }
                | ExtractMode::List {
                    form: Listing::Text | Listing::Json | Listing::Bodyfile { md5: false },
                    ..
                }
        )
    {
        return Err(UsageError::FileBytesWithoutFile);
    }
    // An assumed owner or mode is reported or written beside a file, and one file's bytes have
    // neither, and nor has a name that is all there is of one.
    if assumed && matches!(mode, ExtractMode::Cat(_) | ExtractMode::LostNames { .. }) {
        return Err(UsageError::AssumedWithoutMetadata);
    }
    // So with a clock, which is of an entry's times.
    if let Some(option) = choice.clock_option()
        && matches!(mode, ExtractMode::Cat(_))
    {
        return Err(UsageError::ClockWithoutTimes { option });
    }
    // `--atomic` is about what a destination holds when a run fails part-way, so it needs
    // a destination. Every other mode writes to the standard output, which has no rename
    // to make it whole, and accepting the flag there would promise something the run
    // cannot do.
    if atomic && !matches!(mode, ExtractMode::ToTar(Stream::File(_))) {
        return Err(UsageError::AtomicWithoutFile);
    }
    // `--force` is about a file already where a manifest goes. It decides nothing of where the
    // other modes write, and a run held to a manifest writes none.
    if force
        && !matches!(
            mode,
            ExtractMode::Manifest(ManifestRequest::Write(Stream::File(_)))
        )
    {
        return Err(UsageError::ForceWithoutManifest);
    }
    // `--deleted` reads every deleted entry the volume holds, and no path names one: the name
    // a deleted entry held is not one a path resolves.
    if deleted && matches!(mode, ExtractMode::Cat(_) | ExtractMode::Stat { .. }) {
        return Err(UsageError::DeletedWithPath);
    }
    if matches!(mode, ExtractMode::LostNames { .. })
        && (deleted || unreached || paths_from.is_some())
    {
        return Err(UsageError::LostNamesWithTree);
    }
    // A list of paths is of a tree, and these name the one node they are of.
    if paths_from.is_some()
        && matches!(
            mode,
            ExtractMode::Cat(_)
                | ExtractMode::Stat { .. }
                | ExtractMode::List { inode: Some(_), .. }
        )
    {
        return Err(UsageError::PathsWithoutTree);
    }
    if unreached && deleted {
        return Err(UsageError::UnreachedWithDeleted);
    }
    // A number names an inode whether or not a path reaches it, and the filesystem's own tree
    // answers it.
    if unreached
        && matches!(
            mode,
            ExtractMode::Cat(Asked::Inode(_))
                | ExtractMode::Stat {
                    target: Asked::Inode(_),
                    ..
                }
                | ExtractMode::List { inode: Some(_), .. }
        )
    {
        return Err(UsageError::UnreachedWithInode);
    }

    Ok(Command::Extract(ExtractArgs {
        image,
        strict,
        region: region.region(CMD)?,
        block_size: region.block_size,
        family,
        mode,
        max_file_bytes,
        force,
        arguments,
        max_total_bytes,
        atomic,
        synthesis,
        choice,
        digests,
        deleted,
        unreached,
        bad_ranges,
        paths_from,
    }))
}

#[cfg(test)]
mod tests {
    /// A path asked for by `--cat`.
    fn cat(path: &[u8]) -> ExtractMode {
        ExtractMode::Cat(Asked::Path(path.to_vec()))
    }

    #[test]
    fn lost_names_is_a_mode_of_its_own_and_goes_with_no_tree() {
        for (text, json) in [("--lost-names", false), ("--json --lost-names", true)] {
            match line(&format!("extract a.img --superblock 8192 {text}")) {
                Ok(Command::Extract(a)) => assert_eq!(a.mode, ExtractMode::LostNames { json }),
                other => panic!("{text}: {other:?}"),
            }
        }
        let refused =
            |more: &str| line(&format!("extract a.img --lost-names {more}")).expect_err("refused");
        for more in [
            "--list",
            "--to-tar -",
            "--cat /a",
            "--stat /a",
            "--manifest -",
        ] {
            assert_eq!(refused(more), UsageError::ExtractMode, "{more}");
        }
        for more in ["--deleted", "--unreached", "--paths-from x"] {
            assert_eq!(refused(more), UsageError::LostNamesWithTree, "{more}");
        }
        for (more, error) in [
            ("--bodyfile", UsageError::BodyfileWithoutList),
            ("--max-file-bytes 1M", UsageError::FileBytesWithoutFile),
            ("--max-total-bytes 1M", UsageError::TotalBytesWithoutTree),
            ("--assume-owner 1:1", UsageError::AssumedWithoutMetadata),
        ] {
            assert_eq!(refused(more), error, "{more}");
        }
    }

    #[test]
    fn a_list_of_paths_is_a_file_or_the_standard_input_and_goes_with_a_tree() {
        let list = |text: &str| match line(text) {
            Ok(Command::Extract(a)) => a.paths_from,
            other => panic!("expected extract, got {other:?}"),
        };
        assert_eq!(list("extract a.img --list"), None);
        assert_eq!(
            list("extract a.img --list --paths-from -"),
            Some(Stream::Std)
        );
        for mode in [
            "--list",
            "--list --json",
            "--to-tar -",
            "--manifest -",
            "--check-manifest m",
            "--deleted --list",
            "--unreached --list",
        ] {
            assert_eq!(
                list(&format!("extract a.img --paths-from=x {mode}")),
                Some(Stream::File("x".into())),
                "{mode}"
            );
        }
        for mode in [
            "--cat /a",
            "--stat /a",
            "--cat-inode 2",
            "--stat-inode 2",
            "--list-inode 2",
        ] {
            assert!(
                matches!(
                    line(&format!("extract a.img --paths-from x {mode}")),
                    Err(UsageError::PathsWithoutTree)
                ),
                "{mode}"
            );
        }
    }

    #[test]
    fn a_node_is_named_by_its_path_or_by_its_number() {
        let mode = |text: &str| match line(text).expect("parses") {
            Command::Extract(a) => a.mode,
            other => panic!("expected extract, got {other:?}"),
        };
        let plain = InodeId {
            subvolume: None,
            number: 12,
        };
        let within = InodeId {
            subvolume: Some(257),
            number: 12,
        };
        assert_eq!(
            mode("extract image.img --cat-inode 12"),
            ExtractMode::Cat(Asked::Inode(plain))
        );
        assert_eq!(
            mode("extract image.img --stat-inode 257:12 --json"),
            ExtractMode::Stat {
                target: Asked::Inode(within),
                json: true,
            }
        );
        assert_eq!(
            mode("extract image.img --list-inode 12 --bodyfile"),
            ExtractMode::List {
                form: Listing::Bodyfile { md5: false },
                inode: Some(plain),
            }
        );
        // A number written as it is reported, and one mode a run.
        for bad in [
            "/12",
            "-1",
            "+1",
            "0x10",
            "1:2:3",
            ":5",
            "5:",
            "",
            "99999999999999999999",
        ] {
            assert!(
                matches!(
                    line(&format!("extract image.img --stat-inode={bad}")),
                    Err(UsageError::Value { .. })
                ),
                "{bad}"
            );
        }
        for bad in [
            "extract image.img --cat /x --cat-inode 12",
            "extract image.img --stat /x --stat-inode 12",
            "extract image.img --list --list-inode 12",
            "extract image.img --cat-inode 12 --stat-inode 12",
        ] {
            assert_eq!(line(bad).unwrap_err(), UsageError::ExtractMode, "{bad}");
        }
    }

    /// What an extraction assumes where the filesystem records nothing.
    #[test]
    fn the_assume_flags_set_what_a_read_invents() {
        // Nothing named is the conservative default: owned by root, and never more
        // permissive than a plain file and a searchable directory.
        match line("extract image.img --list").expect("parses") {
            Command::Extract(a) => assert_eq!(a.synthesis, Synthesis::new()),
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract image.img --list --assume-owner 1000:100 --assume-modes 600:700")
            .expect("parses")
        {
            Command::Extract(a) => {
                assert_eq!(a.synthesis.uid, 1000);
                assert_eq!(a.synthesis.gid, 100);
                assert_eq!(a.synthesis.file_mode, 0o600);
                assert_eq!(a.synthesis.dir_mode, 0o700);
            }
            other => panic!("expected extract, got {other:?}"),
        }
        // A value neither flag can read is a usage error rather than a silent default,
        // since a default here decides what a whole tree is owned by.
        for bad in [
            "extract image.img --list --assume-owner 1000",
            "extract image.img --list --assume-modes 644",
            "extract image.img --list --assume-modes 10000:755",
        ] {
            assert!(line(bad).is_err(), "{bad} should be a usage error");
        }
    }

    use super::*;
    use ferrosys::Property;
    use ferrosys::ext::Profile;
    use ferrosys::fat::FatType;

    /// Parse a command line written as it would be typed.
    fn line(s: &str) -> Result<Command, UsageError> {
        let argv = s.split(' ').filter(|t| !t.is_empty()).map(OsString::from);
        parse(argv.collect(), None)
    }

    /// The `format` arguments a line parses to, for the cases that must parse.
    fn fmt(s: &str) -> FormatArgs {
        match line(s).expect("the line parses") {
            Command::Format(a) => *a,
            other => panic!("expected format, got {other:?}"),
        }
    }

    /// The ext half of a `format` line, for the cases that must reach the ext family.
    fn ext(s: &str) -> ExtTarget {
        match fmt(s).target {
            Target::Ext(target) => *target,
            other => panic!("expected an ext target, got {other:?}"),
        }
    }

    /// The FAT half of a `format` line, for the cases that must reach the FAT family.
    fn fat(s: &str) -> FatTarget {
        match fmt(s).target {
            Target::Fat(target) => target,
            other => panic!("expected a fat target, got {other:?}"),
        }
    }

    const UUID: &str = "f0e17055-0000-4000-8000-000000000000";
    const UUID_BYTES: [u8; 16] = [
        0xf0, 0xe1, 0x70, 0x55, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn format_takes_its_required_inputs() {
        let text = format!("format --size 512M --uuid {UUID} --time 1700000000 out.img");
        let a = fmt(&text);
        assert_eq!(a.out, PathBuf::from("out.img"));
        assert_eq!(a.size, Size::Bytes(512 << 20));
        assert_eq!(a.time, Some(Timestamp::from_secs(1_700_000_000)));
        assert_eq!(a.contents, None);
        assert_eq!(a.owner, None);
        assert!(!a.json);

        // Naming no type writes ext4, so the identity and the feature set are ext's.
        let target = ext(&text);
        assert_eq!(target.uuid, UUID_BYTES);
        // The hash seed defaults to the UUID: an identity the caller supplied, rather
        // than one the tool would have had to invent.
        assert_eq!(target.hash_seed, UUID_BYTES);
        assert_eq!(target.feature, FeatureSet::DEFAULT);
    }

    #[test]
    fn a_size_is_named_or_found_and_slack_belongs_to_the_second() {
        // `auto` is not a byte count and never becomes one here: the size it stands for is
        // decided by the library, from contents this parser never sees.
        let auto = fmt(&format!(
            "format --size auto --uuid {UUID} --time 1 --from-dir staging out.img"
        ));
        assert_eq!(auto.size, Size::Fit(Slack::None));

        for (value, want) in [
            ("20%", Slack::Share(2000)),
            ("1.5%", Slack::Share(150)),
            ("64M", Slack::Bytes(64 << 20)),
            ("0%", Slack::Share(0)),
        ] {
            let a = fmt(&format!(
                "format --size auto --slack {value} --uuid {UUID} --time 1 out.img"
            ));
            assert_eq!(a.size, Size::Fit(want), "--slack {value}");
        }

        // The two forms are one setting, so the last --size wins whichever form it takes.
        let named = fmt(&format!(
            "format --size auto --size 64M --uuid {UUID} --time 1 out.img"
        ));
        assert_eq!(named.size, Size::Bytes(64 << 20));
        let found = fmt(&format!(
            "format --size 64M --size auto --uuid {UUID} --time 1 out.img"
        ));
        assert_eq!(found.size, Size::Fit(Slack::None));

        // A named size has no room to find, so --slack over one is a mistake caught rather
        // than ignored — including when a later --size takes the `auto` away.
        for line_text in [
            format!("format --size 64M --slack 20% --uuid {UUID} --time 1 out.img"),
            format!("format --size auto --slack 20% --size 64M --uuid {UUID} --time 1 out.img"),
        ] {
            assert_eq!(
                line(&line_text).unwrap_err(),
                UsageError::SlackWithoutFit,
                "{line_text}"
            );
        }

        // A share past what the library will search for is refused by name.
        let over = format!("format --size auto --slack 95% --uuid {UUID} --time 1 out.img");
        assert!(
            matches!(
                line(&over),
                Err(UsageError::Value { ref flag, source: ValueError::OutOfRange(_) })
                    if flag == "--slack"
            ),
            "a 95% share should be out of range"
        );
        // And a value that is neither a percentage nor a byte count.
        let bad = format!("format --size auto --slack lots --uuid {UUID} --time 1 out.img");
        assert!(matches!(line(&bad), Err(UsageError::Value { .. })));
    }

    #[test]
    fn format_requires_the_inputs_the_bytes_depend_on() {
        for (line_text, missing) in [
            (
                "format --uuid f0e17055000040008000000000000000 --time 1 o.img",
                "--size",
            ),
            ("format --size 64M --time 1 o.img", "--uuid"),
        ] {
            match line(line_text) {
                Err(UsageError::MissingRequired { flag, .. }) => assert_eq!(flag, missing),
                other => panic!("expected {missing} to be required, got {other:?}"),
            }
        }
        // The time may come from the environment instead, and from nowhere else: there is
        // no clock to fall back on.
        let argv = "format --size 64M --uuid f0e17055000040008000000000000000 o.img";
        assert!(matches!(
            line(argv),
            Err(UsageError::MissingRequired { .. })
        ));
        let from_env = parse(
            argv.split(' ').map(OsString::from).collect(),
            Some(OsString::from("1700000000")),
        );
        match from_env.expect("SOURCE_DATE_EPOCH supplies the time") {
            Command::Format(a) => assert_eq!(a.time, Some(Timestamp::from_secs(1_700_000_000))),
            other => panic!("expected format, got {other:?}"),
        }
        // An option always wins over the environment.
        let both = parse(
            format!("format --size 64M --uuid {UUID} --time 42 o.img")
                .split(' ')
                .map(OsString::from)
                .collect(),
            Some(OsString::from("1700000000")),
        );
        match both.expect("parses") {
            Command::Format(a) => assert_eq!(a.time, Some(Timestamp::from_secs(42))),
            other => panic!("expected format, got {other:?}"),
        }
    }

    #[test]
    fn format_takes_one_source_of_contents() {
        let tar = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 --from-tar rootfs.tar out.img"
        ));
        assert_eq!(
            tar.contents,
            Some(Contents::Tar(Stream::File(PathBuf::from("rootfs.tar"))))
        );
        let dash = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 --from-tar - out.img"
        ));
        assert_eq!(dash.contents, Some(Contents::Tar(Stream::Std)));
        let dir = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 --from-dir staging out.img"
        ));
        assert_eq!(dir.contents, Some(Contents::Dir(PathBuf::from("staging"))));

        // Two sources would be a merge, and nothing here decides the rules for one.
        assert_eq!(
            line(&format!(
                "format --size 64M --uuid {UUID} --time 1 --from-tar r.tar --from-dir d out.img"
            ))
            .unwrap_err(),
            UsageError::TwoSources
        );
    }

    #[test]
    fn format_takes_an_ownership_override_for_a_walked_tree() {
        let a = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 --from-dir staging --owner 0:0 out.img"
        ));
        assert_eq!(a.owner, Some((0, 0)));
        let a = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 --from-dir staging --owner 1000:100 out.img"
        ));
        assert_eq!(a.owner, Some((1000, 100)));

        // An archive carries its own ownership and an empty filesystem has none to
        // override, so the option has nothing to apply to.
        for line_text in [
            format!("format --size 64M --uuid {UUID} --time 1 --owner 0:0 out.img"),
            format!(
                "format --size 64M --uuid {UUID} --time 1 --from-tar r.tar --owner 0:0 out.img"
            ),
        ] {
            assert_eq!(line(&line_text).unwrap_err(), UsageError::OwnerWithoutDir);
        }

        // Both halves are required, and each must fit the on-disk field.
        for bad in ["0", "0:", ":0", "root:root", "-1:0", "4294967296:0"] {
            assert!(
                matches!(
                    line(&format!(
                        "format --size 64M --uuid {UUID} --time 1 --from-dir d --owner {bad} out.img"
                    )),
                    Err(UsageError::Value {
                        source: ValueError::NotAnOwner(_),
                        ..
                    })
                ),
                "--owner {bad} should be a usage error"
            );
        }
    }

    #[test]
    fn format_folds_the_feature_options_together() {
        let a = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 --block-size 1024 \
             --inode-size 128 -O ^has_journal -O ^orphan_file,^metadata_csum_seed \
             -O ^metadata_csum out.img"
        ));
        assert_eq!(a.feature.block_size, 1024);
        assert_eq!(a.feature.inode_size, 128);
        assert!(!a.feature.has_journal());
        assert!(!a.feature.has_metadata_csum());
        // Two `-O` options compose: the second applies to what the first left.
        assert!(!a.feature.has_orphan_file());
        assert!(a.feature.has_extents(), "the rest of the profile is intact");
    }

    #[test]
    fn format_seeds_the_base_profile() {
        // Each `-t`/`--type` seeds the whole feature set from that profile's baseline.
        let ext2 = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 -t ext2 out.img"
        ));
        assert_eq!(ext2.feature, FeatureSet::EXT2);
        assert_eq!(Profile::of(ext2.feature), Profile::Ext2);
        let ext3 = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 --type ext3 out.img"
        ));
        assert_eq!(ext3.feature, FeatureSet::EXT3);
        // Naming no profile selects ext4, so the flag is an override rather than a
        // requirement.
        let ext4 = ext(&format!("format --size 64M --uuid {UUID} --time 1 out.img"));
        assert_eq!(ext4.feature, FeatureSet::DEFAULT);
        assert_eq!(Profile::of(ext4.feature), Profile::Ext4);
    }

    #[test]
    fn the_base_profile_seeds_and_o_layers_on_top_in_any_order() {
        // `-O` composes over the profile whichever came first on the line: the profile is
        // the base, the `-O` deltas layer on last. A journal over the ext2 baseline is ext3.
        let a = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 -t ext2 -O has_journal out.img"
        ));
        let b = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 -O has_journal -t ext2 out.img"
        ));
        assert_eq!(
            a.feature, b.feature,
            "the order of -t and -O does not matter"
        );
        assert_eq!(a.feature, FeatureSet::EXT3);
        assert_eq!(Profile::of(a.feature), Profile::Ext3);

        // The size options override the profile's baseline sizes, in any position.
        let sized = ext(&format!(
            "format --size 64M --uuid {UUID} --time 1 --block-size 1024 -t ext2 out.img"
        ));
        assert_eq!(sized.feature.block_size, 1024);
        assert_eq!(Profile::of(sized.feature), Profile::Ext2);

        // A name outside the family is a usage error, not a silent fallback.
        assert!(matches!(
            line(&format!(
                "format --size 64M --uuid {UUID} --time 1 -t ext5 out.img"
            )),
            Err(UsageError::Value { .. })
        ));
    }

    #[test]
    fn a_fat_format_takes_this_family_s_identity_and_its_label() {
        let a = fat("format --size 512M --volume-id 1A2B-3C4D --time 1 -t fat32 esp.img");
        assert_eq!(a.request, FatTypeRequest::Exactly(FatType::Fat32));
        assert_eq!(a.volume_id, 0x1a2b_3c4d);
        assert_eq!(a.label, None, "a volume with no label carries none");
        // Nothing may be lost until the caller has said what may.
        assert!(a.accepted_loss.is_empty());
        // The point a loss is measured against, at the conservative default: a root-owned
        // `0644`/`0755` tree survives, so nothing about it is lost.
        assert_eq!(a.synthesis, Synthesis::new());

        // The label goes through this family's own rules, which upper-case it into the
        // eleven bytes both places that store it hold.
        let named =
            fat("format --size 512M --volume-id 00000001 --time 1 -t fat32 --label esp e.img");
        assert_eq!(
            named.label.expect("a label was given").as_bytes(),
            b"ESP        "
        );
        // Twelve bytes is one more than the field holds, and it is refused rather than
        // truncated — the tool never writes a name the caller did not give it.
        assert!(matches!(
            line(
                "format --size 512M --volume-id 00000001 --time 1 -t fat32 --label ABCDEFGHIJKL e.img"
            ),
            Err(UsageError::Value {
                source: ValueError::NotAFatLabel(_),
                ..
            })
        ));
    }

    #[test]
    fn a_format_refuses_the_other_family_s_options_wherever_the_type_appears() {
        // Each family names its own identity, so neither flag reaches the other. The
        // refusal names the option and both families rather than reporting an unknown flag,
        // which would be wrong: the option exists.
        assert_eq!(
            line("format --size 512M --uuid f0e17055-0000-4000-8000-000000000000 --time 1 -t fat32 o.img")
                .unwrap_err(),
            UsageError::FlagNotForFamily {
                flag: "--uuid",
                family: "the ext family".to_string(),
                named: "fat32",
            }
        );
        assert_eq!(
            line(&format!(
                "format --size 512M --volume-id 00000001 --uuid {UUID} --time 1 out.img"
            ))
            .unwrap_err(),
            UsageError::FlagNotForFamily {
                flag: "--volume-id",
                family: "the fat family".to_string(),
                named: "ext4",
            }
        );

        // Position does not matter: the whole line is read before the family decides which
        // options applied, so `-t` disqualifies an option that came before it as well as
        // one that came after.
        for text in [
            "format --size 512M --volume-id 00000001 --time 1 -t fat32 --journal 4096 o.img",
            "format --size 512M --volume-id 00000001 --time 1 --journal 4096 -t fat32 o.img",
        ] {
            assert!(
                matches!(
                    line(text).unwrap_err(),
                    UsageError::FlagNotForFamily {
                        flag: "--journal",
                        ..
                    }
                ),
                "{text}"
            );
        }

        // And the identity each family does take is required, by its own name.
        assert_eq!(
            line("format --size 512M --time 1 -t fat32 o.img").unwrap_err(),
            UsageError::MissingRequired {
                command: "format",
                flag: "--volume-id",
            }
        );
        assert_eq!(
            line("format --size 512M --time 1 out.img").unwrap_err(),
            UsageError::MissingRequired {
                command: "format",
                flag: "--uuid",
            }
        );
    }

    #[test]
    fn a_fat_format_takes_the_losses_it_is_told_it_may_take() {
        let a = fat("format --size 512M --volume-id 00000001 --time 1 -t fat32 \
             --accept-loss ownership,permissions --assume-owner 1000:1000 \
             --assume-modes 600:700 o.img");
        assert!(a.accepted_loss.contains(Property::Ownership));
        assert!(a.accepted_loss.contains(Property::Permissions));
        assert!(
            !a.accepted_loss.contains(Property::Kind),
            "a symbolic link still stops the build"
        );
        // The synthesis is what a read would fill in, so naming it here is what makes the
        // two ends of a round trip agree about which values survived.
        assert_eq!(a.synthesis.uid, 1000);
        assert_eq!(a.synthesis.gid, 1000);
        assert_eq!(a.synthesis.file_mode, 0o600);
        assert_eq!(a.synthesis.dir_mode, 0o700);
    }

    #[test]
    fn a_fat_format_finds_its_size_like_any_other_family() {
        // `--size auto` and `--slack` belong to no family: what a candidate is measured in
        // differs between them, and asking for the smallest filesystem that holds a tree
        // does not.
        let args = fmt(
            "format --size auto --slack 20% --volume-id 00000001 --time 1 -t fat32 \
             --from-dir staging o.img",
        );
        assert_eq!(args.size, Size::Fit(Slack::Share(2000)));

        let bare = fmt(
            "format --size auto --volume-id 00000001 --time 1 -t fat16 --from-dir staging o.img",
        );
        assert_eq!(bare.size, Size::Fit(Slack::None));
    }

    #[test]
    fn format_takes_the_sizing_and_label_options() {
        let a = ext(&format!(
            "format --size 256M --uuid {UUID} --time 1 --inodes 5000 \
             --reserved-percent 1.5 --label rootfs out.img"
        ));
        assert_eq!(a.inodes, InodeCount::Count(5000));
        assert_eq!(
            a.reserved,
            ReservedRatio::from_hundredths_of_percent(150).unwrap()
        );
        assert_eq!(&a.volume_name[..6], b"rootfs");
        assert_eq!(a.volume_name[6], 0, "the label is NUL-padded");

        // The two inode knobs share one setting; the last to appear wins.
        let a = ext(&format!(
            "format --size 256M --uuid {UUID} --time 1 --inodes 5000 --bytes-per-inode 65536 out.img"
        ));
        assert_eq!(
            a.inodes,
            InodeCount::BytesPerInode(std::num::NonZeroU64::new(65536).unwrap())
        );

        // The defaults when none are given: size-driven inodes, 5% reserved, no label.
        let a = ext(&format!("format --size 64M --uuid {UUID} --time 1 out.img"));
        assert_eq!(a.inodes, InodeCount::Auto);
        assert_eq!(a.reserved, ReservedRatio::DEFAULT);
        assert_eq!(a.volume_name, [0u8; 16]);
    }

    #[test]
    fn format_takes_the_error_behavior_by_name() {
        // The three `mke2fs -e` names map to the three policies; the default is continue.
        for (name, want) in [
            ("continue", ErrorBehavior::Continue),
            ("remount-ro", ErrorBehavior::RemountReadOnly),
            ("panic", ErrorBehavior::Panic),
        ] {
            let a = ext(&format!(
                "format --size 64M --uuid {UUID} --time 1 --errors {name} out.img"
            ));
            assert_eq!(a.errors, want, "--errors {name}");
        }
        let a = ext(&format!("format --size 64M --uuid {UUID} --time 1 out.img"));
        assert_eq!(a.errors, ErrorBehavior::Continue, "the default is continue");

        // A name outside the set is a usage error, not a silent fallback to the default.
        let err = line(&format!(
            "format --size 64M --uuid {UUID} --time 1 --errors halt out.img"
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            UsageError::Value {
                source: ValueError::NotOneOf { .. },
                ..
            }
        ));
    }

    #[test]
    fn format_refuses_an_over_long_label_and_a_bad_percent() {
        // A label past sixteen bytes is a usage error, not a silent truncation.
        let err = line(&format!(
            "format --size 64M --uuid {UUID} --time 1 --label 0123456789abcdefX out.img"
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            UsageError::Value {
                source: ValueError::LabelTooLong { len: 17 },
                ..
            }
        ));

        // A reserved percentage past 50, or finer than two decimals, or signed, is refused.
        for bad in ["60", "1.234", "-1"] {
            let err = line(&format!(
                "format --size 64M --uuid {UUID} --time 1 --reserved-percent {bad} out.img"
            ))
            .unwrap_err();
            assert!(
                matches!(err, UsageError::Value { .. }),
                "--reserved-percent {bad} should be a usage error"
            );
        }
    }

    #[test]
    fn a_feature_set_that_cannot_reach_disk_is_refused_by_name() {
        // The orphan file's entries are journalled, so dropping the journal alone leaves
        // a filesystem that must never be written. The conflict is named at the command
        // line rather than deep in the planner.
        let err = line(&format!(
            "format --size 64M --uuid {UUID} --time 1 -O ^has_journal out.img"
        ))
        .unwrap_err();
        assert_eq!(
            err,
            UsageError::Feature(FeatureError::OrphanFileWithoutJournal)
        );
    }

    #[test]
    fn a_value_is_never_read_as_an_option() {
        // `--offset -1` gives `-1` to the size parser, which refuses it. Nothing looks
        // ahead at a value to decide whether it is a flag.
        let err = line("inspect --offset -1 image.img").unwrap_err();
        assert!(matches!(
            err,
            UsageError::Value {
                source: ValueError::NotASize(_),
                ..
            }
        ));
        // A value attached with `=` is the same value.
        assert!(matches!(
            line("inspect --offset=-1 image.img").unwrap_err(),
            UsageError::Value { .. }
        ));
    }

    #[test]
    fn double_dash_ends_the_options() {
        // A file named like an option is still a file.
        let a = fmt(&format!(
            "format --size 64M --uuid {UUID} --time 1 -- --weird.img"
        ));
        assert_eq!(a.out, PathBuf::from("--weird.img"));
    }

    #[test]
    fn double_dash_in_value_position_is_the_options_value() {
        // An option that needs a value takes the next token verbatim, even `--`: it does
        // not end the options there. So `--label -- out.img` gives the label the value
        // `--` and leaves `out.img` the output, matching getopt and the value() rule.
        let text = format!("format --size 64M --uuid {UUID} --time 1 --label -- out.img");
        assert_eq!(fmt(&text).out, PathBuf::from("out.img"));
        let a = ext(&text);
        assert_eq!(&a.volume_name[..2], b"--");
        assert_eq!(a.volume_name[2], 0, "the label is exactly `--`, NUL-padded");
    }

    #[test]
    fn unknown_and_malformed_options_are_usage_errors() {
        assert!(matches!(
            line("format --nonesuch out.img"),
            Err(UsageError::UnknownFlag { .. })
        ));
        assert!(matches!(
            parse(Vec::new(), None),
            Err(UsageError::NoCommand)
        ));
        assert!(matches!(
            line("frobnicate"),
            Err(UsageError::UnknownCommand(_))
        ));
        assert!(matches!(
            line("inspect --offset"),
            Err(UsageError::MissingValue(_))
        ));
        // An option that takes no value is not a place to put one.
        assert!(matches!(
            line("inspect --json=yes image.img"),
            Err(UsageError::UnexpectedValue(_))
        ));
        assert!(matches!(
            line("inspect"),
            Err(UsageError::MissingArgument { .. })
        ));
        assert!(matches!(
            line("inspect a.img b.img"),
            Err(UsageError::UnexpectedArgument { .. })
        ));
    }

    #[test]
    fn a_value_typed_on_the_command_line_is_named_escaped() {
        // A control character in a token reaches a message as the escape that names it, and so
        // does a byte that is not UTF-8: an argument never moves the terminal the message is
        // read on.
        let said = |argv: &[&[u8]]| {
            let argv = argv
                .iter()
                .map(|token| os::string(token).expect("bytes"))
                .collect();
            parse(argv, None).expect_err("refused").to_string()
        };
        let cases: [(&[&[u8]], &str); 7] = [
            (
                &[b"extract", b"img", b"x\x1b[2Jy\nz", b"--list"],
                "extract: unexpected argument x\\x1b[2Jy\\x0az",
            ),
            (&[b"fr\x1bob"], "fr\\x1bob: not a command"),
            (
                &[b"format", b"--size", b"1\x1b[2J", b"out.img"],
                "--size: 1\\x1b[2J: expected a byte count",
            ),
            (
                &[b"format", b"--si\x1bze", b"out.img"],
                "--si\\x1bze: not an option",
            ),
            (&[b"format", b"-\xc2\x9b"], "-\\u{009b}: not an option"),
            (&[b"help", b"\xff\n"], "\\xff\\x0a: not a command"),
            (
                &[
                    b"format",
                    b"--size",
                    b"64M",
                    b"--uuid",
                    UUID.as_bytes(),
                    b"--time",
                    b"1",
                    b"-O",
                    b"ext\x1bx",
                    b"out.img",
                ],
                "ext\\x1bx",
            ),
        ];
        for (argv, want) in cases {
            let got = said(argv);
            assert!(got.contains(want), "{got}");
            assert!(!got.chars().any(char::is_control), "{got:?}");
        }
    }

    #[test]
    fn a_malformed_token_renders_without_a_stray_command_colon() {
        // The tokenizer rejects a token that is not a well-formed option before any
        // subcommand claims it, so its UnknownFlag carries no command. It renders
        // "-1: not an option", not ": -1: not an option" — which under the tool-name
        // prefix would read "ferrosys: : -1: not an option" with a stray colon.
        let err = line("format -1 out.img").expect_err("a non-alpha short flag is rejected");
        assert_eq!(err.to_string(), "-1: not an option");

        // A well-formed flag a command does not take still names the command.
        let err = line("format --nonesuch out.img").expect_err("an unknown flag is rejected");
        assert_eq!(err.to_string(), "format: --nonesuch: not an option");
    }

    #[test]
    fn every_verb_reading_an_image_takes_its_region() {
        // The filesystem runs to the end of the file unless a length says otherwise.
        let region = |line_text: &str| match line(line_text) {
            Ok(Command::Inspect(a)) => Ok(a.region),
            Ok(Command::Detect(a)) => Ok(a.region),
            Ok(Command::Identity(a)) => Ok(a.region),
            Ok(Command::Extract(a)) => Ok(a.region),
            Ok(other) => panic!("expected a verb reading an image, got {other:?}"),
            Err(e) => Err(e),
        };
        for verb in [
            "inspect",
            "detect",
            "identity --uuid 5a5a5a5a5a5a4a5a8a5a5a5a5a5a5a5a",
            "extract --list",
        ] {
            assert_eq!(
                region(&format!("{verb} disk.img")),
                Ok(Region::Bytes {
                    offset: 0,
                    length: None
                }),
                "{verb}"
            );
            assert_eq!(
                region(&format!("{verb} --offset 1M --length 16M disk.img")),
                Ok(Region::Bytes {
                    offset: 1 << 20,
                    length: Some(16 << 20)
                }),
                "{verb}"
            );
            assert_eq!(
                region(&format!("{verb} --partition 5 disk.img")),
                Ok(Region::Partition(5)),
                "{verb}"
            );
            // A partition is a region already, so naming bytes beside it names a second one,
            // an offset of zero included.
            let command = verb.split(' ').next().expect("a verb");
            for bytes in ["--offset 0", "--length 1M", "--offset 1M --length 1M"] {
                assert_eq!(
                    region(&format!("{verb} --partition 1 {bytes} disk.img")),
                    Err(UsageError::PartitionWithBytes { command }),
                    "{verb} {bytes}"
                );
                assert_eq!(
                    region(&format!("{verb} {bytes} --partition 1 disk.img")),
                    Err(UsageError::PartitionWithBytes { command }),
                    "{verb} {bytes}"
                );
            }
            assert!(
                matches!(
                    region(&format!("{verb} --partition 0 disk.img")),
                    Err(UsageError::Value { .. })
                ),
                "{verb}"
            );
        }
        assert!(matches!(
            line("inspect --length -1 disk.img"),
            Err(UsageError::Value { .. })
        ));
    }

    #[test]
    fn inspect_scans_by_default_and_faults_a_filesystem_that_is_unsound() {
        match line("inspect image.img").expect("parses") {
            Command::Inspect(a) => {
                assert!(!a.quick, "a scan is what makes a bad filesystem reportable");
                // Integrity, not conformance: a filesystem another formatter wrote is not
                // this tool's output, and it is not thereby broken.
                assert_eq!(a.fail_on, Some(Severity::Integrity));
                assert_eq!(a.region, Region::default());
            }
            other => panic!("expected inspect, got {other:?}"),
        }
        // The threshold moves in every direction: down to the self-check, up so that only
        // a destroyed filesystem is bad, and away entirely so that nothing is.
        match line("inspect --fail-on conformance image.img").expect("parses") {
            Command::Inspect(a) => assert_eq!(a.fail_on, Some(Severity::Conformance)),
            other => panic!("expected inspect, got {other:?}"),
        }
        match line("inspect --fail-on structural image.img").expect("parses") {
            Command::Inspect(a) => assert_eq!(a.fail_on, Some(Severity::Structural)),
            other => panic!("expected inspect, got {other:?}"),
        }
        match line("inspect --fail-on never image.img").expect("parses") {
            Command::Inspect(a) => assert_eq!(a.fail_on, None),
            other => panic!("expected inspect, got {other:?}"),
        }
    }

    #[test]
    fn inspect_sarif_is_a_findings_dialect() {
        // The flag selects the SARIF projection and nothing else changes.
        match line("inspect --sarif image.img").expect("parses") {
            Command::Inspect(a) => {
                assert!(a.sarif);
                assert!(!a.json);
                assert!(!a.quick);
            }
            other => panic!("expected inspect, got {other:?}"),
        }
        // SARIF and JSON are two output formats: asking for both is a usage error, not a
        // silent precedence.
        assert_eq!(
            line("inspect --sarif --json image.img").unwrap_err(),
            UsageError::SarifWithJson
        );
        // SARIF reports the scan's findings, so it cannot pair with the flag that skips the
        // scan.
        assert_eq!(
            line("inspect --sarif --quick image.img").unwrap_err(),
            UsageError::SarifWithQuick
        );
        // Nor with the one that asks for a group table, which a findings log has no place
        // to render. Accepting it would read as having worked while changing nothing.
        assert_eq!(
            line("inspect --sarif --groups image.img").unwrap_err(),
            UsageError::SarifWithGroups
        );
    }

    #[test]
    fn extract_produces_exactly_one_thing() {
        match line("extract --to-tar - image.img").expect("parses") {
            Command::Extract(a) => assert_eq!(a.mode, ExtractMode::ToTar(Stream::Std)),
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract --cat /etc/hostname image.img").expect("parses") {
            Command::Extract(a) => {
                assert_eq!(a.mode, cat("/etc/hostname".as_bytes()));
            }
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract --list --json image.img").expect("parses") {
            Command::Extract(a) => assert_eq!(
                a.mode,
                ExtractMode::List {
                    form: Listing::Json,
                    inode: None,
                }
            ),
            other => panic!("expected extract, got {other:?}"),
        }
        // Nothing, or more than one thing, is a usage error rather than a guess.
        assert_eq!(
            line("extract image.img").unwrap_err(),
            UsageError::ExtractMode
        );
        assert_eq!(
            line("extract --list --cat /x image.img").unwrap_err(),
            UsageError::ExtractMode
        );
        // Bytes have no JSON form.
        assert_eq!(
            line("extract --cat /x --json image.img").unwrap_err(),
            UsageError::JsonWithoutReport
        );
    }

    #[test]
    fn extract_writes_a_tree_and_the_skip_belongs_to_it() {
        match line("extract --to-dir unpacked image.img").expect("parses") {
            Command::Extract(a) => assert_eq!(
                a.mode,
                ExtractMode::ToDir {
                    path: "unpacked".into(),
                    skip_privileged: false,
                    skip_unsupported: false,
                }
            ),
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract --to-dir unpacked --skip-privileged image.img").expect("parses") {
            Command::Extract(a) => assert_eq!(
                a.mode,
                ExtractMode::ToDir {
                    path: "unpacked".into(),
                    skip_privileged: true,
                    skip_unsupported: false,
                }
            ),
            other => panic!("expected extract, got {other:?}"),
        }
        // The two skips are separate questions — what this process may write, and what the
        // destination will hold — and each is asked alone.
        match line("extract --to-dir unpacked --skip-unsupported image.img").expect("parses") {
            Command::Extract(a) => assert_eq!(
                a.mode,
                ExtractMode::ToDir {
                    path: "unpacked".into(),
                    skip_privileged: false,
                    skip_unsupported: true,
                }
            ),
            other => panic!("expected extract, got {other:?}"),
        }
        // A tree and an archive are two artifacts, and a run produces one.
        assert_eq!(
            line("extract --to-dir d --to-tar t image.img").unwrap_err(),
            UsageError::ExtractMode
        );
        // A tree is not a report, so it has no JSON form; and it is not a file, so there is
        // nothing to rename into place.
        assert_eq!(
            line("extract --to-dir d --json image.img").unwrap_err(),
            UsageError::JsonWithoutReport
        );
        assert_eq!(
            line("extract --to-dir d --atomic image.img").unwrap_err(),
            UsageError::AtomicWithoutFile
        );
        // `--force` decides whether a destination is replaced, and `--dry-run` writes none. The
        // pair is the same inert-flag mistake, refused rather than passed over.
        assert_eq!(
            line(
                "format --size 16M --uuid f0e17055-0000-4000-8000-000000000000 \
                  --time 1700000000 --dry-run --force out.img"
            )
            .unwrap_err(),
            UsageError::ForceWithDryRun
        );
        // And the one inert pairing with a consequence: a verdict on a scan that was
        // skipped is a CI gate that looks armed and exits zero on a destroyed filesystem.
        assert_eq!(
            line("inspect --quick --fail-on structural image.img").unwrap_err(),
            UsageError::FailOnWithQuick
        );
        // The default threshold is not a request for one, so `--quick` alone still parses.
        assert!(line("inspect --quick image.img").is_ok());
        // `--data` widens the scan `--quick` skips, so the pair is refused the same way, and
        // alone it reaches the command.
        assert_eq!(
            line("inspect --quick --data image.img").unwrap_err(),
            UsageError::DataWithQuick
        );
        match line("inspect --data image.img").expect("parses") {
            Command::Inspect(a) => assert!(a.data),
            other => panic!("{other:?}"),
        }
        match line("inspect image.img").expect("parses") {
            Command::Inspect(a) => assert!(!a.data, "and is off unless asked for"),
            other => panic!("{other:?}"),
        }
        // Nor is an explicit threshold a problem without `--quick`.
        assert!(line("inspect --fail-on structural image.img").is_ok());
        // And the skip is about writing a tree, so it goes nowhere else.
        for spelling in [
            "extract --to-tar out.tar --skip-privileged image.img",
            "extract --list --skip-privileged image.img",
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::SkipPrivilegedWithoutDir,
                "{spelling}"
            );
        }
        for spelling in [
            "extract --to-tar out.tar --skip-unsupported image.img",
            "extract --list --skip-unsupported image.img",
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::SkipUnsupportedWithoutDir,
                "{spelling}"
            );
        }
        for spelling in [
            "extract --cat /a --assume-owner 1:1 image.img",
            "extract --cat-inode 12 --assume-modes 600:700 image.img",
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::AssumedWithoutMetadata,
                "{spelling}"
            );
        }
        for (spelling, option) in [
            (
                "extract --cat /a --clock-zone +01:00 image.img",
                "--clock-zone",
            ),
            (
                "extract --cat-inode 12 --clock-error=-5 image.img",
                "--clock-error",
            ),
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::ClockWithoutTimes { option },
                "{spelling}"
            );
        }
    }

    #[test]
    fn extract_takes_the_zone_and_the_error_of_a_clock() {
        let clock = |text: &str| match line(text).expect("parses") {
            Command::Extract(a) => (a.choice.clock_option(), a.choice.clock()),
            other => panic!("expected extract, got {other:?}"),
        };
        let paris = "CET-1CEST,M3.5.0,M10.5.0/3";
        let zone = paris.parse().expect("a zone");
        let list = "extract --list image.img";
        assert_eq!(clock(list), (None, WriterClock::new()));
        assert_eq!(
            clock(&format!("{list} --clock-zone {paris} --clock-error 90")),
            (
                Some("--clock-zone"),
                WriterClock::new().zone(zone).ahead(90)
            )
        );
        // A value that opens on a hyphen is a value, and UTC and no error are still given.
        assert_eq!(
            clock(&format!("{list} --clock-error -90")),
            (Some("--clock-error"), WriterClock::new().ahead(-90))
        );
        assert_eq!(
            clock(&format!("{list} --clock-zone -00:00")),
            (Some("--clock-zone"), WriterClock::new())
        );
        for (refused, why) in [
            ("--clock-zone Europe/Paris", "a place is named"),
            ("--clock-zone", "needs a value"),
            ("--clock-error 1.5", "whole number of seconds"),
            ("--clock-error 1h", "whole number of seconds"),
            (
                "--clock-error 9223372036854775808",
                "whole number of seconds",
            ),
        ] {
            let said = line(&format!("{list} {refused}")).unwrap_err().to_string();
            assert!(said.contains(why), "{refused}: {said}");
        }
        // No other command reports a file's times.
        for command in ["inspect", "detect", "identity"] {
            assert!(matches!(
                line(&format!("{command} --clock-zone +01:00 image.img")),
                Err(UsageError::UnknownFlag { .. })
            ));
        }
    }

    #[test]
    fn extract_force_needs_a_manifest_to_write() {
        for (spelling, force) in [
            ("extract --manifest m image.img", false),
            ("extract --manifest m --force image.img", true),
        ] {
            match line(spelling).expect("parses") {
                Command::Extract(a) => {
                    assert_eq!(a.force, force, "{spelling}");
                    // It decides where the manifest goes and nothing of what one records.
                    assert!(a.arguments.is_empty(), "{:?}", a.arguments);
                }
                other => panic!("expected extract, got {other:?}"),
            }
        }
        for spelling in [
            "extract --manifest - --force image.img",
            "extract --check-manifest m --force image.img",
            "extract --to-tar out.tar --force image.img",
            "extract --to-dir out --force image.img",
            "extract --list --force image.img",
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::ForceWithoutManifest,
                "{spelling}"
            );
        }
    }

    #[test]
    fn extract_atomic_needs_a_destination_to_rename_into() {
        match line("extract --strict --to-tar out.tar image.img").expect("parses") {
            Command::Extract(a) => assert!(a.strict, "--strict reaches the extract"),
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract --to-tar out.tar image.img").expect("parses") {
            Command::Extract(a) => assert!(!a.strict, "and is off unless asked for"),
            other => panic!("expected extract, got {other:?}"),
        }
        match line("extract --to-tar out.tar --atomic image.img").expect("parses") {
            Command::Extract(a) => {
                assert_eq!(a.mode, ExtractMode::ToTar(Stream::File("out.tar".into())));
                assert!(a.atomic);
            }
            other => panic!("expected extract, got {other:?}"),
        }
        // The standard output has no rename that could make it whole, and neither has a
        // mode that writes no file. An accepted flag that cannot do what it promises is
        // worse than a refused one.
        for spelling in [
            "extract --to-tar - --atomic image.img",
            "extract --list --atomic image.img",
            "extract --cat /x --atomic image.img",
        ] {
            assert_eq!(
                line(spelling).unwrap_err(),
                UsageError::AtomicWithoutFile,
                "{spelling}"
            );
        }
    }

    #[test]
    fn help_and_version_are_reachable_everywhere() {
        assert_eq!(line("--help").unwrap(), Command::Help(Topic::General));
        assert_eq!(line("-h").unwrap(), Command::Help(Topic::General));
        assert_eq!(line("help").unwrap(), Command::Help(Topic::General));
        // A topic after it is the subcommand whose help is wanted.
        for (word, topic) in [
            ("format", Topic::Format),
            ("inspect", Topic::Inspect),
            ("extract", Topic::Extract),
            ("detect", Topic::Detect),
            ("identity", Topic::Identity),
        ] {
            assert_eq!(
                line(&format!("help {word}")).unwrap(),
                Command::Help(topic),
                "{word}"
            );
        }
        // A word that is no subcommand, and anything after the topic, are refused.
        assert!(matches!(
            line("help nothing"),
            Err(UsageError::UnknownCommand(_))
        ));
        assert!(matches!(
            line("help format again"),
            Err(UsageError::UnexpectedArgument { .. })
        ));
        assert_eq!(line("--version").unwrap(), Command::Version);
        assert_eq!(line("format --help").unwrap(), Command::Help(Topic::Format));
        assert_eq!(line("inspect -h").unwrap(), Command::Help(Topic::Inspect));
        assert_eq!(
            line("extract --help").unwrap(),
            Command::Help(Topic::Extract)
        );
        // Help wins over the arguments it would otherwise be missing.
        assert_eq!(line("format --help").unwrap(), Command::Help(Topic::Format));
    }

    #[test]
    fn a_path_inside_the_image_is_bytes_not_text() {
        // A path in a filesystem need not be text at all, so `--cat` takes the argument's
        // bytes rather than a string it would first have to decode.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let argv = vec![
                OsString::from("extract"),
                OsString::from("--cat"),
                OsString::from_vec(b"/od\xffd".to_vec()),
                OsString::from("image.img"),
            ];
            match parse(argv, None).expect("parses") {
                Command::Extract(a) => assert_eq!(a.mode, cat(b"/od\xffd")),
                other => panic!("expected extract, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_manifest_records_the_arguments_that_ask_for_the_image_as_given() {
        const IDENT: &str = "--uuid f0e17055-0000-4000-8000-000000000000";
        let a = fmt(&format!(
            "format --size=16M {IDENT} --time 1700000000 --json --force \
             --manifest m.json -t ext4 out.img"
        ));
        assert_eq!(
            a.manifest,
            Some(ManifestRequest::Write(Stream::File(PathBuf::from(
                "m.json"
            ))))
        );
        // An attached value stays attached, a short option keeps its letter, and the
        // destination and the options that decide nothing of the image are left out.
        let given: Vec<&str> = a.arguments.iter().map(|t| t.to_str().unwrap()).collect();
        assert_eq!(
            given,
            [
                "--size=16M",
                "--uuid",
                "f0e17055-0000-4000-8000-000000000000",
                "--time",
                "1700000000",
                "-t",
                "ext4",
            ]
        );
        assert_eq!(a.source_date_epoch, None);

        // The time the environment supplied is recorded as the environment gave it.
        let argv = format!("format --size 16M {IDENT} --check-manifest m.json out.img");
        let argv: Vec<OsString> = argv.split(' ').map(OsString::from).collect();
        match parse(argv, Some(OsString::from("1700000000"))).expect("the line parses") {
            Command::Format(a) => {
                assert_eq!(
                    a.manifest,
                    Some(ManifestRequest::Check(PathBuf::from("m.json")))
                );
                assert_eq!(a.source_date_epoch, Some(OsString::from("1700000000")));
                assert_eq!(a.time, Some(Timestamp::from_secs(1_700_000_000)));
            }
            other => panic!("expected format, got {other:?}"),
        }
        // Named on the line, the time is an argument, and the environment is not read.
        let argv = format!("format --size 16M {IDENT} --time 5 --manifest m.json out.img");
        let argv: Vec<OsString> = argv.split(' ').map(OsString::from).collect();
        match parse(argv, Some(OsString::from("1700000000"))).expect("the line parses") {
            Command::Format(a) => assert_eq!(a.source_date_epoch, None),
            other => panic!("expected format, got {other:?}"),
        }
    }

    #[test]
    fn a_manifest_is_written_or_checked_and_needs_an_image_to_record() {
        const LINE: &str = "format --size 16M --uuid f0e17055-0000-4000-8000-000000000000 \
                            --time 1700000000";
        assert_eq!(
            line(&format!("{LINE} --manifest a --check-manifest b out.img")).unwrap_err(),
            UsageError::TwoManifests
        );
        assert_eq!(
            line(&format!("{LINE} --dry-run --manifest a out.img")).unwrap_err(),
            UsageError::ManifestWithDryRun
        );
        assert_eq!(
            line(&format!("{LINE} --check-manifest a --dry-run out.img")).unwrap_err(),
            UsageError::ManifestWithDryRun
        );
        assert_eq!(fmt(&format!("{LINE} out.img")).manifest, None);
    }

    #[test]
    fn the_standard_stream_is_named_only_to_what_takes_it() {
        const LINE: &str = "format --size 16M --uuid f0e17055-0000-4000-8000-000000000000 \
                            --time 1700000000";
        assert_eq!(
            fmt(&format!("{LINE} --manifest - out.img")).manifest,
            Some(ManifestRequest::Write(Stream::Std))
        );
        assert_eq!(
            line(&format!("{LINE} --manifest - --json out.img")).unwrap_err(),
            UsageError::ManifestWithJson
        );
        let no_stream = |argv: &str, command, what| {
            assert_eq!(
                line(argv).unwrap_err(),
                UsageError::NoStream { command, what },
                "{argv}"
            );
        };
        no_stream(&format!("{LINE} -"), "format", "the output");
        let check = "--check-manifest";
        no_stream(&format!("{LINE} {check} - out.img"), "format", check);
        no_stream(&format!("extract i.img {check} -"), "extract", check);
        // A file of that name is reached by a path to it.
        assert_eq!(fmt(&format!("{LINE} ./-")).out, PathBuf::from("./-"));
    }

    #[test]
    fn an_option_that_would_decide_nothing_is_refused() {
        const LINE: &str = "format --size 16M --uuid f0e17055-0000-4000-8000-000000000000 \
                            --time 1700000000";
        // A size for a journal or a reservation the features leave no place for.
        for (options, option) in [
            ("-t ext2 --journal 1024", "--journal N"),
            ("--journal 1024 -O ^has_journal,^orphan_file", "--journal N"),
            ("-O ^resize_inode --grow max", "--grow max"),
        ] {
            match line(&format!("{LINE} {options} out.img")) {
                Err(UsageError::WithoutFeature { option: named, .. }) => {
                    assert_eq!(named, option, "{options}");
                }
                other => panic!("{options}: {other:?}"),
            }
        }
        // What asks for nothing there is given, and so is each where the feature is.
        for options in [
            "-t ext2",
            "-t ext2 --journal auto",
            "-t ext2 --grow max",
            "-t ext3 --journal 1024",
            "-O ^resize_inode",
            "-O ^resize_inode --grow none",
        ] {
            fmt(&format!("{LINE} {options} out.img"));
        }
        // A cap on a file that is read, for a run that reads none.
        for mode in [
            "--stat /a",
            "--list",
            "--list --json",
            "--list --bodyfile",
            "--list-inode 12",
        ] {
            assert_eq!(
                line(&format!("extract i.img --max-file-bytes 1K {mode}")).unwrap_err(),
                UsageError::FileBytesWithoutFile,
                "{mode}"
            );
        }
        for mode in [
            "--cat /a",
            "--to-tar -",
            "--manifest m",
            "--list --bodyfile --digest md5",
        ] {
            line(&format!("extract i.img --max-file-bytes 1K {mode}")).expect(mode);
        }
    }
}
