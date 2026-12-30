//! `ferrosys format [options] OUT`, read from the command line.
//!
//! The options one family alone takes are held by that family's own struct here, and the ones
//! several take by [`Classed`]. Each reads its options as they arrive and says which families
//! they belong to. What the options come to is composed once the whole line is read, not as
//! they arrive: the base type (`-t`), the size overrides, and the `-O` lists take effect in
//! that order rather than in the order they happen to appear. This is the order
//! `mke2fs -t … -O …` composes in, and it is what makes `-t` position-independent for the
//! family it names as much as for the features it seeds.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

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
use ferrosys::ext::{
    ErrorBehavior, GrowReservation, HashSignedness, HashVersion, InodeCount, JournalSize, Profile,
    ReservedRatio, Timestamp,
};
use ferrosys::fat::FatTypeRequest;
use ferrosys::{AcceptedLoss, DigestAlgorithm, Slack, Synthesis, Threads};

use super::{
    APFS, ApfsTarget, Arg, Args, BLOCK_SIZED, BTRFS, BtrfsTarget, Command, Contents, EXFAT, EXT,
    ExFatTarget, ExtTarget, FAT, FEATURES, FIDELITY, FatTarget, FormatArgs, LABELLED, LOSSY,
    ManifestRequest, Size, Stream, TIMED, Target, Topic, UsageError, families, file_alone, os,
    value_err,
};
use crate::parse::{self, BtrfsFeatures, FsType, ValueError};

/// The subcommand, as a refusal names it.
const CMD: &str = "format";

/// One long option whose value is yet to be read.
struct Given<'a> {
    args: &'a mut Args,
    /// The option as typed, with its dashes.
    flag: String,
    attached: Option<OsString>,
}

impl Given<'_> {
    /// The option's value as given.
    fn raw(self) -> Result<OsString, UsageError> {
        self.args.value(&self.flag, self.attached)
    }

    /// The option's value, read by `parse`.
    fn read<T>(self, parse: impl FnOnce(&OsStr) -> Result<T, ValueError>) -> Result<T, UsageError> {
        let value = self.args.value(&self.flag, self.attached)?;
        parse(&value).map_err(value_err(&self.flag))
    }

    /// Hold an option that takes no value to having been given none.
    fn alone(self) -> Result<(), UsageError> {
        Args::no_value(&self.flag, self.attached)
    }
}

/// What offering an option to a set of them comes to.
enum Taken<'a> {
    /// It is one of theirs, and these are the families it belongs to.
    By(&'static [&'static str]),
    /// It is none of theirs, and is given back.
    No(Given<'a>),
}

/// The options several families take and at least one does not.
struct Classed {
    time: Option<i64>,
    block_size: Option<u32>,
    /// The label as typed. It is validated once the family is known: an ext label is sixteen
    /// bytes of anything and a FAT label is eleven ASCII characters, so the same argument is
    /// two different values and neither can be built before `-t` is read.
    label: Option<Vec<u8>>,
    accepted_loss: AcceptedLoss,
    synthesis: Synthesis,
    /// The `-O` lists, in the order given.
    features: Vec<OsString>,
}

impl Classed {
    fn new() -> Self {
        Self {
            time: None,
            block_size: None,
            label: None,
            accepted_loss: AcceptedLoss::NONE,
            synthesis: Synthesis::new(),
            features: Vec::new(),
        }
    }

    fn take<'a>(&mut self, name: &str, given: Given<'a>) -> Result<Taken<'a>, UsageError> {
        Ok(Taken::By(match name {
            "time" => {
                self.time = Some(given.read(parse::seconds)?);
                TIMED
            }
            "block-size" => {
                self.block_size = Some(given.read(parse::count_u32)?);
                BLOCK_SIZED
            }
            // A label is bytes, not text — an ext field holds sixteen of them and the reader
            // reports whatever is there — so it is taken as the argument's bytes, as a path
            // inside the image is. What fits is the family's question, asked once `-t` is
            // known.
            "label" => {
                self.label = Some(os::bytes(&given.raw()?).to_vec());
                LABELLED
            }
            // Which properties of the source the build may lose. A FAT directory entry has no
            // field for an owner, a mode, a symbolic link, a second name, a device number, or
            // an extended attribute, so a tree carrying any of them is refused until the caller
            // has said which may go. An ext filesystem stores an attribute's namespace as an
            // index, so a tree carrying a name outside the indexed ones is refused the same way.
            "accept-loss" => {
                self.accepted_loss = given.read(parse::accepted_loss)?;
                LOSSY
            }
            // The point a loss is measured against: what a read of the image would fill an
            // owner and a mode with. A value that survives the round trip was not lost, so
            // these are what make a root-owned, conventionally moded tree go into a FAT image
            // faithfully.
            "assume-owner" => {
                let (uid, gid) = given.read(parse::owner)?;
                self.synthesis = self.synthesis.owner(uid, gid);
                FIDELITY
            }
            "assume-modes" => {
                let (file, dir) = given.read(parse::modes)?;
                self.synthesis = self.synthesis.modes(file, dir);
                FIDELITY
            }
            _ => return Ok(Taken::No(given)),
        }))
    }
}

/// The options ext alone takes.
#[derive(Default)]
struct ExtOptions {
    uuid: Option<[u8; 16]>,
    inode_size: Option<u16>,
    errors: ErrorBehavior,
    inodes: InodeCount,
    reserved: ReservedRatio,
    grow: Option<GrowReservation>,
    journal: Option<JournalSize>,
    fixed_time: Option<i64>,
    hash_version: HashVersion,
    hash_signedness: HashSignedness,
    hash_seed: Option<[u8; 16]>,
}

impl ExtOptions {
    fn take<'a>(&mut self, name: &str, given: Given<'a>) -> Result<Taken<'a>, UsageError> {
        match name {
            "uuid" => self.uuid = Some(given.read(parse::hex16)?),
            "inode-size" => {
                self.inode_size = Some(given.read(|value| {
                    let bytes = parse::count_u32(value)?;
                    u16::try_from(bytes).map_err(|_| ValueError::OutOfRange(bytes.to_string()))
                })?);
            }
            // The two inode knobs share one setting, last one wins: `--inodes` names the count
            // outright, `--bytes-per-inode` names the density it derives from. Either overrides
            // the size-driven default.
            "inodes" => self.inodes = InodeCount::Count(given.read(parse::count_u32)?),
            "bytes-per-inode" => self.inodes = given.read(parse::bytes_per_inode)?,
            "reserved-percent" => self.reserved = given.read(parse::reserved_percent)?,
            "grow" => self.grow = Some(given.read(parse::grow)?),
            "journal" => self.journal = Some(given.read(parse::journal)?),
            "errors" => self.errors = given.read(parse::error_behavior)?,
            "fixed-time" => self.fixed_time = Some(given.read(parse::seconds)?),
            "hash" => self.hash_version = given.read(parse::hash_version)?,
            "hash-signedness" => self.hash_signedness = given.read(parse::hash_signedness)?,
            "hash-seed" => self.hash_seed = Some(given.read(parse::hex16)?),
            _ => return Ok(Taken::No(given)),
        }
        Ok(Taken::By(EXT))
    }

    /// The filesystem these ask for, over the features `profile` seeds.
    fn target(self, profile: Profile, classed: &Classed) -> Result<Target, UsageError> {
        // Compose the feature set: the base profile seeds it (ext4 when no `-t` was
        // given), the size options override, and the `-O` lists layer on last, left to
        // right. A combination that must never reach disk is a request that cannot be
        // honoured, so it is refused here, by the name of the conflict, rather than deep
        // in the planner.
        let mut feature = profile.feature_set();
        if let Some(block_size) = classed.block_size {
            feature.block_size = block_size;
        }
        if let Some(inode_size) = self.inode_size {
            feature.inode_size = inode_size;
        }
        for op in &classed.features {
            feature = parse::features(feature, op).map_err(value_err("-O"))?;
        }
        feature.validate()?;
        // Each of the two sizes a structure a feature puts there, so without the feature it
        // would be accepted and decide nothing.
        if matches!(self.journal, Some(JournalSize::Blocks(_))) && !feature.has_journal() {
            return Err(UsageError::WithoutFeature {
                option: "--journal N",
                decides: "how large the journal is",
                feature: "has_journal",
            });
        }
        if self.grow == Some(GrowReservation::Max) && !feature.has_resize_inode() {
            return Err(UsageError::WithoutFeature {
                option: "--grow max",
                decides: "how many descriptor blocks are reserved",
                feature: "resize_inode",
            });
        }

        let uuid = self.uuid.ok_or(missing("--uuid"))?;
        let volume_name = match &classed.label {
            Some(bytes) => parse::label(bytes).map_err(value_err("--label"))?,
            None => [0u8; 16],
        };
        Ok(Target::Ext(Box::new(ExtTarget {
            uuid,
            feature,
            errors: self.errors,
            inodes: self.inodes,
            reserved: self.reserved,
            volume_name,
            grow: self.grow.unwrap_or_default(),
            journal: self.journal.unwrap_or_default(),
            fixed_time: self.fixed_time.map(Timestamp::from_secs),
            hash_version: self.hash_version,
            hash_signedness: self.hash_signedness,
            // The seed defaults to the UUID's bytes: an identity the caller already
            // supplied, rather than one the tool would have to invent from a random
            // source it does not have.
            hash_seed: self.hash_seed.unwrap_or(uuid),
            accepted_loss: classed.accepted_loss,
        })))
    }
}

/// The options btrfs alone takes.
struct BtrfsOptions {
    /// The first of the five identifiers, and the only one required: a filesystem with no id
    /// for itself is nothing a caller can have meant. The rest default to zero, which is a
    /// legitimate value and an obviously unset one.
    fsid: Option<[u8; 16]>,
    metadata_uuid: Option<[u8; 16]>,
    chunk_tree_uuid: [u8; 16],
    device_uuid: [u8; 16],
    subvolume_uuid: [u8; 16],
    sector_size: Option<u32>,
    node_size: Option<u32>,
    checksum: BtrfsChecksum,
    metadata_profile: BtrfsProfile,
    data_profile: BtrfsProfile,
    subvolumes: Vec<SubvolumeRequest>,
    default_subvolume: Option<Vec<u8>>,
}

impl BtrfsOptions {
    fn new() -> Self {
        Self {
            fsid: None,
            metadata_uuid: None,
            chunk_tree_uuid: [0; 16],
            device_uuid: [0; 16],
            subvolume_uuid: [0; 16],
            sector_size: None,
            node_size: None,
            checksum: ferrosys::btrfs::DEFAULT_CHECKSUM,
            metadata_profile: ferrosys::btrfs::DEFAULT_METADATA_PROFILE,
            data_profile: ferrosys::btrfs::DEFAULT_DATA_PROFILE,
            subvolumes: Vec::new(),
            default_subvolume: None,
        }
    }

    fn take<'a>(&mut self, name: &str, given: Given<'a>) -> Result<Taken<'a>, UsageError> {
        match name {
            // btrfs's identity, a flag of its own: the field is `fsid`, of this format, and a
            // filesystem carries four more identifiers beside it.
            "fsid" => self.fsid = Some(given.read(parse::hex16)?),
            // The id every tree block is stamped with. Setting it is what makes the id a person
            // sees changeable without rewriting every block, and it is what the feature bit
            // recording that state follows from.
            "metadata-uuid" => self.metadata_uuid = Some(given.read(parse::hex16)?),
            "chunk-tree-uuid" => self.chunk_tree_uuid = given.read(parse::hex16)?,
            "device-uuid" => self.device_uuid = given.read(parse::hex16)?,
            "subvolume-uuid" => self.subvolume_uuid = given.read(parse::hex16)?,
            // The geometry a btrfs is planned at. The other families derive theirs from the
            // volume's size and have nothing here.
            "sector-size" => self.sector_size = given.read(parse::btrfs_block_size)?,
            "node-size" => self.node_size = given.read(parse::btrfs_block_size)?,
            "checksum" => self.checksum = given.read(parse::btrfs_checksum)?,
            "metadata-profile" => self.metadata_profile = given.read(parse::btrfs_profile)?,
            "data-profile" => self.data_profile = given.read(parse::btrfs_profile)?,
            // Which of the source's directories are subvolume roots. Repeatable and
            // accumulating, because a filesystem has as many as the caller names and a
            // last-one-wins setting would silently build one subvolume of several.
            "subvol" => self.subvolumes.push(given.read(parse::subvolume)?),
            // Which subvolume a mount told none resolves to, named by the path it was asked for
            // rather than by the id it will be given — the id is decided while the tree is built
            // and is not something a caller can know.
            "default-subvol" => {
                self.default_subvolume = Some(os::bytes(&given.raw()?).to_vec());
            }
            _ => return Ok(Taken::No(given)),
        }
        Ok(Taken::By(BTRFS))
    }

    /// The filesystem these ask for.
    fn target(self, classed: &Classed) -> Result<Target, UsageError> {
        let fsid = self.fsid.ok_or(missing("--fsid"))?;
        // A btrfs label is bytes and the field records no encoding, so the argument's own
        // bytes are what reaches the superblock — which is a fourth answer to one question
        // and the reason a label is carried untyped until `-t` is read.
        let label = match &classed.label {
            Some(bytes) => parse::btrfs_label(bytes).map_err(value_err("--label"))?,
            None => BtrfsVolumeLabel::UNNAMED,
        };
        // Two subvolumes sharing an identifier make a UUID tree with a repeated key, which
        // is a filesystem no driver expects and no checker accepts. Caught by the name the
        // caller typed rather than by the tree that came out of it.
        for (at, request) in self.subvolumes.iter().enumerate() {
            if let Some(other) = self.subvolumes[..at]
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
        for op in &classed.features {
            features = parse::features(features, op).map_err(value_err("-O"))?;
        }
        Ok(Target::Btrfs(Box::new(BtrfsTarget {
            fsid,
            // Normalized the way the library writes it: an id equal to the filesystem's
            // describes the one-id state, so the summary and receipt must not report a
            // distinct metadata id the image does not carry.
            metadata_uuid: self.metadata_uuid.filter(|uuid| *uuid != fsid),
            chunk_tree_uuid: self.chunk_tree_uuid,
            device_uuid: self.device_uuid,
            subvolume_uuid: self.subvolume_uuid,
            label,
            sector_size: self.sector_size,
            node_size: self.node_size,
            checksum: self.checksum,
            metadata_profile: self.metadata_profile,
            data_profile: self.data_profile,
            features,
            subvolumes: self.subvolumes,
            default_subvolume: self.default_subvolume,
        })))
    }
}

/// The options APFS alone takes.
#[derive(Default)]
struct ApfsOptions {
    container_uuid: Option<[u8; 16]>,
    /// The volumes in slot order, of which at least one is required.
    volumes: Vec<ApfsVolumeRequest>,
    root_snapshot: Option<RootSnapshot>,
    volume_group: Option<VolumeGroup>,
    volume_dirs: Vec<(u32, PathBuf)>,
    firmlinks: Option<PathBuf>,
    profile: ReleaseProfile,
    formatted_by: ProgramName,
}

impl ApfsOptions {
    fn take<'a>(&mut self, name: &str, given: Given<'a>) -> Result<Taken<'a>, UsageError> {
        match name {
            // APFS's identity, a flag of its own: the field is the container superblock's, and
            // every volume in it records an identifier of its own beside it, which `--volume`
            // states.
            "container-uuid" => self.container_uuid = Some(given.read(parse::hex16)?),
            // The volumes of an APFS container, in slot order. Repeatable and accumulating, as
            // `--subvol` is: a container holds as many as the caller names.
            "volume" => self.volumes.push(given.read(parse::apfs_volume)?),
            // The snapshot the first volume is formatted with and roots from. One volume holds
            // the contents, so one snapshot of it is what a root needs.
            "root-snapshot" => self.root_snapshot = Some(given.read(parse::apfs_root_snapshot)?),
            // Two volumes joined as a group, by slot: the System volume's, then the Data
            // volume's.
            "volume-group" => self.volume_group = Some(given.read(parse::apfs_volume_group)?),
            // A tree for a volume after the first, by slot. Repeatable, one per volume, as
            // `--volume` is.
            "volume-from-dir" => self.volume_dirs.push(given.read(parse::apfs_volume_dir)?),
            "firmlinks" => self.firmlinks = Some(PathBuf::from(given.raw()?)),
            "profile" => self.profile = given.read(parse::apfs_profile)?,
            "formatted-by" => self.formatted_by = given.read(parse::program_name)?,
            _ => return Ok(Taken::No(given)),
        }
        Ok(Taken::By(APFS))
    }

    /// The container these ask for.
    fn target(mut self, classed: &Classed) -> Result<Target, UsageError> {
        let container_uuid = self.container_uuid.ok_or(missing("--container-uuid"))?;
        // A container is formatted with at least one volume: it is the second transaction
        // that adds them, and a container without one has nothing a mount can open.
        if self.volumes.is_empty() {
            return Err(missing("--volume"));
        }
        // Every identifier in a container is its own: the container's, each volume's and
        // the root snapshot's. Caught by the flags the caller typed, as two subvolumes
        // sharing one are.
        let mut identifiers = vec![("--container-uuid".to_string(), container_uuid)];
        for volume in &self.volumes {
            identifiers.push((format!("--volume {}", volume.name.as_str()), volume.uuid));
        }
        if let Some(snapshot) = &self.root_snapshot {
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
        if let Some(snapshot) = self.root_snapshot {
            self.volumes[0] = self.volumes[0].clone().root_snapshot(snapshot);
        }
        // A group joins two of the volumes the line names.
        if let Some(group) = self.volume_group {
            for slot in [group.system, group.data] {
                if slot as usize >= self.volumes.len() {
                    return Err(UsageError::VolumeGroupSlot {
                        slot,
                        volumes: self.volumes.len(),
                    });
                }
            }
            if group.system == group.data {
                return Err(UsageError::VolumeGroupOneSlot { slot: group.system });
            }
        }
        // Each tree goes to a volume the line names and the first does not hold, once:
        // the first holds the tree --from-dir or --from-tar gives.
        for (i, (slot, _)) in self.volume_dirs.iter().enumerate() {
            if *slot == 0 {
                return Err(UsageError::VolumeDirFirstSlot);
            }
            if *slot as usize >= self.volumes.len() {
                return Err(UsageError::VolumeDirSlot {
                    slot: *slot,
                    volumes: self.volumes.len(),
                });
            }
            if self.volume_dirs[..i]
                .iter()
                .any(|(earlier, _)| earlier == slot)
            {
                return Err(UsageError::VolumeDirTwice { slot: *slot });
            }
        }
        if self.firmlinks.is_some() && self.volume_group.is_none() {
            return Err(UsageError::FirmlinksWithoutGroup);
        }
        let block_size = match classed.block_size {
            Some(bytes) => parse::apfs_block_size(bytes).map_err(value_err("--block-size"))?,
            None => ApfsBlockSize::default(),
        };
        Ok(Target::Apfs(Box::new(ApfsTarget {
            container_uuid,
            volumes: self.volumes,
            block_size,
            profile: self.profile,
            formatted_by: self.formatted_by,
            volume_group: self.volume_group,
            volume_dirs: self.volume_dirs,
            firmlinks: self.firmlinks,
        })))
    }
}

/// The FAT volume a line asks for, whose serial number is `volume_id`.
fn fat_target(
    request: FatTypeRequest,
    volume_id: Option<u32>,
    classed: &Classed,
) -> Result<Target, UsageError> {
    let volume_id = volume_id.ok_or(missing("--volume-id"))?;
    // An empty label is no label: the volume is formatted without one.
    let label = match &classed.label {
        Some(bytes) if bytes.is_empty() => None,
        Some(bytes) => Some(parse::fat_label(bytes).map_err(value_err("--label"))?),
        None => None,
    };
    Ok(Target::Fat(FatTarget {
        request,
        volume_id,
        label,
        accepted_loss: classed.accepted_loss,
        synthesis: classed.synthesis,
    }))
}

/// The exFAT volume a line asks for, whose serial number is `volume_serial`.
fn exfat_target(volume_serial: Option<u32>, classed: &Classed) -> Result<Target, UsageError> {
    let volume_serial = volume_serial.ok_or(missing("--volume-serial"))?;
    // An exFAT label is up to eleven UTF-16 code units, so the same bytes that make a
    // sixteen-byte ext field and an eleven-byte FAT one in the OEM character set are
    // a third value here — which is why a label is carried as the argument's bytes
    // until the family is known.
    let label = match &classed.label {
        Some(bytes) => parse::exfat_label(bytes).map_err(value_err("--label"))?,
        // What an unnamed volume carries: the format writes the entry either way,
        // with a character count of zero.
        None => ExFatVolumeLabel::UNNAMED,
    };
    Ok(Target::ExFat(ExFatTarget {
        volume_serial,
        label,
        accepted_loss: classed.accepted_loss,
        synthesis: classed.synthesis,
    }))
}

/// The refusal of a line that leaves out `flag`, which it needs.
fn missing(flag: &'static str) -> UsageError {
    UsageError::MissingRequired { command: CMD, flag }
}

/// Read the line, and settle what it asks for.
pub(super) fn format(
    args: &mut Args,
    source_date_epoch: Option<OsString>,
) -> Result<Command, UsageError> {
    let mut out: Option<PathBuf> = None;
    let mut size: Option<u64> = None;
    // Whether the size is to be found from the contents (`--size auto`) rather than named.
    let mut fit = false;
    let mut slack: Option<Slack> = None;
    let mut fs_type: Option<FsType> = None;
    let mut from_tar: Option<Stream> = None;
    let mut from_dir: Option<PathBuf> = None;
    let mut owner: Option<(u32, u32)> = None;
    let mut classed = Classed::new();
    let mut ext = ExtOptions::default();
    let mut volume_id: Option<u32> = None;
    let mut volume_serial: Option<u32> = None;
    let mut btrfs = BtrfsOptions::new();
    let mut apfs = ApfsOptions::default();
    let mut json = false;
    let mut force = false;
    let mut dry_run = false;
    let mut write_manifest: Option<Stream> = None;
    let mut check_manifest: Option<PathBuf> = None;
    let mut digests: Vec<DigestAlgorithm> = Vec::new();
    let mut threads: Option<Threads> = None;
    // The arguments that ask for the image, as given, which a manifest records.
    let mut arguments: Vec<OsString> = Vec::new();
    // Every option seen that does not belong to every family, with the families it does
    // belong to, so naming one with another family's type is refused by name rather than
    // passed over. Recorded rather than checked on the spot, because `-t` may come after the
    // option it disqualifies.
    let mut family_only: Vec<(String, &'static [&'static str])> = Vec::new();

    while let Some(arg) = args.next()? {
        // Whether this argument asks for something of the image, rather than of how the run
        // reports and what it writes beside it.
        let mut asks = true;
        match arg {
            Arg::Long(name, attached) => {
                let flag = format!("--{name}");
                let given = Given {
                    args,
                    flag: flag.clone(),
                    attached,
                };
                match name.as_str() {
                    "help" => {
                        given.alone()?;
                        return Ok(Command::Help(Topic::Format));
                    }
                    // `auto` is the one value that is not a byte count: it asks for the
                    // size to be found from the contents rather than named. The two are one
                    // setting, so the last `--size` given wins whichever form it takes.
                    "size" => {
                        size = given.read(|value| {
                            fit = value == "auto";
                            if fit {
                                Ok(None)
                            } else {
                                parse::size(value).map(Some)
                            }
                        })?;
                    }
                    "slack" => slack = Some(given.read(parse::slack)?),
                    // The base type names the family and seeds whatever that family composes
                    // from. `--type` and `-t` name the same thing, and the last one given wins.
                    "type" => fs_type = Some(given.read(parse::fs_type)?),
                    "from-tar" => from_tar = Some(Stream::from_value(given.raw()?)),
                    "from-dir" => from_dir = Some(PathBuf::from(given.raw()?)),
                    "owner" => owner = Some(given.read(parse::owner)?),
                    // A FAT volume's identity: a 32-bit serial number, not a 128-bit UUID.
                    // Each family names its own rather than one flag being truncated into
                    // whatever the format has room for.
                    "volume-id" => {
                        volume_id = Some(given.read(parse::hex32)?);
                        family_only.push((flag, FAT));
                    }
                    // An exFAT volume's identity, a flag of its own: the field is
                    // `VolumeSerialNumber`, in a structure of this format, and FAT's `BS_VolID`
                    // is a field of another. The two have one width and are two fields.
                    "volume-serial" => {
                        volume_serial = Some(given.read(parse::hex32)?);
                        family_only.push((flag, EXFAT));
                    }
                    "json" => {
                        given.alone()?;
                        json = true;
                        asks = false;
                    }
                    "force" => {
                        given.alone()?;
                        force = true;
                        asks = false;
                    }
                    "dry-run" => {
                        given.alone()?;
                        dry_run = true;
                    }
                    "manifest" => {
                        write_manifest = Some(Stream::from_value(given.raw()?));
                        asks = false;
                    }
                    "check-manifest" => {
                        check_manifest = Some(file_alone(CMD, "--check-manifest", given.raw()?)?);
                        asks = false;
                    }
                    "digest" => digests.extend(given.read(parse::digests)?),
                    "threads" => {
                        threads = Some(given.read(parse::threads)?);
                        asks = false;
                    }
                    name => {
                        let mut taken = classed.take(name, given)?;
                        if let Taken::No(given) = taken {
                            taken = ext.take(name, given)?;
                        }
                        if let Taken::No(given) = taken {
                            taken = btrfs.take(name, given)?;
                        }
                        if let Taken::No(given) = taken {
                            taken = apfs.take(name, given)?;
                        }
                        let Taken::By(families) = taken else {
                            return Err(UsageError::UnknownFlag { command: CMD, flag });
                        };
                        family_only.push((flag, families));
                    }
                }
            }
            // Which baseline an `-O` list layers over, and which vocabulary its names are
            // written in, is the family's, so a list is kept as given until `-t` has been read.
            Arg::Short('O', attached) => {
                family_only.push(("-O".to_string(), FEATURES));
                classed.features.push(args.value("-O", attached)?);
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
    let time = match classed.time {
        Some(t) => Some(t),
        None if !TIMED.contains(&fs_type.family()) => None,
        None => match source_date_epoch {
            Some(v) => {
                let t = parse::seconds(&v).map_err(value_err("SOURCE_DATE_EPOCH"))?;
                time_from_environment = Some(v);
                Some(t)
            }
            None => {
                return Err(missing("--time (or SOURCE_DATE_EPOCH)"));
            }
        },
    };
    // An option belonging to the family that was not named is refused rather than passed
    // over. Silently ignoring `--journal` on a FAT format would report a volume built the
    // way it was asked for when it was not.
    for (flag, family) in family_only {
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
            return Err(missing("--size"));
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
    if owner.is_some() && !matches!(contents, Some(Contents::Dir(_))) && apfs.volume_dirs.is_empty()
    {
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
        FsType::Ext(profile) => ext.target(profile, &classed),
        FsType::Fat(request) => fat_target(request, volume_id, &classed),
        FsType::ExFat => exfat_target(volume_serial, &classed),
        FsType::Btrfs => btrfs.target(&classed),
        FsType::Apfs => apfs.target(&classed),
    }?;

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
        threads: threads.unwrap_or_else(Threads::available),
        arguments,
        source_date_epoch: time_from_environment,
    })))
}
