//! Choosing which volume of an APFS container a read verb reads, at which snapshot, and at which
//! checkpoint of the container.
//!
//! An APFS container holds several volumes, each a filesystem of its own, so `inspect` and
//! `extract` take `--volume` and `--snapshot` for it. The selection is made when the container
//! is opened rather than after, since what a read of the wrong volume refuses would stop it
//! first.
//!
//! # The volume a read naming none reads
//!
//! The first volume this tool reads, in slot order. On a Mac's own disk the first slot holds a
//! sealed system volume, which this tool refuses, and the user's files are in a data volume
//! after it, so a volume refused by design is passed over, and the standard error says so and
//! why. A volume whose superblock cannot be read is not passed over: damage is reported where
//! it stops the read, never stepped around unasked. Where no volume reads, the first slot's
//! refusal is the answer, in the words a read naming it gets.

use std::cell::Cell;
use std::fs::File;

use ferrosys::apfs::{
    CheckpointChoice, Container, ReadError, Reader, UnreadableVolume, VolumeEntry,
};

use ferrosys::{DetectError, Family, FsReader};

use crate::args::FamilyChoice;
use crate::region::Span;
use crate::{Error, render};

/// Open the image as whichever family holds it, or as `family` where one is named, honouring
/// each part of `choice` where the image is of the family it is for, and refusing it where the
/// image is anything else.
///
/// Which family holds it is asked of `span`, the region `options` opens, with the block `span`
/// names, so a whole disk is refused with the table `detect` lists for it.
///
/// An image of another family is opened by the root, and refused by an option that does not
/// apply to it rather than by a failure to open. An image more than one family claims is
/// refused, naming them, unless `family` names the one to read. The volumes passed over on the
/// way to the one read are named on the standard error unless `said` says they were, by an
/// earlier open of the same image, and `said` then says so.
pub fn open_choosing(
    mut file: File,
    path: &str,
    span: Span,
    options: &ferrosys::OpenOptions,
    choice: &FamilyChoice,
    said: &Cell<bool>,
    family: Option<Family>,
) -> Result<FsReader<File>, Error> {
    // A copy of a superblock is ext's alone, and it is named where the start of the filesystem is
    // lost, so what the start holds is not asked: another filesystem or a table may be there.
    let family = match (choice.superblock, family) {
        (Some(_), Some(other)) if other != Family::Ext => {
            return Err(Error::NotForFamily {
                option: "--superblock",
                family: other.as_str(),
                reason: "the copies it names are of an ext filesystem's superblock",
            });
        }
        (Some(_), _) => Some(Family::Ext),
        (None, family) => family,
    };
    let detect = span.detect_options();
    let not_one = |source: DetectError| Error::NotAFilesystem {
        path: path.to_string(),
        source: source.into(),
    };
    // Where a family is named, whether it claims the image is what says which of two things a
    // refusal below is: a damaged filesystem of that family, or no filesystem of it.
    let (found, unclaimed) = match family {
        Some(family) => (
            family,
            ferrosys::detect_as(family, &mut file, &detect).err(),
        ),
        None => (
            ferrosys::detect_with(&mut file, &detect)
                .map_err(not_one)?
                .family(),
            None,
        ),
    };
    if found != Family::Apfs
        && let Some(option) = choice.volume_option()
    {
        // A btrfs keeps snapshots too, as subvolumes a path reaches, so its refusal says so
        // rather than that it has none.
        let reason = if found == Family::Btrfs && option == "--snapshot" {
            "a btrfs snapshot is a subvolume, which a path in the filesystem reaches"
        } else {
            "an image of this family holds one filesystem, where an APFS container holds \
             several volumes and their snapshots"
        };
        return Err(Error::NotForFamily {
            option,
            family: found.as_str(),
            reason,
        });
    }
    if let Some(option) = choice.checkpoint_option()
        && found != Family::Apfs
    {
        // A btrfs keeps earlier states too, by generation, so its refusal says so.
        let reason = if found == Family::Btrfs {
            "a checkpoint is a state an APFS container keeps, and an earlier state of a btrfs is \
             a generation, which --generation reads"
        } else {
            "a checkpoint is a state an APFS container keeps, and an image of this family has \
             none"
        };
        return Err(Error::NotForFamily {
            option,
            family: found.as_str(),
            reason,
        });
    }
    if let Some(generation) = choice.generation {
        if found != Family::Btrfs {
            let reason = if found == Family::Apfs {
                "a generation is a transaction a btrfs keeps the root of, and an earlier state \
                 of an APFS container is a checkpoint, which --checkpoint reads"
            } else {
                "a generation is a transaction a btrfs keeps the root of, and an image of this \
                 family keeps one state"
            };
            return Err(Error::NotForFamily {
                option: "--generation",
                family: found.as_str(),
                reason,
            });
        }
        let root = ferrosys::btrfs::RootChoice::Generation(generation);
        return ferrosys::btrfs::Reader::open_at(file, options, root)
            .map(FsReader::Btrfs)
            .map_err(|source| match (&unclaimed, &source) {
                (Some(unclaimed), _) => not_one(unclaimed.clone()),
                (None, ferrosys::btrfs::ReadError::NoSuchGeneration { .. }) => Error::NoSuchState {
                    path: path.to_string(),
                    said: source.to_string(),
                },
                (None, _) => Error::Btrfs {
                    path: path.to_string(),
                    reason: source.into(),
                },
            });
    }
    if let Some(option) = choice.clock_option()
        && !matches!(found, Family::Fat | Family::ExFat)
    {
        return Err(Error::NotForFamily {
            option,
            family: found.as_str(),
            reason: "the clock is for a time recorded as a date with no zone, and this family \
                     records each time as an instant in UTC",
        });
    }
    if choice.charset.is_some() && found != Family::Fat {
        return Err(Error::NotForFamily {
            option: "--charset",
            family: found.as_str(),
            reason: "a code page is what a FAT volume's short names are read in, and this \
                     family stores its names as text",
        });
    }
    if choice.charset.is_some() || choice.clock_option().is_some() {
        if found == Family::Fat {
            let fat = ferrosys::fat::OpenOptions::new()
                .common(options.clone())
                .charset(choice.charset.unwrap_or_default())
                .clock(choice.clock());
            return ferrosys::fat::Reader::open_with(file, &fat)
                .map(FsReader::Fat)
                .map_err(|source| match &unclaimed {
                    Some(unclaimed) => not_one(unclaimed.clone()),
                    None => Error::Fat {
                        path: path.to_string(),
                        source,
                    },
                });
        }
        let exfat = ferrosys::exfat::OpenOptions::new()
            .common(options.clone())
            .clock(choice.clock());
        return ferrosys::exfat::Reader::open_with(file, &exfat)
            .map(FsReader::ExFat)
            .map_err(|source| match &unclaimed {
                Some(unclaimed) => not_one(unclaimed.clone()),
                None => Error::ExFat {
                    path: path.to_string(),
                    source,
                },
            });
    }
    if choice.no_replay || choice.superblock.is_some() {
        if found != Family::Ext {
            return Err(Error::NotForFamily {
                option: "--no-replay",
                family: found.as_str(),
                reason: "a replayed journal is ext's, and an image of this family is read as it \
                         stands",
            });
        }
        let mut ext = ferrosys::ext::OpenOptions::new().common(options.clone());
        if choice.no_replay {
            ext = ext.recovery(ferrosys::ext::JournalRecovery::AsOnDisk);
        }
        ext.superblock = choice.superblock;
        return ferrosys::ext::Reader::open_with(file, &ext)
            .map(FsReader::Ext)
            .map_err(|source| match &unclaimed {
                _ if matches!(source, ferrosys::ext::ReadError::NoSuperblockCopy { .. }) => {
                    Error::NoSuperblockCopy {
                        path: path.to_string(),
                        source,
                    }
                }
                // Whether the start of the image is ext's says nothing of a copy that is.
                Some(unclaimed) if choice.superblock.is_none() => not_one(unclaimed.clone()),
                _ => Error::Ext {
                    path: path.to_string(),
                    source,
                },
            });
    }
    if found != Family::Apfs {
        return ferrosys::open_as(found, file, options).map_err(|source| Error::NotAFilesystem {
            path: path.to_string(),
            source,
        });
    }
    // What the container and the volume refuse is refused as the root's open refuses it; a
    // snapshot is read once its volume has opened, so what it fails on is classed as a read of
    // the volume is.
    let refused = |source| Error::Apfs {
        path: path.to_string(),
        source,
    };
    let container = Container::open_at(file, options, checkpoint(choice));
    let container = container.map_err(|source| match (&unclaimed, &source) {
        (Some(unclaimed), _) => not_one(unclaimed.clone()),
        (None, ReadError::NoSuchCheckpoint { .. }) => Error::NoSuchState {
            path: path.to_string(),
            said: source.to_string(),
        },
        (None, _) => refused(source),
    })?;
    let entry = match choice.volume.as_deref() {
        Some(wanted) => named(&container, wanted).map_err(|e| e.into_error(path))?,
        None => first_read(&container, said).map_err(|e| e.into_error(path))?,
    };
    let mut reader = Reader::over(container, entry).map_err(refused)?;
    if let Some(name) = &choice.snapshot {
        let held = reader.snapshots().map_err(crate::from_apfs_read)?;
        if !held.iter().any(|s| &s.name == name) {
            return Err(Error::NoSuchSnapshot {
                wanted: render::printable(name),
                holds: listed(held.iter().map(|s| render::printable(&s.name))),
            });
        }
        reader = reader.at_snapshot(name).map_err(crate::from_apfs_read)?;
    }
    Ok(FsReader::Apfs(reader))
}

/// The checkpoint `choice` reads an APFS container at.
fn checkpoint(choice: &FamilyChoice) -> CheckpointChoice {
    match choice.checkpoint {
        _ if choice.newest_checkpoint => CheckpointChoice::Newest,
        Some(xid) => CheckpointChoice::Transaction(xid),
        None => CheckpointChoice::AsMounted,
    }
}

/// What a report of an APFS image falls back to where what `--volume` and `--snapshot` chose
/// does not open.
pub enum Unopened {
    /// The container by itself: the volume chosen does not open, or the container lists none.
    Container(Box<Container<File>>),
    /// The volume chosen as it is, which opens where the snapshot of it chosen does not.
    Volume(Box<Reader<File>>),
}

/// What a report falls back to where opening the image as `choice` chose failed as `refused`
/// for what the container's own bytes hold, since a container whose volume or snapshot does
/// not open, or that lists no volume, is still one to report on: the volume as it is where a
/// snapshot of it is what did not open, and the container by itself otherwise, each with the
/// slot of the volume chosen where its superblock was read. [`None`] where the failure says
/// nothing of the sort, or the container does not open either.
pub fn without_its_volume(
    image: &std::path::Path,
    options: &ferrosys::OpenOptions,
    choice: &FamilyChoice,
    refused: &Error,
) -> Option<(Unopened, Option<usize>)> {
    let malformed =
        |reason: ferrosys::TreeError| matches!(reason, ferrosys::TreeError::Malformed { .. });
    let falls_back = match refused {
        Error::Apfs { source, .. } => malformed(ferrosys::TreeError::from(source.clone())),
        // A read past opening, which is where a snapshot is read.
        Error::Tree(reason) => choice.snapshot.is_some() && malformed(reason.clone()),
        Error::NoVolume { .. } => true,
        _ => false,
    };
    if !falls_back {
        return None;
    }
    let open = || Container::open_at(File::open(image).ok()?, options, checkpoint(choice)).ok();
    let container = open()?;
    let chosen = match choice.volume.as_deref() {
        Some(wanted) => named(&container, wanted),
        // What was passed over on the way was said when the volume was opened.
        None => first_read(&container, &Cell::new(true)),
    };
    let Ok(volume) = chosen else {
        return Some((Unopened::Container(Box::new(container)), None));
    };
    let slot = Some(volume.slot);
    if choice.snapshot.is_none() {
        return Some((Unopened::Container(Box::new(container)), slot));
    }
    // A volume that opens is one whose snapshot is what did not.
    match Reader::over(container, volume) {
        Ok(reader) => Some((Unopened::Volume(Box::new(reader)), slot)),
        Err(_) => Some((Unopened::Container(Box::new(open()?)), slot)),
    }
}

/// Why no volume was chosen, before it is told with the image's path.
enum Unchosen {
    /// The volume chosen, or the first slot, refused, with its reason.
    Refused(ReadError),
    /// No volume answers the name, identifier or number asked for.
    NoSuchVolume { wanted: String, holds: String },
    /// More than one volume has the name asked for.
    Ambiguous { wanted: String, slots: String },
    /// The container lists no volume.
    Empty,
}

impl Unchosen {
    fn into_error(self, path: &str) -> Error {
        match self {
            Unchosen::Refused(source) => Error::Apfs {
                path: path.to_string(),
                source,
            },
            Unchosen::NoSuchVolume { wanted, holds } => Error::NoSuchVolume { wanted, holds },
            Unchosen::Ambiguous { wanted, slots } => Error::AmbiguousVolume { wanted, slots },
            Unchosen::Empty => Error::NoVolume {
                path: path.to_string(),
            },
        }
    }
}

/// The volume `wanted` names: by name first, then by the identifier a report prints for it,
/// dashed or bare, and by slot number where neither answers. A name two volumes share names
/// neither, and a slot the container could not read is refused with why.
fn named(container: &Container<File>, wanted: &[u8]) -> Result<VolumeEntry, Unchosen> {
    let volumes = container.volumes();
    let by_name: Vec<&VolumeEntry> = volumes.iter().filter(|v| v.name() == wanted).collect();
    match by_name.as_slice() {
        [one] => return Ok((*one).clone()),
        [] => {}
        several => {
            return Err(Unchosen::Ambiguous {
                wanted: render::printable(wanted),
                slots: listed(several.iter().map(|v| v.slot.to_string())),
            });
        }
    }
    let bare = |text: &str| text.replace('-', "").to_ascii_lowercase();
    if let Ok(text) = std::str::from_utf8(wanted)
        && let Some(volume) = volumes
            .iter()
            .find(|v| bare(&render::uuid(&v.superblock.uuid)) == bare(text))
    {
        return Ok(volume.clone());
    }
    let slot: Option<usize> = std::str::from_utf8(wanted)
        .ok()
        .and_then(|text| text.parse().ok());
    if let Some(slot) = slot {
        if let Some(volume) = volumes.iter().find(|v| v.slot == slot) {
            return Ok(volume.clone());
        }
        if let Some(unread) = container
            .unreadable_volumes()
            .iter()
            .find(|u| u.slot == slot)
        {
            return Err(Unchosen::Refused(unread.error.clone()));
        }
    }
    Err(Unchosen::NoSuchVolume {
        wanted: if wanted.is_empty() {
            "named by an empty name".to_string()
        } else {
            render::printable(wanted)
        },
        holds: listed(
            volumes
                .iter()
                .map(|v| format!("{} (slot {})", render::printable(v.name()), v.slot)),
        ),
    })
}

/// One slot the container lists, in a read naming no volume.
enum Slot<'c> {
    /// A volume whose superblock was read.
    Volume(&'c VolumeEntry),
    /// One whose superblock could not be.
    Unreadable(&'c UnreadableVolume),
}

/// How a read naming no volume takes a slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    /// This tool reads its volume.
    Reads,
    /// This tool refuses its volume by design: encrypted, sealed, a feature it does not read.
    Refused,
    /// Its superblock could not be read.
    Unreadable,
}

impl Slot<'_> {
    fn slot(&self) -> usize {
        match self {
            Slot::Volume(v) => v.slot,
            Slot::Unreadable(u) => u.slot,
        }
    }

    fn status(&self) -> Status {
        match self {
            Slot::Volume(v) if v.refusal().is_none() => Status::Reads,
            Slot::Volume(_) => Status::Refused,
            Slot::Unreadable(_) => Status::Unreadable,
        }
    }

    /// Why a read of it is refused, where it is.
    fn why(&self) -> Option<ReadError> {
        match self {
            Slot::Volume(v) => v.refusal(),
            Slot::Unreadable(u) => Some(u.error.clone()),
        }
    }

    /// The slot as a person names it.
    fn shown(&self) -> String {
        match self {
            Slot::Volume(v) => format!("volume {} ({})", v.slot, render::printable(v.name())),
            Slot::Unreadable(u) => format!("volume {}", u.slot),
        }
    }
}

/// The volume a read naming none reads (see the module documentation), with a line on the
/// standard error for each volume before it that was passed over, unless `said` says those
/// lines were written.
fn first_read(container: &Container<File>, said: &Cell<bool>) -> Result<VolumeEntry, Unchosen> {
    let mut slots: Vec<Slot<'_>> = container
        .volumes()
        .iter()
        .map(Slot::Volume)
        .chain(container.unreadable_volumes().iter().map(Slot::Unreadable))
        .collect();
    slots.sort_by_key(Slot::slot);
    if slots.is_empty() {
        return Err(Unchosen::Empty);
    }
    let statuses: Vec<Status> = slots.iter().map(Slot::status).collect();
    match default_slot(&statuses) {
        Ok(at) => {
            let Slot::Volume(volume) = slots[at] else {
                unreachable!("a slot that reads holds a volume whose superblock was read");
            };
            if said.replace(true) {
                return Ok(volume.clone());
            }
            for passed in &slots[..at] {
                let why = passed.why().map(|e| e.to_string()).unwrap_or_default();
                noteln!(
                    "{}: {} is not read here: {why}",
                    crate::args::TOOL,
                    passed.shown()
                );
            }
            if at > 0 {
                noteln!(
                    "{}: reading {}; --volume names another",
                    crate::args::TOOL,
                    slots[at].shown()
                );
            }
            Ok(volume.clone())
        }
        Err(at) => Err(Unchosen::Refused(
            slots[at].why().expect("a slot that does not read says why"),
        )),
    }
}

/// Which of `statuses`, each a slot's in slot order, a read naming no volume reads, by its
/// place: the first that reads, passing over the ones before it this tool refuses by design.
/// Where a slot whose superblock cannot be read comes first, or no slot reads, the answer is
/// the place of the slot whose refusal is the reason: that one, or the first.
fn default_slot(statuses: &[Status]) -> Result<usize, usize> {
    for (at, status) in statuses.iter().enumerate() {
        match status {
            Status::Reads => return Ok(at),
            Status::Refused => {}
            Status::Unreadable => return Err(at),
        }
    }
    Err(0)
}

/// `items` as a comma-separated list, or `none`.
fn listed(items: impl Iterator<Item = String>) -> String {
    let list: Vec<String> = items.collect();
    if list.is_empty() {
        "none".to_string()
    } else {
        list.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::{Status, default_slot};

    #[test]
    fn a_read_naming_no_volume_passes_over_a_refusal_and_stops_at_damage() {
        use Status::{Reads, Refused, Unreadable};
        // A Mac's own disk: the sealed system volume, then the data volume.
        assert_eq!(default_slot(&[Refused, Reads]), Ok(1));
        assert_eq!(default_slot(&[Reads, Refused]), Ok(0));
        assert_eq!(default_slot(&[Refused, Refused, Reads]), Ok(2));
        // Damage is the answer where it comes first, and the first slot where nothing reads.
        assert_eq!(default_slot(&[Unreadable, Reads]), Err(0));
        assert_eq!(default_slot(&[Refused, Unreadable, Reads]), Err(1));
        assert_eq!(default_slot(&[Refused, Refused]), Err(0));
    }
}
