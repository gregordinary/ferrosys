//! The APFS body of an `inspect` report: the container, every volume it lists, and the
//! snapshots of the volume the report reads.
//!
//! Everything here is APFS's own vocabulary — a container, a checkpoint, a volume and its role,
//! a snapshot. The envelope above this module carries the five fields that mean the same thing
//! for every family and knows none of it.
//!
//! # A container of volumes, and a report of one of them
//!
//! A container lists up to a hundred volumes, each a filesystem of its own, so the body has a
//! line for every one — its name, its role and group, its identifier, whether its names fold
//! case, and whether this tool reads it, or, where its superblock could not be read, why — and
//! says which one the scan read. That is the volume
//! `--volume` names, or the one in the container's first slot, and `--snapshot` names one of
//! its snapshots instead of the volume as it is.
//!
//! Where that volume does not open for what its own objects hold, the container and every other
//! volume in it are reported on all the same, with why that one is not read, and the scan is of
//! what the container keeps that no one volume does; so is a container that lists no volume.
//! Where the volume opens and the snapshot of it named does not, the report is of the volume as
//! it is, and says why the snapshot is not read.

use std::fs::File;

use ferrosys::FindingReport;
use ferrosys::apfs::ondisk::{ModifiedBy, role_name};
use ferrosys::apfs::{
    BlockZero, Container, KeptCheckpoint, NameKind, Reader, Snapshot, UnreadableVolume, VolumeEntry,
};

use crate::apfs::Unopened;
use crate::args::InspectArgs;
use crate::inspect::{Dialect, Head, Report};
use crate::{Error, render};

/// Describe the APFS container `reader` is open over, and the volume it reads.
pub fn report(
    mut reader: Reader<File>,
    args: &InspectArgs,
    dialect: Dialect,
) -> Result<Report, Error> {
    refuse_options(args)?;

    // A scan reads every node of the volume's file-system tree and holds the volume to its
    // own counts. It does not read file data, which APFS carries no checksum over.
    let findings = if args.quick {
        None
    } else {
        Some(reader.scan().to_report())
    };

    Ok(rendered(&Described::of(&mut reader), findings, dialect))
}

/// Describe what `unopened` holds in place of what a report of it would read, which `refused`
/// says did not open: the container by itself, without the volume in `slot` where its
/// superblock was read, or the volume as it is, without the snapshot `--snapshot` named.
pub fn report_without(
    unopened: Unopened,
    slot: Option<usize>,
    refused: &Error,
    args: &InspectArgs,
    dialect: Dialect,
) -> Result<Report, Error> {
    refuse_options(args)?;
    let why = match refused {
        Error::Apfs { source, .. } => Some(source.to_string()),
        Error::Tree(ferrosys::TreeError::Malformed { detail, .. }) => Some(detail.clone()),
        _ => None,
    };
    let (described, findings) = match unopened {
        Unopened::Container(mut container) => {
            let findings = (!args.quick).then(|| container.scan().to_report());
            let mut described = Described::of_container(&container);
            described.unopened = slot.zip(why);
            (described, findings)
        }
        Unopened::Volume(mut reader) => {
            let findings = (!args.quick).then(|| reader.scan().to_report());
            let mut described = Described::of(&mut reader);
            described.unopened_snapshot = args.choice.snapshot.clone().zip(why);
            (described, findings)
        }
    };
    Ok(rendered(&described, findings, dialect))
}

/// Refuse the options that ask for what this format does not hold.
fn refuse_options(args: &InspectArgs) -> Result<(), Error> {
    super::refuse_data(
        args,
        "apfs",
        "an APFS container checksums its metadata blocks, and records none for a file",
    )?;
    super::refuse_groups(
        args,
        "apfs",
        "block groups are how an ext filesystem divides itself, and an APFS container is one \
         pool of blocks its volumes share",
    )
}

/// The report of what was described, in whichever dialect was asked for.
fn rendered(described: &Described, findings: Option<FindingReport>, dialect: Dialect) -> Report {
    let head = Head {
        family: "apfs",
        // One format with no lineage to spell, so the family is the variant.
        variant: "apfs",
        size: described
            .block_count
            .saturating_mul(u64::from(described.block_size)),
        allocation_unit: u64::from(described.block_size),
        identifier: render::uuid(&described.uuid),
    };
    let body = match dialect {
        Dialect::Table => table(described),
        Dialect::Json => json(described),
        Dialect::None => String::new(),
    };
    Report {
        head,
        findings,
        body,
    }
}

/// Everything the two renderings say, gathered once so they say the same things.
struct Described {
    uuid: [u8; 16],
    block_size: u32,
    block_count: u64,
    /// The transaction of the checkpoint the container is read at.
    xid: u64,
    /// Why macOS does not load that checkpoint, where `--newest-checkpoint` chose one it does not.
    not_loaded: Option<&'static str>,
    /// The transaction of the checkpoint macOS mounts, where `--checkpoint` chose another.
    chosen_over: Option<u64>,
    /// The block of the superblock of the checkpoint read.
    checkpoint_address: u64,
    /// Every checkpoint the descriptor area keeps a superblock of, newest first.
    checkpoints: Vec<KeptCheckpoint>,
    /// Newer checkpoints opening passed over because a write did not finish them.
    passed_over: usize,
    /// How block zero's copy of the container superblock stands to the live one.
    block_zero: BlockZero,
    features: [(&'static str, u64); 3],
    max_volumes: u32,
    volumes: Vec<VolumeEntry>,
    /// The volumes the container lists whose superblock could not be read.
    unreadable: Vec<UnreadableVolume>,
    /// The slot of the volume the report reads, where it reads one.
    reading: Option<usize>,
    /// The slot of the volume asked for that did not open, and why.
    unopened: Option<(usize, String)>,
    /// The snapshot asked for that did not open, by name, and why.
    unopened_snapshot: Option<(Vec<u8>, String)>,
    /// The snapshot it reads, where it reads one.
    snapshot: Option<Snapshot>,
    /// The snapshots of the volume the report reads, or why its snapshot tree could not be
    /// listed.
    snapshots: Result<Vec<Snapshot>, String>,
}

impl Described {
    /// The container by itself, read at no volume.
    fn of_container(container: &Container<File>) -> Self {
        let sb = container.superblock();
        Self {
            uuid: sb.uuid,
            block_size: sb.block_size,
            block_count: sb.block_count,
            xid: container.xid(),
            not_loaded: container.not_loaded(),
            chosen_over: container.chosen_over(),
            checkpoint_address: container.checkpoint_address(),
            checkpoints: container.checkpoints().to_vec(),
            passed_over: container.passed_over().len(),
            block_zero: container.block_zero(),
            features: [
                ("features", sb.features),
                ("readonly_compatible", sb.readonly_compatible_features),
                ("incompatible", sb.incompatible_features),
            ],
            max_volumes: sb.max_volumes,
            volumes: container.volumes().to_vec(),
            unreadable: container.unreadable_volumes().to_vec(),
            reading: None,
            unopened: None,
            unopened_snapshot: None,
            snapshot: None,
            snapshots: Ok(Vec::new()),
        }
    }

    /// The container, and the volume of it `reader` reads.
    fn of(reader: &mut Reader<File>) -> Self {
        // Listing what the volume keeps is a read of its snapshot tree, which a damaged one
        // fails. The scan reports that as a finding, and the description says it, so a report
        // made without a scan does not read as a volume with no snapshots.
        let snapshots = reader.snapshots().map_err(|e| e.to_string());
        Self {
            reading: Some(reader.volume().slot),
            snapshot: reader.snapshot().cloned(),
            snapshots,
            ..Self::of_container(reader.container())
        }
    }

    /// Why `snapshot` did not open, where it is the one asked for and it did not.
    fn snapshot_unread(&self, snapshot: &Snapshot) -> Option<&str> {
        self.unopened_snapshot
            .as_ref()
            .filter(|(name, _)| *name == snapshot.name)
            .map(|(_, why)| why.as_str())
    }

    /// Why this tool does not read `volume`, where it does not.
    fn unread(&self, volume: &VolumeEntry) -> Option<String> {
        let unopened = self
            .unopened
            .as_ref()
            .filter(|(slot, _)| *slot == volume.slot);
        volume
            .refusal()
            .map(|why| why.to_string())
            .or_else(|| unopened.map(|(_, why)| why.clone()))
    }
}

/// How a volume's names compare: what its incompatible features say about case and
/// normalization.
///
/// The two kinds a format writes are the words `format --volume` takes, from the one table
/// both read. The third, which keeps a name's composition as well as its case, is one this
/// tool reads and does not write, so no option takes its word.
fn names(volume: &VolumeEntry) -> &'static str {
    NameKind::of_volume(&volume.superblock)
        .map_or("case-sensitive, normalization-sensitive", NameKind::as_str)
}

/// A role as the format names it, or its value where the format names none.
fn role(volume: &VolumeEntry) -> String {
    let value = volume.superblock.role;
    role_name(value).map_or_else(|| format!("{value:#x}"), str::to_string)
}

/// A volume's name as a person reads it, or that it has none.
fn volume_name(volume: &VolumeEntry) -> String {
    if volume.name().is_empty() {
        "<none>".to_string()
    } else {
        render::printable(volume.name())
    }
}

/// Whole seconds since 1970 of a time the format keeps in nanoseconds.
fn seconds(nanos: u64) -> i64 {
    (nanos / 1_000_000_000) as i64
}

/// The programs the volume records as having modified it, newest first. An entry never written
/// is all zeros.
fn modified_by(volume: &VolumeEntry) -> impl Iterator<Item = &ModifiedBy> {
    let entries = volume.superblock.modified_by.iter();
    entries.filter(|e| !e.name().is_empty() || e.timestamp != 0 || e.last_xid != 0)
}

/// A program the volume records, when it wrote, and the last transaction it wrote.
fn program(entry: &ModifiedBy) -> String {
    let mut text = render::printable(entry.name());
    if entry.timestamp != 0 {
        text += &format!(", {}", render::iso8601(seconds(entry.timestamp)));
    }
    if entry.last_xid != 0 {
        text += &format!(", transaction {}", entry.last_xid);
    }
    text
}

/// One checkpoint as a person reads it: the transaction `--checkpoint` takes, whether it is
/// whole, and whether it is the one macOS mounts or the one read at the block `read`.
fn kept_checkpoint(checkpoint: &KeptCheckpoint, read: u64) -> String {
    let mut text = format!("transaction {}", checkpoint.xid);
    match checkpoint.broken {
        None => text += ", whole",
        Some(why) => text += &format!(", not whole: {why}"),
    }
    if checkpoint.mounted {
        text += ", the one macOS mounts";
    }
    if checkpoint.address == read && !checkpoint.mounted {
        text += ", the one read";
    }
    text
}

/// The description a person reads.
fn table(described: &Described) -> String {
    let mut rows = render::Rows::report();
    let mut line = |k: &str, v: String| rows.row(k, v);

    line("Block count:", described.block_count.to_string());
    line("Block size:", described.block_size.to_string());
    line("Transaction:", described.xid.to_string());
    if let Some(why) = described.not_loaded {
        line("Checkpoint:", format!("not one macOS loads: {why}"));
    }
    if let Some(mounted) = described.chosen_over {
        line(
            "Checkpoint:",
            format!("chosen by its transaction, and macOS mounts the one of transaction {mounted}"),
        );
    }
    for checkpoint in &described.checkpoints {
        line(
            &format!("Checkpoint at {}:", checkpoint.address),
            kept_checkpoint(checkpoint, described.checkpoint_address),
        );
    }
    // Block zero holding an older transaction than the live checkpoint is a container a
    // driver did not unmount cleanly, as a checkpoint a write did not finish is.
    let dirty =
        described.passed_over != 0 || matches!(described.block_zero, BlockZero::Older { .. });
    line("Container state:", render::volume_state(dirty, false));
    line("Block zero:", described.block_zero.to_string());
    for ((_, bits), label) in described.features.iter().zip([
        "Compatible features:",
        "Read-only compatible:",
        "Incompatible features:",
    ]) {
        line(label, format!("{bits:#x}"));
    }
    line(
        "Volumes:",
        format!(
            "{} of {}",
            described.volumes.len() + described.unreadable.len(),
            described.max_volumes
        ),
    );

    // Each slot in its place: one whose superblock could not be read says why, and nothing
    // else is known of it.
    let mut slots: Vec<(usize, Option<&VolumeEntry>)> = described
        .volumes
        .iter()
        .map(|v| (v.slot, Some(v)))
        .chain(described.unreadable.iter().map(|u| (u.slot, None)))
        .collect();
    slots.sort_by_key(|(slot, _)| *slot);
    for (slot, volume) in slots {
        rows.blank();
        let mut line = |k: &str, v: String| rows.row(k, v);
        let Some(volume) = volume else {
            let why = described.unreadable.iter().find(|u| u.slot == slot);
            line(&format!("Volume {slot}:"), "<unreadable>".to_string());
            line(
                "  Read here:",
                format!(
                    "no: {}",
                    why.map(|u| u.error.to_string()).unwrap_or_default()
                ),
            );
            continue;
        };
        let sb = &volume.superblock;
        line(&format!("Volume {}:", volume.slot), volume_name(volume));
        line("  Role:", role(volume));
        // A group is named by the identifier its Data volume carries as its own, so a reader
        // of the report finds the other member by it.
        if sb.volume_group != [0; 16] {
            line("  Volume group:", render::uuid(&sb.volume_group));
        }
        line("  Identifier:", render::uuid(&sb.uuid));
        line("  Names:", names(volume).to_string());
        line(
            "  Features:",
            format!(
                "{:#x}, read-only compatible {:#x}, incompatible {:#x}",
                sb.features, sb.readonly_compatible_features, sb.incompatible_features
            ),
        );
        line(
            "  Holds:",
            format!(
                "{} files, {} directories, {} symbolic links, {} other",
                sb.file_count, sb.directory_count, sb.symlink_count, sb.other_count
            ),
        );
        line("  Snapshots:", sb.snapshot_count.to_string());
        if sb.root_to_xid != 0 {
            line(
                "  Roots from:",
                format!("the snapshot of transaction {}", sb.root_to_xid),
            );
        }
        line("  Blocks allocated:", sb.allocated_blocks.to_string());
        line("  Formatted by:", program(&sb.formatted_by));
        // Newest first, as the volume keeps them.
        for entry in modified_by(volume) {
            line("  Modified by:", program(entry));
        }
        if sb.last_modified != 0 {
            line(
                "  Last modified:",
                render::iso8601(seconds(sb.last_modified)),
            );
        }
        if sb.unmount_time != 0 {
            line(
                "  Last unmounted:",
                render::iso8601(seconds(sb.unmount_time)),
            );
        }
        line(
            "  Read here:",
            match described.unread(volume) {
                None if described.reading == Some(volume.slot) => {
                    "yes, and reported on".to_string()
                }
                None => "yes".to_string(),
                Some(why) => format!("no: {why}"),
            },
        );
    }

    let listed: &[Snapshot] = described.snapshots.as_deref().unwrap_or_default();
    if let Err(why) = &described.snapshots {
        rows.blank();
        rows.row("Snapshots:", format!("not listed: {why}"));
    }
    if !listed.is_empty() {
        rows.blank();
        let mut line = |k: &str, v: String| rows.row(k, v);
        for snapshot in listed {
            let mut note = format!(
                "transaction {}, taken {}",
                snapshot.xid,
                render::iso8601(snapshot.created.secs)
            );
            if described
                .snapshot
                .as_ref()
                .is_some_and(|s| s.xid == snapshot.xid)
            {
                note += ", reported on";
            }
            if let Some(why) = described.snapshot_unread(snapshot) {
                note += &format!(", not read: {why}");
            }
            line(
                &format!("Snapshot {}:", render::printable(&snapshot.name)),
                note,
            );
        }
    }
    rows.finish()
}

/// The description a machine reads: the object the envelope splices under `"apfs"`.
fn json(described: &Described) -> String {
    let mut out = String::new();
    let mut apfs = crate::json::Object::new(&mut out);

    let mut c = apfs.obj("container");
    c.u64("block_count", described.block_count);
    c.u64("block_size", u64::from(described.block_size));
    c.u64("transaction", described.xid);
    if let Some(why) = described.not_loaded {
        c.str("checkpoint_not_loaded", why);
    }
    if let Some(mounted) = described.chosen_over {
        c.u64("checkpoint_chosen_over", mounted);
    }
    c.u64("checkpoints_passed_over", described.passed_over as u64);
    // Newest first, as the library lists them.
    let mut kept = c.arr("checkpoints");
    for checkpoint in &described.checkpoints {
        let mut o = kept.obj();
        o.u64("block", checkpoint.address);
        o.u64("transaction", checkpoint.xid);
        o.bool("whole", checkpoint.broken.is_none());
        o.bool("mounted", checkpoint.mounted);
        o.bool("read", checkpoint.address == described.checkpoint_address);
        o.end();
    }
    kept.end();
    c.str("block_zero", &described.block_zero.to_string());
    c.u64("max_volumes", u64::from(described.max_volumes));
    let mut f = c.obj("features");
    for (word, bits) in described.features {
        f.u64(word, bits);
    }
    f.end();
    c.end();

    let mut v = apfs.arr("volumes");
    for volume in &described.volumes {
        let sb = &volume.superblock;
        let mut o = v.obj();
        o.u64("slot", volume.slot as u64);
        o.bytes("name", volume.name());
        o.str("role", &role(volume));
        // A volume in no group, and one rooted at no snapshot, has no field for either, as the
        // table gives no line for either.
        if sb.volume_group != [0; 16] {
            o.str("volume_group", &render::uuid(&sb.volume_group));
        }
        o.str("uuid", &render::uuid(&sb.uuid));
        o.str("names", names(volume));
        o.u64("features", sb.features);
        o.u64(
            "readonly_compatible_features",
            sb.readonly_compatible_features,
        );
        o.u64("incompatible_features", sb.incompatible_features);
        o.u64("files", sb.file_count);
        o.u64("directories", sb.directory_count);
        o.u64("symlinks", sb.symlink_count);
        o.u64("other", sb.other_count);
        o.u64("snapshots", sb.snapshot_count);
        if sb.root_to_xid != 0 {
            o.u64("roots_from_transaction", sb.root_to_xid);
        }
        o.u64("blocks_allocated", sb.allocated_blocks);
        o.bytes("formatted_by", sb.formatted_by.name());
        // Seconds since the epoch, and zero for one the volume does not record.
        o.i64("formatted", seconds(sb.formatted_by.timestamp));
        let mut m = o.arr("modified_by");
        for entry in modified_by(volume) {
            let mut e = m.obj();
            e.bytes("program", entry.name());
            e.i64("time", seconds(entry.timestamp));
            e.u64("transaction", entry.last_xid);
            e.end();
        }
        m.end();
        o.i64("last_modified", seconds(sb.last_modified));
        o.i64("last_unmounted", seconds(sb.unmount_time));
        match described.unread(volume) {
            None => o.bool("readable", true),
            Some(why) => {
                o.bool("readable", false);
                o.str("refusal", &why);
            }
        }
        o.bool("reported_on", described.reading == Some(volume.slot));
        o.end();
    }
    v.end();

    let mut u = apfs.arr("unreadable_volumes");
    for unread in &described.unreadable {
        let mut o = u.obj();
        o.u64("slot", unread.slot as u64);
        o.u64("oid", unread.oid);
        o.str("error", &unread.error.to_string());
        o.end();
    }
    u.end();

    if let Err(why) = &described.snapshots {
        apfs.str("snapshots_not_listed", why);
    }
    let mut s = apfs.arr("snapshots");
    for snapshot in described.snapshots.as_deref().unwrap_or_default() {
        let mut o = s.obj();
        o.bytes("name", &snapshot.name);
        o.u64("transaction", snapshot.xid);
        o.i64("created", snapshot.created.secs);
        if let Some(uuid) = snapshot.uuid {
            o.str("uuid", &render::uuid(&uuid));
        }
        o.bool(
            "reported_on",
            described
                .snapshot
                .as_ref()
                .is_some_and(|r| r.xid == snapshot.xid),
        );
        if let Some(why) = described.snapshot_unread(snapshot) {
            o.str("refusal", why);
        }
        o.end();
    }
    s.end();

    apfs.end();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_given_with_when_it_wrote_and_what_it_wrote_last() {
        let mut id = [0; 32];
        id[..12].copy_from_slice(b"a driver (1)");
        let mut entry = ModifiedBy {
            id,
            timestamp: 1_700_000_000_999_999_999,
            last_xid: 11,
        };
        assert_eq!(
            program(&entry),
            "a driver (1), 2023-11-14T22:13:20Z, transaction 11"
        );
        // What an entry leaves zero is left out.
        (entry.timestamp, entry.last_xid) = (0, 0);
        assert_eq!(program(&entry), "a driver (1)");
    }
}
