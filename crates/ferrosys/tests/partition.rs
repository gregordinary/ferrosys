//! The partition locator held to the tools that write tables.
//!
//! The pinned `sfdisk`, from `util-linux`, writes every GPT and MBR here from a script and reads
//! each back as JSON. The pinned GNU `parted` writes every Apple partition map and reads it back
//! in its machine format. Three gates read what they write:
//!
//! - **Differential.** Each row is a table one of them wrote, and [`partition::locate`]'s answer
//!   is held to the tool's own reading field by field: number, start, size, type, unique GUID,
//!   name and attributes. The rows of each scheme are a covering array, and each array asserts
//!   the pairs it does not carry.
//! - **Damage.** Each row is a differential row with one thing broken, and asserts the anomaly
//!   or the refusal that names it, by kind and severity.
//! - **False positives.** No family claims a disk a differential row wrote, and no table is
//!   found in a filesystem: every image committed beside the crate and every bare filesystem the
//!   pinned formatters write locates as none.
//!
//! A fourth gate reads tables neither tool wrote: the disks macOS's own `hdiutil` and `diskutil`
//! partitioned, from the macOS corpus. Each is held to the macOS kernel's reading of it, the
//! media it made of every partition, at each of the four logical blocks a device can have.
//!
//! The fuzz target's seeds are rows of the first two gates, and each committed seed is held to
//! the bytes the pinned tool writes for its row.
//!
//! `FERROSYS_PARTITION_DISKS`, beside `FERROSYS_REQUIRE_HOST_TOOLS`, names a directory each
//! differential and damage row's disk is written to once its answer is held, for another reader
//! of tables to be held to the same disks.

mod util;

use std::collections::BTreeSet;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use ferrosys::partition::{
    self, AnomalyKind, DiskId, Entry, LocateError, LogicalBlock, Role, Scheme, Table,
};
use ferrosys::{DetectError, DetectOptions, Severity};
use serde_json::Value;

/// Every disk a row writes: a mebibyte, which holds each row's table and keeps each one small
/// enough to be a fuzz seed.
const DISK: u64 = 1 << 20;

/// The table tools the gates write with.
fn table_tools() -> bool {
    util::available("sfdisk") && util::available("parted")
}

/// A sparse file of [`DISK`] bytes at `path`.
fn blank(path: &Path, len: u64) {
    std::fs::File::create(path)
        .and_then(|f| f.set_len(len))
        .unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
}

/// Run `name` with `args`, `input` on its standard input, and require it to succeed.
fn run(name: &str, args: &[&str], input: &str) -> String {
    let mut child = util::tool(name)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("run {name}: {e}"));
    child
        .stdin
        .take()
        .expect("a piped standard input")
        .write_all(input.as_bytes())
        .unwrap_or_else(|e| panic!("write to {name}: {e}"));
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait for {name}: {e}"));
    assert!(
        out.status.success(),
        "{name} {args:?} failed:\n{input}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap_or_else(|e| panic!("{name} printed no text: {e}"))
}

/// Write `script` to `path` with the pinned `sfdisk` at `sector` bytes a sector, and read the
/// table back as the tool's JSON.
fn sfdisk(path: &Path, sector: u32, script: &str) -> Value {
    let sector = sector.to_string();
    let disk = path.to_str().expect("a path in text");
    run(
        "sfdisk",
        &[
            "--no-reread",
            "--no-tell-kernel",
            "--sector-size",
            &sector,
            disk,
        ],
        script,
    );
    let json = run("sfdisk", &["--sector-size", &sector, "--json", disk], "");
    let mut read: Value = serde_json::from_str(&json).expect("sfdisk --json prints JSON");
    read["partitiontable"].take()
}

/// A partition's number as `sfdisk` names its node: the disk's path and the number.
fn node_number(part: &Value, path: &Path) -> u32 {
    let node = part["node"].as_str().expect("a node");
    node.strip_prefix(path.to_str().expect("a path in text"))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{node} is not a partition of {}", path.display()))
}

/// A JSON number as a `u64`.
fn number(value: &Value) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("{value} is not a number"))
}

/// The table of `image`, which a row's tool wrote and which must locate.
fn located(name: &str, image: &[u8]) -> Table {
    partition::locate(Cursor::new(image)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Where `FERROSYS_PARTITION_DISKS` names a directory, write row `name`'s disk there as
/// `NAME.img`, once the locator's answer for it is held.
///
/// The differential and damage rows are tables the pinned tools wrote, with what the locator
/// answers for each held beside them, so they are what another reader of tables is held to the
/// locator by: a kernel's own partition scan, say. A disk handed out is one the pinned tools
/// wrote, so the variable is honoured only beside `FERROSYS_REQUIRE_HOST_TOOLS`, under which a
/// tool of another release fails the run.
fn hand_out(name: &str, image: &[u8]) {
    let Some(dir) = std::env::var_os("FERROSYS_PARTITION_DISKS") else {
        return;
    };
    assert!(
        std::env::var_os("FERROSYS_REQUIRE_HOST_TOOLS").is_some(),
        "FERROSYS_PARTITION_DISKS hands out disks the pinned tools wrote, so it needs \
         FERROSYS_REQUIRE_HOST_TOOLS beside it"
    );
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    let path = dir.join(format!("{name}.img"));
    std::fs::write(&path, image).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

/// The bits `sfdisk` prints a GPT entry's attributes as: a word for each of the three the
/// specification defines, and the type's own bits after `GUID:`.
fn attribute_bits(text: &str) -> u64 {
    let mut bits = 0u64;
    for word in text.split_whitespace() {
        bits |= match word {
            "RequiredPartition" => 1 << 0,
            "NoBlockIOProtocol" => 1 << 1,
            "LegacyBIOSBootable" => 1 << 2,
            _ => {
                let list = word.strip_prefix("GUID:").unwrap_or_else(|| {
                    panic!("sfdisk printed the attribute {word:?}, which this gate does not read")
                });
                list.split(',')
                    .map(|bit| 1u64 << bit.parse::<u32>().expect("a bit number"))
                    .fold(0, |all, bit| all | bit)
            }
        };
    }
    bits
}

/// Which pairs of values across `rows`' dimensions no row carries, each row given as its
/// dimensions' names and values.
///
/// The values are the ones the rows hold, so a row edited to a value no other row has widens
/// what must be covered rather than narrowing it.
fn missing_pairs(rows: &[Vec<(&'static str, String)>]) -> Vec<String> {
    let dimensions = rows[0].len();
    let values = |d: usize| -> BTreeSet<String> { rows.iter().map(|r| r[d].1.clone()).collect() };
    let mut missing = Vec::new();
    for left in 0..dimensions {
        for right in left + 1..dimensions {
            for one in values(left) {
                for other in values(right) {
                    if !rows.iter().any(|r| r[left].1 == one && r[right].1 == other) {
                        missing.push(format!(
                            "{}={one} with {}={other}",
                            rows[0][left].0, rows[0][right].0
                        ));
                    }
                }
            }
        }
    }
    missing
}

// ---------------------------------------------------------------------------------------------
// GPT

/// A GPT row's place in the covering array.
#[derive(Clone, Copy)]
struct GptRow {
    name: &'static str,
    /// The logical block the table counts in.
    block: u32,
    /// Several partitions, or one.
    several: bool,
    /// An empty entry before a used one.
    gap: bool,
    /// `NumberOfPartitionEntries`: the 128 the specification's minimum array holds, or 5, an
    /// array that ends partway through a block at either size.
    entries: u32,
    /// Names beyond ASCII.
    non_ascii: bool,
    /// Attribute bits set.
    attributes: bool,
    /// `FirstUsableLBA` written where the row says, past the smallest the array allows, rather
    /// than where `sfdisk` puts it on a disk this small.
    moved: bool,
}

/// The GPT rows: seven dimensions of two values, every pair of them carried by an orthogonal
/// array of eight rows rather than the 128 of a cross product.
const GPT_ROWS: [GptRow; 8] = [
    GptRow {
        name: "gpt-1",
        block: 512,
        several: false,
        gap: false,
        entries: 128,
        non_ascii: false,
        attributes: false,
        moved: false,
    },
    GptRow {
        name: "gpt-2",
        block: 512,
        several: false,
        gap: false,
        entries: 5,
        non_ascii: true,
        attributes: true,
        moved: true,
    },
    GptRow {
        name: "gpt-3",
        block: 512,
        several: true,
        gap: true,
        entries: 128,
        non_ascii: false,
        attributes: true,
        moved: true,
    },
    GptRow {
        name: "gpt-4",
        block: 512,
        several: true,
        gap: true,
        entries: 5,
        non_ascii: true,
        attributes: false,
        moved: false,
    },
    GptRow {
        name: "gpt-5",
        block: 4096,
        several: false,
        gap: true,
        entries: 128,
        non_ascii: true,
        attributes: false,
        moved: true,
    },
    GptRow {
        name: "gpt-6",
        block: 4096,
        several: false,
        gap: true,
        entries: 5,
        non_ascii: false,
        attributes: true,
        moved: false,
    },
    GptRow {
        name: "gpt-7",
        block: 4096,
        several: true,
        gap: false,
        entries: 128,
        non_ascii: true,
        attributes: true,
        moved: false,
    },
    GptRow {
        name: "gpt-8",
        block: 4096,
        several: true,
        gap: false,
        entries: 5,
        non_ascii: false,
        attributes: false,
        moved: true,
    },
];

/// The type GUIDs of a row's partitions, by place: a Linux filesystem, Microsoft basic data and
/// an EFI system partition.
const GPT_TYPES: [&str; 3] = [
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
];

/// ASCII names, by place. The first fills all 36 units of `PartitionName`, so it carries no NUL.
const ASCII_NAMES: [&str; 3] = ["abcdefghijklmnopqrstuvwxyz0123456789", "beta", "gamma"];

/// Names beyond ASCII and inside the Basic Multilingual Plane, by place. Past it, the pinned
/// `sfdisk` writes an empty name (observed).
const WIDE_NAMES: [&str; 3] = ["café", "Ωμέγα", "€-ß-ñ"];

/// Attributes, by place, as `sfdisk` reads them: bits 0 and 2 with two of the type's, then bit
/// 1 with one, then none.
const ATTRIBUTES: [&str; 3] = [
    "RequiredPartition LegacyBIOSBootable GUID:60,63",
    "NoBlockIOProtocol GUID:48",
    "",
];

impl GptRow {
    /// The entries the row's partitions are in.
    fn used(&self) -> &'static [u32] {
        match (self.several, self.gap) {
            (false, false) => &[1],
            (false, true) => &[3],
            (true, false) => &[1, 2, 3],
            (true, true) => &[1, 2, 4],
        }
    }

    fn blocks(&self) -> u64 {
        DISK / u64::from(self.block)
    }

    fn array_blocks(&self) -> u64 {
        (u64::from(self.entries) * 128).div_ceil(u64::from(self.block))
    }

    fn first_usable(&self) -> u64 {
        match (self.moved, self.block) {
            (false, _) => 2 + self.array_blocks(),
            (true, 512) => 100,
            (true, _) => 40,
        }
    }

    fn last_usable(&self) -> u64 {
        self.blocks() - 2 - self.array_blocks()
    }

    /// The script: partitions a quarter mebibyte apart from `FirstUsableLBA`, each half that
    /// long, and the last reaching `LastUsableLBA`, so both ends of the usable range are used.
    fn script(&self, id: usize) -> String {
        let mut s = format!(
            "label: gpt\nlabel-id: 5054A1{id:02X}-0000-4000-8000-000000000000\nunit: sectors\n"
        );
        if self.moved {
            s += &format!("first-lba: {}\n", self.first_usable());
        }
        if self.entries != 128 {
            s += &format!("table-length: {}\n", self.entries);
        }
        s += "\n";
        let span = (256 << 10) / u64::from(self.block);
        let used = self.used();
        for (place, &index) in used.iter().enumerate() {
            let start = self.first_usable() + place as u64 * span;
            let size = if place + 1 == used.len() {
                self.last_usable() - start + 1
            } else {
                span / 2
            };
            let name = if self.non_ascii {
                WIDE_NAMES[place]
            } else {
                ASCII_NAMES[place]
            };
            s += &format!(
                "disk{index} : start={start}, size={size}, type={}, \
                 uuid=5054A1{id:02X}-0000-4000-8000-0000000000{index:02X}, name=\"{name}\"",
                GPT_TYPES[place]
            );
            if self.attributes && !ATTRIBUTES[place].is_empty() {
                s += &format!(", attrs=\"{}\"", ATTRIBUTES[place]);
            }
            s += "\n";
        }
        s
    }

    fn dimensions(&self) -> Vec<(&'static str, String)> {
        vec![
            ("block", self.block.to_string()),
            ("several", self.several.to_string()),
            ("gap", self.gap.to_string()),
            ("entries", self.entries.to_string()),
            ("non_ascii", self.non_ascii.to_string()),
            ("attributes", self.attributes.to_string()),
            ("moved", self.moved.to_string()),
        ]
    }
}

/// A row written, read back, and located: the disk's bytes and its table, held to the tool.
struct Built {
    image: Vec<u8>,
    table: Table,
}

/// Write GPT row `index` in `dir`, and hold the locator's answer to `sfdisk`'s reading of it.
fn gpt_built(index: usize, dir: &Path) -> Built {
    let row = &GPT_ROWS[index];
    let path = dir.join(format!("{}.img", row.name));
    blank(&path, DISK);
    let read = sfdisk(&path, row.block, &row.script(index));
    assert_eq!(
        (number(&read["firstlba"]), number(&read["lastlba"])),
        (row.first_usable(), row.last_usable()),
        "{}: sfdisk did not lay the usable blocks out where the row says",
        row.name
    );
    let image = std::fs::read(&path).expect("read the disk");
    let table = located(row.name, &image);
    hold_gpt(row.name, &read, &path, &table);
    assert!(
        table.anomalies.is_empty(),
        "{}: a table sfdisk wrote has anomalies: {:?}",
        row.name,
        table.anomalies
    );
    let numbers: Vec<u32> = table.partitions.iter().map(|p| p.number).collect();
    assert_eq!(
        numbers,
        row.used(),
        "{}: the partitions are not the row's",
        row.name
    );
    hand_out(row.name, &image);
    Built { image, table }
}

/// Hold a located GPT to `sfdisk`'s JSON reading of the same disk.
fn hold_gpt(name: &str, read: &Value, path: &Path, table: &Table) {
    assert_eq!(read["label"], "gpt", "{name}: sfdisk read no GPT");
    assert_eq!(table.scheme, Scheme::Gpt, "{name}");
    let sector = number(&read["sectorsize"]);
    assert_eq!(u64::from(table.block_size), sector, "{name}: the block");
    let DiskId::Gpt(disk) = table.disk else {
        panic!("{name}: a GPT's disk is not a GUID")
    };
    assert_eq!(disk.to_string(), read["id"], "{name}: the disk GUID");
    let parts = read["partitions"].as_array().expect("partitions");
    assert_eq!(
        table.partitions.len(),
        parts.len(),
        "{name}: the partitions"
    );
    for (got, want) in table.partitions.iter().zip(parts) {
        let what = format!("{name}, partition {}", got.number);
        assert_eq!(got.number, node_number(want, path), "{what}: the number");
        assert_eq!(
            got.offset,
            number(&want["start"]) * sector,
            "{what}: the start"
        );
        assert_eq!(got.len, number(&want["size"]) * sector, "{what}: the size");
        let Entry::Gpt {
            type_guid,
            unique_guid,
            attributes,
            name: units,
            ..
        } = &got.entry
        else {
            panic!("{what}: not a GPT entry")
        };
        assert_eq!(type_guid.to_string(), want["type"], "{what}: the type");
        assert_eq!(
            unique_guid.to_string(),
            want["uuid"],
            "{what}: the unique GUID"
        );
        assert_eq!(
            String::from_utf16(units).expect("a name sfdisk wrote is UTF-16"),
            want["name"].as_str().unwrap_or(""),
            "{what}: the name"
        );
        assert_eq!(
            *attributes,
            attribute_bits(want["attrs"].as_str().unwrap_or("")),
            "{what}: the attributes"
        );
    }
}

#[test]
fn every_gpt_sfdisk_writes_locates_as_sfdisk_reads_it() {
    if !table_tools() {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    for (index, row) in GPT_ROWS.iter().enumerate() {
        let built = gpt_built(index, dir.path());
        no_family_claims(row.name, &built);
    }
    let rows: Vec<_> = GPT_ROWS.iter().map(GptRow::dimensions).collect();
    assert_eq!(
        missing_pairs(&rows),
        Vec::<String>::new(),
        "the GPT rows no longer cover every pair of their dimensions"
    );
}

// ---------------------------------------------------------------------------------------------
// MBR

/// An MBR row's place in the covering array.
#[derive(Clone, Copy)]
struct MbrRow {
    name: &'static str,
    /// The extended partition's slot and type, where the row has one.
    extended: Option<(u32, u8)>,
    /// The slots holding primary partitions.
    primaries: &'static [u32],
    /// How many logical partitions the extended one holds.
    logicals: u32,
    /// Whether a record is bootable: the last logical partition where there is one, and the
    /// first primary otherwise.
    bootable: bool,
}

/// The MBR rows. Twelve carry an extended partition, every pair across its slot, its type, how
/// many logical partitions it holds and whether a record is bootable; the cross product is 72.
/// Two more hold primary partitions alone, every slot used and two left empty.
const MBR_ROWS: [MbrRow; 14] = [
    mbr_extended("mbr-1", 1, 0x0F, 0, false),
    mbr_extended("mbr-2", 1, 0x85, 1, false),
    mbr_extended("mbr-3", 1, 0x05, 3, true),
    mbr_extended("mbr-4", 2, 0x85, 0, false),
    mbr_extended("mbr-5", 2, 0x05, 1, false),
    mbr_extended("mbr-6", 2, 0x0F, 3, true),
    mbr_extended("mbr-7", 3, 0x05, 0, false),
    mbr_extended("mbr-8", 3, 0x0F, 1, true),
    mbr_extended("mbr-9", 3, 0x85, 3, true),
    mbr_extended("mbr-10", 4, 0x0F, 0, true),
    mbr_extended("mbr-11", 4, 0x85, 1, true),
    mbr_extended("mbr-12", 4, 0x05, 3, false),
    MbrRow {
        name: "mbr-primaries",
        extended: None,
        primaries: &[1, 2, 3, 4],
        logicals: 0,
        bootable: true,
    },
    MbrRow {
        name: "mbr-two-slots",
        extended: None,
        primaries: &[2, 4],
        logicals: 0,
        bootable: false,
    },
];

const fn mbr_extended(
    name: &'static str,
    slot: u32,
    system_id: u8,
    logicals: u32,
    bootable: bool,
) -> MbrRow {
    MbrRow {
        name,
        extended: Some((slot, system_id)),
        primaries: match slot {
            1 => &[2, 3, 4],
            2 => &[1, 3, 4],
            3 => &[1, 2, 4],
            _ => &[1, 2, 3],
        },
        logicals,
        bootable,
    }
}

/// A slot's region, in sectors: four of them tile the disk from sector 64 to its end.
const SLOT_SECTORS: u64 = 496;

/// The type of a primary partition, by slot: Linux, FAT32 (LBA), NTFS or exFAT, and an EFI
/// system partition.
const PRIMARY_TYPES: [u8; 4] = [0x83, 0x0C, 0x07, 0xEF];

/// The type of a logical partition, by place in its chain.
const LOGICAL_TYPES: [u8; 3] = [0x83, 0x0C, 0x07];

impl MbrRow {
    fn slot_start(slot: u32) -> u64 {
        64 + u64::from(slot - 1) * SLOT_SECTORS
    }

    /// The script: each primary partition the first half of its slot's region, an extended
    /// partition the whole of it, and logical partitions inside it, 160 sectors apart.
    fn script(&self, id: usize) -> String {
        let mut lines = Vec::new();
        for slot in 1..=4 {
            let start = Self::slot_start(slot);
            if self.primaries.contains(&slot) {
                let boot = self.bootable && self.logicals == 0 && slot == self.primaries[0];
                lines.push(format!(
                    "disk{slot} : start={start}, size={}, type={:x}{}",
                    SLOT_SECTORS / 2,
                    PRIMARY_TYPES[slot as usize - 1],
                    if boot { ", bootable" } else { "" }
                ));
            }
            if let Some((extended, system_id)) = self.extended
                && extended == slot
            {
                lines.push(format!(
                    "disk{slot} : start={start}, size={SLOT_SECTORS}, type={system_id:x}"
                ));
            }
        }
        if let Some((slot, _)) = self.extended {
            for place in 0..self.logicals {
                let start = Self::slot_start(slot) + 16 + u64::from(place) * 160;
                let boot = self.bootable && place + 1 == self.logicals;
                lines.push(format!(
                    "disk{} : start={start}, size=128, type={:x}{}",
                    5 + place,
                    LOGICAL_TYPES[place as usize],
                    if boot { ", bootable" } else { "" }
                ));
            }
        }
        format!(
            "label: dos\nlabel-id: 0x5054b1{id:02x}\nunit: sectors\n\n{}\n",
            lines.join("\n")
        )
    }

    /// The part the record numbered `number` plays.
    fn role(&self, number: u32) -> Role {
        match self.extended {
            _ if number >= 5 => Role::Logical,
            Some((slot, _)) if slot == number => Role::Extended,
            _ => Role::Primary,
        }
    }

    /// The numbers the row's partitions have, in the table's order.
    fn numbers(&self) -> Vec<u32> {
        let mut numbers: Vec<u32> = (1..=4)
            .filter(|n| self.primaries.contains(n) || self.extended.is_some_and(|(s, _)| s == *n))
            .collect();
        numbers.extend((0..self.logicals).map(|place| 5 + place));
        numbers
    }

    fn dimensions(&self) -> Vec<(&'static str, String)> {
        let (slot, system_id) = self.extended.expect("an extended row");
        vec![
            ("slot", slot.to_string()),
            ("type", format!("{system_id:#04x}")),
            ("logicals", self.logicals.to_string()),
            ("bootable", self.bootable.to_string()),
        ]
    }
}

/// Write MBR row `index` in `dir`, and hold the locator's answer to `sfdisk`'s reading of it.
fn mbr_built(index: usize, dir: &Path) -> Built {
    let row = &MBR_ROWS[index];
    let path = dir.join(format!("{}.img", row.name));
    blank(&path, DISK);
    let read = sfdisk(&path, 512, &row.script(index));
    let image = std::fs::read(&path).expect("read the disk");
    let table = located(row.name, &image);
    hold_mbr(row, &read, &path, &table);
    assert!(
        table.anomalies.is_empty(),
        "{}: a table sfdisk wrote has anomalies: {:?}",
        row.name,
        table.anomalies
    );
    hand_out(row.name, &image);
    Built { image, table }
}

/// Hold a located MBR to `sfdisk`'s JSON reading of the same disk.
fn hold_mbr(row: &MbrRow, read: &Value, path: &Path, table: &Table) {
    let name = row.name;
    assert_eq!(read["label"], "dos", "{name}: sfdisk read no MBR");
    assert_eq!(table.scheme, Scheme::Mbr, "{name}");
    assert_eq!(table.block_size, 512, "{name}: the block");
    let id = read["id"].as_str().expect("a disk identifier");
    let id = u32::from_str_radix(id.trim_start_matches("0x"), 16).expect("a hexadecimal id");
    assert_eq!(table.disk, DiskId::Mbr(id), "{name}: the disk signature");
    let parts = read["partitions"].as_array().expect("partitions");
    let numbers: Vec<u32> = table.partitions.iter().map(|p| p.number).collect();
    assert_eq!(
        numbers,
        row.numbers(),
        "{name}: the partitions are not the row's"
    );
    assert_eq!(
        table.partitions.len(),
        parts.len(),
        "{name}: the partitions"
    );
    for (got, want) in table.partitions.iter().zip(parts) {
        let what = format!("{name}, partition {}", got.number);
        assert_eq!(got.number, node_number(want, path), "{what}: the number");
        assert_eq!(
            got.offset,
            number(&want["start"]) * 512,
            "{what}: the start"
        );
        assert_eq!(got.len, number(&want["size"]) * 512, "{what}: the size");
        let Entry::Mbr {
            system_id,
            bootable,
            role,
            ..
        } = got.entry
        else {
            panic!("{what}: not an MBR entry")
        };
        let kind = want["type"].as_str().expect("a type");
        assert_eq!(
            system_id,
            u8::from_str_radix(kind, 16).expect("a hexadecimal type"),
            "{what}: the type"
        );
        assert_eq!(
            bootable,
            want["bootable"].as_bool().unwrap_or(false),
            "{what}: the boot indicator"
        );
        assert_eq!(role, row.role(got.number), "{what}: the role");
    }
}

#[test]
fn every_mbr_sfdisk_writes_locates_as_sfdisk_reads_it() {
    if !table_tools() {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    for (index, row) in MBR_ROWS.iter().enumerate() {
        let built = mbr_built(index, dir.path());
        no_family_claims(row.name, &built);
    }
    let rows: Vec<_> = MBR_ROWS
        .iter()
        .filter(|r| r.extended.is_some())
        .map(MbrRow::dimensions)
        .collect();
    assert_eq!(
        missing_pairs(&rows),
        Vec::<String>::new(),
        "the MBR rows no longer cover every pair of their dimensions"
    );
}

// ---------------------------------------------------------------------------------------------
// APM

/// One partition an APM row asks `parted` for.
#[derive(Clone, Copy)]
struct ApmPart {
    name: &'static str,
    /// The filesystem word `mkpart` takes.
    fs: &'static str,
    first: u64,
    last: u64,
    /// Whether the `boot` flag is set.
    boot: bool,
    /// The `pmParType` the pinned `parted` writes for it (observed). Its reading prints none.
    kind: &'static str,
}

/// An APM row's place in the covering array.
struct ApmRow {
    name: &'static str,
    parts: &'static [ApmPart],
    /// Free space between or around the partitions, which the map holds entries for.
    free: bool,
    /// A name that is not a single short word: one with a space, or one longer than the 31
    /// bytes and a NUL the pinned `parted` writes of a name (observed).
    edge_name: bool,
}

const fn apm(
    name: &'static str,
    fs: &'static str,
    first: u64,
    last: u64,
    boot: bool,
    kind: &'static str,
) -> ApmPart {
    ApmPart {
        name,
        fs,
        first,
        last,
        boot,
        kind,
    }
}

/// The APM rows: one partition or several, free space or none, and plain or awkward names,
/// every pair carried by four rows.
const APM_ROWS: [ApmRow; 4] = [
    ApmRow {
        name: "apm-one-whole",
        parts: &[apm("alpha", "hfs+", 64, 2047, false, "Apple_HFS")],
        free: false,
        edge_name: false,
    },
    ApmRow {
        name: "apm-one-free",
        parts: &[apm(
            "abcdefghijklmnopqrstuvwxyz012345",
            "ext2",
            512,
            1535,
            false,
            "Apple_UNIX_SVR2",
        )],
        free: true,
        edge_name: true,
    },
    ApmRow {
        name: "apm-several-tiled",
        parts: &[
            apm("two words", "hfs+", 64, 511, false, "Apple_HFS"),
            apm("boot part", "ext2", 512, 1023, true, "Apple_Bootstrap"),
            apm("third one", "ext2", 1024, 2047, false, "Apple_UNIX_SVR2"),
        ],
        free: false,
        edge_name: true,
    },
    ApmRow {
        name: "apm-several-free",
        parts: &[
            apm("alpha", "hfs+", 512, 767, false, "Apple_HFS"),
            apm("beta", "ext2", 1024, 1279, true, "Apple_Bootstrap"),
            apm("gamma", "hfs+", 1536, 1791, false, "Apple_HFS"),
        ],
        free: true,
        edge_name: false,
    },
];

impl ApmRow {
    /// The commands `parted` is run with.
    fn commands(&self) -> Vec<String> {
        let mut commands = vec!["mklabel".to_string(), "mac".to_string()];
        for (place, part) in self.parts.iter().enumerate() {
            commands.extend([
                "mkpart".to_string(),
                // A word with a space is one argument to `parted` only inside its own quotes.
                format!("\"{}\"", part.name),
                part.fs.to_string(),
                format!("{}s", part.first),
                format!("{}s", part.last),
            ]);
            if part.boot {
                // The map's own entry is 1, so a partition is its place plus 2.
                commands.extend(["set", &(place + 2).to_string(), "boot", "on"].map(String::from));
            }
        }
        commands
    }

    fn dimensions(&self) -> Vec<(&'static str, String)> {
        vec![
            ("several", (self.parts.len() > 1).to_string()),
            ("free", self.free.to_string()),
            ("edge_name", self.edge_name.to_string()),
        ]
    }
}

/// One line of `parted -m unit s print free`: a number, a start and a size in sectors, and a
/// name, or `None` for the name where the line is free space.
type PartedLine = (u32, u64, u64, Option<String>);

/// `parted`'s machine reading of `path`, in sectors: the disk's sectors, and each line.
fn parted_read(path: &Path) -> (u64, Vec<PartedLine>) {
    let disk = path.to_str().expect("a path in text");
    let out = run(
        "parted",
        &["-s", "-m", disk, "unit", "s", "print", "free"],
        "",
    );
    let mut lines = out.lines();
    assert_eq!(lines.next(), Some("BYT;"), "parted's machine format");
    let header: Vec<&str> = lines.next().expect("the disk line").split(':').collect();
    assert_eq!(header[5], "mac", "parted read no Apple partition map");
    let sectors = |field: &str| -> u64 {
        field
            .strip_suffix('s')
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{field} is not a count of sectors"))
    };
    let disk_sectors = sectors(header[1]);
    let read = lines
        .map(|line| {
            let f: Vec<&str> = line.trim_end_matches(';').split(':').collect();
            let name = (f[4] != "free").then(|| f[5].to_string());
            (
                f[0].parse().expect("a number"),
                sectors(f[1]),
                sectors(f[3]),
                name,
            )
        })
        .collect();
    (disk_sectors, read)
}

/// Write APM row `index` in `dir`, and hold the locator's answer to `parted`'s reading of it.
fn apm_built(index: usize, dir: &Path) -> Built {
    let row = &APM_ROWS[index];
    let path = dir.join(format!("{}.img", row.name));
    blank(&path, DISK);
    let commands = row.commands();
    let mut args = vec!["-s", path.to_str().expect("a path in text")];
    args.extend(commands.iter().map(String::as_str));
    run("parted", &args, "");
    let image = std::fs::read(&path).expect("read the disk");
    let table = located(row.name, &image);
    hold_apm(row, &path, &table);
    assert!(
        table.anomalies.is_empty(),
        "{}: a map parted wrote has anomalies: {:?}",
        row.name,
        table.anomalies
    );
    hand_out(row.name, &image);
    Built { image, table }
}

/// Hold a located APM to `parted`'s reading of the same disk, and to the types the row states.
fn hold_apm(row: &ApmRow, path: &Path, table: &Table) {
    let name = row.name;
    let (sectors, read) = parted_read(path);
    assert_eq!(table.scheme, Scheme::Apm, "{name}");
    assert_eq!(table.block_size, 512, "{name}: the block");
    let DiskId::Apm {
        block_size,
        block_count,
        ..
    } = table.disk
    else {
        panic!("{name}: an APM's disk is not a device")
    };
    assert_eq!(
        (u64::from(block_size), u64::from(block_count)),
        (512, sectors),
        "{name}: the device block 0 describes"
    );
    let entry = |number: u32| {
        let p = table
            .partition(number)
            .unwrap_or_else(|| panic!("{name}: no entry {number}"));
        let Entry::Apm {
            type_name, name, ..
        } = &p.entry
        else {
            panic!("{name}: not an APM entry")
        };
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).expect("ASCII");
        (p.offset / 512, p.len / 512, text(type_name), text(name))
    };

    // The map's own entry and each partition, by `parted`'s number, which is the entry's.
    let named: Vec<&PartedLine> = read.iter().filter(|l| l.3.is_some()).collect();
    assert_eq!(named.len(), 1 + row.parts.len(), "{name}: the partitions");
    let kinds = std::iter::once("Apple_partition_map").chain(row.parts.iter().map(|p| p.kind));
    for (line, kind) in named.iter().zip(kinds) {
        let (start, len, got_kind, got_name) = entry(line.0);
        let what = format!("{name}, entry {}", line.0);
        assert_eq!((start, len), (line.1, line.2), "{what}: the region");
        assert_eq!(Some(&got_name), line.3.as_ref(), "{what}: the name");
        assert_eq!(got_kind, kind, "{what}: the type");
    }

    // The free space `parted` reports is what the free entries hold, which come after every
    // other entry.
    let free_read: BTreeSet<(u64, u64)> = read
        .iter()
        .filter(|l| l.3.is_none())
        .map(|l| (l.1, l.2))
        .collect();
    let free_entries: Vec<u32> = table
        .partitions
        .iter()
        .filter(|p| matches!(&p.entry, Entry::Apm { type_name, .. } if type_name == b"Apple_Free"))
        .map(|p| p.number)
        .collect();
    let free_located: BTreeSet<(u64, u64)> = free_entries
        .iter()
        .map(|&n| {
            let (start, len, _, name) = entry(n);
            assert_eq!(name, "Extra", "{name}: a free entry's name");
            (start, len)
        })
        .collect();
    assert_eq!(free_located, free_read, "{name}: the free space");
    assert_eq!(
        !free_read.is_empty(),
        row.free,
        "{name}: the row's free space"
    );
    let first_free = 2 + row.parts.len() as u32;
    assert!(
        free_entries
            .iter()
            .enumerate()
            .all(|(at, &n)| n == first_free + at as u32),
        "{name}: the free entries are not the last {free_entries:?}"
    );
    assert_eq!(
        table.partitions.len(),
        named.len() + free_entries.len(),
        "{name}: entries beside the partitions and the free space"
    );
}

#[test]
fn every_apm_parted_writes_locates_as_parted_reads_it() {
    if !table_tools() {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    for (index, row) in APM_ROWS.iter().enumerate() {
        let built = apm_built(index, dir.path());
        no_family_claims(row.name, &built);
    }
    let rows: Vec<_> = APM_ROWS.iter().map(ApmRow::dimensions).collect();
    assert_eq!(
        missing_pairs(&rows),
        Vec::<String>::new(),
        "the APM rows no longer cover every pair of their dimensions"
    );
}

/// The false-positive gate's half that a differential row carries: no family claims the disk,
/// and detection answers with the table `locate` gives.
fn no_family_claims(name: &str, built: &Built) {
    match ferrosys::detect_with(Cursor::new(&built.image), &DetectOptions::new()) {
        Err(DetectError::Partitioned { table, .. }) => {
            assert_eq!(
                table, built.table,
                "{name}: detection's table is not locate's"
            );
        }
        other => panic!("{name}: a disk detects as {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Damage

/// The CRC-32/ISO-HDLC of `bytes`, as Python's `zlib.crc32` computes it: an implementation
/// outside this crate, which the pinned `sfdisk`'s headers and arrays were first checked
/// against. A damage row that changes a field a CRC covers seals it again with this, so what it
/// breaks is the field and not the CRC.
fn crc32(bytes: &[u8]) -> u32 {
    let script = "import sys, zlib; print(zlib.crc32(sys.stdin.buffer.read()))";
    let mut child = util::tool("python3")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run python3");
    child
        .stdin
        .take()
        .expect("a piped standard input")
        .write_all(bytes)
        .expect("write to python3");
    let out = child.wait_with_output().expect("wait for python3");
    assert!(out.status.success(), "python3 failed");
    String::from_utf8(out.stdout)
        .ok()
        .and_then(|n| n.trim().parse().ok())
        .expect("a CRC")
}

fn get_u32(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(image[at..at + 4].try_into().expect("four bytes"))
}

fn get_u64(image: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(image[at..at + 8].try_into().expect("eight bytes"))
}

fn put_u32(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A GPT header's place on a clean disk of `built`: the primary in LBA 1, the backup in the last
/// block, each in the table's block.
fn headers(built: &Built) -> [usize; 2] {
    let block = built.table.block_size as usize;
    [block, built.image.len() - block]
}

/// Seal the header at `at` again: `HeaderCRC32` over `HeaderSize` bytes with itself as zero
/// (UEFI 2.10, section 5.3.2).
fn seal_header(image: &mut [u8], at: usize) {
    let size = get_u32(image, at + 12) as usize;
    put_u32(image, at + 16, 0);
    let crc = crc32(&image[at..at + size]);
    put_u32(image, at + 16, crc);
}

/// Seal the entry array the header at `at` names again, and then the header.
fn seal_array(image: &mut [u8], at: usize, block: usize) {
    let array = get_u64(image, at + 72) as usize * block;
    let bytes = get_u32(image, at + 80) as usize * get_u32(image, at + 84) as usize;
    let crc = crc32(&image[array..array + bytes]);
    put_u32(image, at + 88, crc);
    seal_header(image, at);
}

/// Change entry `number`'s field at `field` bytes into it, in both arrays, and seal both.
fn edit_entry(built: &Built, image: &mut [u8], number: u32, field: usize, value: u64) {
    let block = built.table.block_size as usize;
    for at in headers(built) {
        let array = get_u64(image, at + 72) as usize * block;
        let size = get_u32(image, at + 84) as usize;
        put_u64(image, array + (number as usize - 1) * size + field, value);
        seal_array(image, at, block);
    }
}

/// Zero the type and the count of the record at `at`, and leave the rest of it.
fn blank_record(image: &mut [u8], at: usize) {
    image[at + 4] = 0;
    put_u32(image, at + 12, 0);
}

/// Sector 0 from byte 440 of a disk `sfdisk` writes from `script`: the disk signature, the four
/// records and the boot signature, laid over `image` as a second tool would lay them.
fn splice_mbr(image: &mut [u8], script: &str) {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let path = dir.path().join("mbr.img");
    blank(&path, DISK);
    sfdisk(&path, 512, script);
    let sector = std::fs::read(&path).expect("read the MBR");
    image[440..512].copy_from_slice(&sector[440..512]);
}

/// Where the clean row a damage row starts from is.
#[derive(Clone, Copy)]
enum Base {
    Gpt(&'static str),
    Mbr(&'static str),
    Apm(&'static str),
}

impl Base {
    fn build(self, dir: &Path) -> Built {
        let find = |names: Vec<&str>, name: &str| {
            names
                .iter()
                .position(|n| *n == name)
                .unwrap_or_else(|| panic!("no row {name}"))
        };
        match self {
            Base::Gpt(name) => gpt_built(find(GPT_ROWS.map(|r| r.name).to_vec(), name), dir),
            Base::Mbr(name) => mbr_built(find(MBR_ROWS.map(|r| r.name).to_vec(), name), dir),
            Base::Apm(name) => apm_built(find(APM_ROWS.map(|r| r.name).to_vec(), name), dir),
        }
    }
}

/// What a damaged disk answers.
enum Expect {
    /// The table of `scheme`, with these anomalies in the order it met them, held further by
    /// `check` against the clean row's.
    Read {
        scheme: Scheme,
        anomalies: &'static [(AnomalyKind, Severity)],
        check: fn(&Built, &Table),
    },
    /// A refusal of a `scheme` table as malformed, its detail naming `names`.
    Malformed { scheme: Scheme, names: &'static str },
    /// Two tables, each claiming the disk, held by `check`.
    Ambiguous {
        schemes: &'static [Scheme],
        check: fn(&Built, &[Table]),
    },
}

/// A damage row.
struct Damage {
    name: &'static str,
    base: Base,
    damage: fn(&Built, &mut Vec<u8>),
    expect: Expect,
}

/// The clean row's partitions, unchanged.
fn same(clean: &Built, got: &Table) {
    assert_eq!(got.partitions, clean.table.partitions);
    assert_eq!(got.disk, clean.table.disk);
}

/// The regions of a table's partitions, by number, in sectors.
fn regions(partitions: &[partition::Partition]) -> Vec<(u32, u64, u64)> {
    partitions
        .iter()
        .map(|p| (p.number, p.offset / 512, p.len / 512))
        .collect()
}

/// An MBR over `gpt-3`'s partitions, with no `0xEE` record: its first partition (sectors 100 to
/// 355) and its last (1124 to 2014) named in the other order, so a reader of the wrong table
/// gives each number another region.
const STALE_MBR: &str = "label: dos\nlabel-id: 0x5054c001\nunit: sectors\n\n\
    disk1 : start=1124, size=891, type=83\ndisk2 : start=100, size=256, type=c\n";

/// The same records beside a `0xEE` record in the first slot, which covers the blocks up to the
/// first partition rather than the disk, as a hybrid's does.
const HYBRID_MBR: &str = "label: dos\nlabel-id: 0x5054c002\nunit: sectors\n\n\
    disk1 : start=1, size=99, type=ee\n\
    disk2 : start=1124, size=891, type=83\ndisk3 : start=100, size=256, type=c\n";

/// The same with the `0xEE` record in the last slot.
const HYBRID_MBR_LAST: &str = "label: dos\nlabel-id: 0x5054c003\nunit: sectors\n\n\
    disk1 : start=1124, size=891, type=83\ndisk2 : start=100, size=256, type=c\n\
    disk4 : start=1, size=99, type=ee\n";

/// The other records of [`HYBRID_MBR`], numbered by slot, in sectors.
const HYBRID_RECORDS: [(u32, u64, u64); 2] = [(2, 1124, 891), (3, 100, 256)];

/// A dos table's records laid over an APM's block 0, as a hybrid installer image carries both.
const BESIDE_APM: &str = "label: dos\nlabel-id: 0x5054c004\nunit: sectors\n\n\
    disk1 : start=1024, size=256, type=83\n";

/// Where the EBR the link of the EBR at `ebr` (in sectors) names is, in a chain whose extended
/// partition starts at `extended`.
fn next_ebr(image: &[u8], ebr: u64, extended: u64) -> u64 {
    extended + u64::from(get_u32(image, ebr as usize * 512 + 446 + 16 + 8))
}

/// The extended partition's first sector in a clean MBR row.
fn extended_start(clean: &Built) -> u64 {
    let p = clean
        .table
        .partitions
        .iter()
        .find(|p| {
            matches!(
                p.entry,
                Entry::Mbr {
                    role: Role::Extended,
                    ..
                }
            )
        })
        .expect("an extended partition");
    p.offset / 512
}

const INTEGRITY: Severity = Severity::Integrity;
const CONFORMANCE: Severity = Severity::Conformance;
const STRUCTURAL: Severity = Severity::Structural;

/// The damage rows. Each starts from a clean differential row, so what it reports is the
/// damage's.
const DAMAGE: &[Damage] = &[
    Damage {
        name: "gpt-primary-header-crc",
        base: Base::Gpt("gpt-3"),
        damage: |clean, image| image[headers(clean)[0] + 56] ^= 0xFF,
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::PrimaryHeader, INTEGRITY)],
            check: same,
        },
    },
    Damage {
        name: "gpt-primary-array-crc",
        base: Base::Gpt("gpt-7"),
        // A byte of the last entry, which is unused, so only the array's CRC is wrong.
        damage: |clean, image| {
            let block = clean.table.block_size as usize;
            image[2 * block + 127 * 128 + 100] ^= 0x01;
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::PrimaryHeader, INTEGRITY)],
            check: same,
        },
    },
    Damage {
        name: "gpt-my-lba",
        base: Base::Gpt("gpt-3"),
        // The backup header in LBA 1: sound in every byte, its MyLBA naming the last block.
        damage: |clean, image| {
            let [primary, backup] = headers(clean);
            let block = clean.table.block_size as usize;
            image.copy_within(backup..backup + block, primary);
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::PrimaryHeader, INTEGRITY)],
            check: |clean, got| {
                same(clean, got);
                assert!(got.anomalies[0].detail.contains("MyLBA is 2047"));
            },
        },
    },
    Damage {
        name: "gpt-both-headers",
        base: Base::Gpt("gpt-3"),
        damage: |clean, image| {
            for at in headers(clean) {
                image[at + 56] ^= 0xFF;
            }
        },
        expect: Expect::Malformed {
            scheme: Scheme::Gpt,
            names: "HeaderCRC32",
        },
    },
    Damage {
        name: "gpt-backup-absent",
        base: Base::Gpt("gpt-7"),
        // The image ends a block early: the backup header's block is gone, and the protective
        // record counts a block more than the disk now has.
        damage: |clean, image| image.truncate(image.len() - clean.table.block_size as usize),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[
                (AnomalyKind::ProtectiveMbr, CONFORMANCE),
                (AnomalyKind::BackupHeader, INTEGRITY),
            ],
            check: same,
        },
    },
    Damage {
        name: "gpt-backup-misplaced",
        base: Base::Gpt("gpt-3"),
        // The image grown by a mebibyte after it was partitioned, as a VM disk is: the backup
        // is short of the last block, and the protective record of the disk's end.
        damage: |_, image| image.resize(image.len() + (1 << 20), 0),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[
                (AnomalyKind::ProtectiveMbr, CONFORMANCE),
                (AnomalyKind::BackupPlacement, CONFORMANCE),
            ],
            check: same,
        },
    },
    Damage {
        name: "gpt-stale",
        base: Base::Gpt("gpt-3"),
        damage: |_, image| splice_mbr(image, STALE_MBR),
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[(AnomalyKind::StaleGpt, CONFORMANCE)],
            check: |clean, got| {
                assert_eq!(regions(&got.partitions), [(1, 1124, 891), (2, 100, 256)]);
                assert_eq!(got.anomalies[0].partitions, clean.table.partitions);
            },
        },
    },
    Damage {
        name: "gpt-hybrid",
        base: Base::Gpt("gpt-3"),
        damage: |_, image| splice_mbr(image, HYBRID_MBR),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[
                (AnomalyKind::ProtectiveMbr, CONFORMANCE),
                (AnomalyKind::HybridMbr, CONFORMANCE),
            ],
            check: |clean, got| {
                same(clean, got);
                assert_eq!(regions(&got.anomalies[1].partitions), HYBRID_RECORDS);
            },
        },
    },
    Damage {
        name: "gpt-hybrid-ee-last",
        base: Base::Gpt("gpt-3"),
        damage: |_, image| splice_mbr(image, HYBRID_MBR_LAST),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[
                (AnomalyKind::ProtectiveMbr, CONFORMANCE),
                (AnomalyKind::HybridMbr, CONFORMANCE),
            ],
            check: |clean, got| {
                same(clean, got);
                assert_eq!(
                    regions(&got.anomalies[1].partitions),
                    [(1, 1124, 891), (2, 100, 256)]
                );
            },
        },
    },
    Damage {
        name: "gpt-entry-size",
        base: Base::Gpt("gpt-3"),
        // 192 bytes an entry, which is not 128 times a power of two, in the primary alone.
        damage: |clean, image| {
            let primary = headers(clean)[0];
            put_u32(image, primary + 84, 192);
            seal_header(image, primary);
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::PrimaryHeader, INTEGRITY)],
            check: |clean, got| {
                same(clean, got);
                assert!(
                    got.anomalies[0]
                        .detail
                        .contains("SizeOfPartitionEntry is 192")
                );
            },
        },
    },
    Damage {
        name: "gpt-overlap",
        base: Base::Gpt("gpt-3"),
        // Entry 2 begins inside entry 1, sectors 100 to 355.
        damage: |clean, image| edit_entry(clean, image, 2, 32, 300),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::Overlap, STRUCTURAL)],
            check: |clean, got| {
                assert_eq!(
                    regions(&got.partitions),
                    [(1, 100, 256), (2, 300, 568), (4, 1124, 891)]
                );
                // Reported at entry 2, in the primary array at LBA 2.
                assert_eq!(got.anomalies[0].offset, 2 * 512 + 128);
                assert_eq!(got.disk, clean.table.disk);
            },
        },
    },
    Damage {
        name: "gpt-past-last-usable",
        base: Base::Gpt("gpt-3"),
        // Entry 4 ends a block past LastUsableLBA, 2014, inside the backup array.
        damage: |clean, image| edit_entry(clean, image, 4, 40, 2015),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::OutOfRange, STRUCTURAL)],
            check: |_, got| {
                assert_eq!(
                    regions(&got.partitions),
                    [(1, 100, 256), (2, 612, 256), (4, 1124, 892)]
                );
            },
        },
    },
    Damage {
        name: "gpt-past-end",
        base: Base::Gpt("gpt-7"),
        // The image cut in the middle of its last partition, which takes the backup with it.
        damage: |_, image| image.truncate(768 << 10),
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[
                (AnomalyKind::ProtectiveMbr, CONFORMANCE),
                (AnomalyKind::BackupHeader, INTEGRITY),
                (AnomalyKind::PastEnd, STRUCTURAL),
            ],
            check: |clean, got| {
                let mut clipped = clean.table.partitions.clone();
                let last = clipped.last_mut().expect("a partition");
                last.len = (768 << 10) - last.offset;
                assert_eq!(got.partitions, clipped);
            },
        },
    },
    Damage {
        name: "gpt-residual-entry",
        base: Base::Gpt("gpt-3"),
        // Entry 2 with its type zeroed in both arrays, and nothing else of it.
        damage: |clean, image| {
            edit_entry(clean, image, 2, 0, 0);
            edit_entry(clean, image, 2, 8, 0);
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::ResidualEntry, CONFORMANCE)],
            check: |clean, got| {
                assert_eq!(regions(&got.partitions), [(1, 100, 256), (4, 1124, 891)]);
                assert_eq!(got.anomalies[0].offset, 2 * 512 + 128);
                let (left, was) = (&got.anomalies[0].partitions[0], &clean.table.partitions[1]);
                assert_eq!(
                    (left.number, left.offset, left.len),
                    (2, was.offset, was.len)
                );
                let words = |p: &partition::Partition| match &p.entry {
                    Entry::Gpt {
                        unique_guid,
                        attributes,
                        name,
                        ..
                    } => (*unique_guid, *attributes, name.clone()),
                    _ => panic!("a GPT entry"),
                };
                assert_eq!(words(left), words(was));
            },
        },
    },
    Damage {
        name: "gpt-backup-only",
        base: Base::Gpt("gpt-3"),
        // Entry 4 zeroed whole in the primary's array, and the primary sealed again.
        damage: |clean, image| {
            let block = clean.table.block_size as usize;
            image[2 * block + 3 * 128..2 * block + 4 * 128].fill(0);
            seal_array(image, headers(clean)[0], block);
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::HeadersDisagree, INTEGRITY)],
            check: |clean, got| {
                assert_eq!(got.partitions, clean.table.partitions[..2]);
                assert_eq!(got.anomalies[0].partitions, clean.table.partitions[2..]);
            },
        },
    },
    Damage {
        name: "gpt-duplicate-guid",
        base: Base::Gpt("gpt-3"),
        // Entry 2 given entry 1's UniquePartitionGUID, in both arrays.
        damage: |clean, image| {
            for field in [16, 24] {
                let first = get_u64(image, 2 * 512 + field);
                edit_entry(clean, image, 2, field, first);
            }
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::DuplicateGuid, CONFORMANCE)],
            check: |clean, got| {
                assert_eq!(regions(&got.partitions), regions(&clean.table.partitions));
                assert_eq!(got.anomalies[0].offset, 2 * 512 + 128);
            },
        },
    },
    Damage {
        name: "gpt-header-reserved",
        base: Base::Gpt("gpt-7"),
        // Text in the primary's block past its HeaderSize, which no CRC covers.
        damage: |clean, image| {
            let at = headers(clean)[0] + 1000;
            image[at..at + 6].copy_from_slice(b"hidden");
        },
        expect: Expect::Read {
            scheme: Scheme::Gpt,
            anomalies: &[(AnomalyKind::ReservedBytes, CONFORMANCE)],
            check: |clean, got| {
                same(clean, got);
                assert_eq!(got.anomalies[0].offset, 4096 + 1000);
                assert!(got.anomalies[0].detail.contains("holds 6 bytes"));
            },
        },
    },
    Damage {
        name: "mbr-residual-record",
        base: Base::Mbr("mbr-9"),
        // Record 1 with its type and its count zeroed.
        damage: |_, image| blank_record(image, 446),
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[(AnomalyKind::ResidualEntry, CONFORMANCE)],
            check: |clean, got| {
                assert_eq!(got.partitions, clean.table.partitions[1..]);
                let left = &got.anomalies[0].partitions[0];
                assert_eq!(
                    (left.number, left.offset, left.len),
                    (1, clean.table.partitions[0].offset, 0)
                );
            },
        },
    },
    Damage {
        name: "mbr-residual-logical",
        base: Base::Mbr("mbr-9"),
        // The last logical partition's record with its type and its count zeroed.
        damage: |clean, image| {
            let extended = extended_start(clean);
            let second = next_ebr(image, extended, extended);
            let third = next_ebr(image, second, extended);
            blank_record(image, third as usize * 512 + 446);
        },
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[(AnomalyKind::ResidualEntry, CONFORMANCE)],
            check: |clean, got| {
                let (last, rest) = clean.table.partitions.split_last().expect("a partition");
                assert_eq!(got.partitions, rest);
                let left = &got.anomalies[0].partitions[0];
                assert_eq!((left.offset, left.len), (last.offset, 0));
            },
        },
    },
    Damage {
        name: "mbr-residual-link",
        base: Base::Mbr("mbr-9"),
        // The first EBR's link with its type and its count zeroed, which ends the chain there.
        damage: |clean, image| {
            blank_record(image, extended_start(clean) as usize * 512 + 446 + 16);
        },
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[(AnomalyKind::ResidualEntry, CONFORMANCE)],
            check: |clean, got| {
                assert_eq!(got.partitions, clean.table.partitions[..5]);
                let extended = extended_start(clean);
                let second = next_ebr(&clean.image, extended, extended);
                assert_eq!(got.anomalies[0].partitions[0].offset, second * 512);
            },
        },
    },
    Damage {
        name: "mbr-chain-loop",
        base: Base::Mbr("mbr-9"),
        // The second EBR's link names the first EBR, at the extended partition's start.
        damage: |clean, image| {
            let extended = extended_start(clean);
            let second = next_ebr(image, extended, extended);
            put_u32(image, second as usize * 512 + 446 + 16 + 8, 0);
        },
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[(AnomalyKind::Chain, STRUCTURAL)],
            // The primaries, the extended partition, and logical partitions 5 and 6, the chain
            // stopping where it would read the first EBR again.
            check: |clean, got| {
                assert_eq!(got.partitions, clean.table.partitions[..6]);
            },
        },
    },
    Damage {
        name: "mbr-chain-leaves",
        base: Base::Mbr("mbr-6"),
        // The first EBR's link names a sector one past the extended partition's end, which holds no
        // EBR.
        damage: |clean, image| {
            let extended = extended_start(clean);
            put_u32(
                image,
                extended as usize * 512 + 446 + 16 + 8,
                SLOT_SECTORS as u32,
            );
        },
        expect: Expect::Read {
            scheme: Scheme::Mbr,
            anomalies: &[
                (AnomalyKind::OutOfRange, STRUCTURAL),
                (AnomalyKind::Chain, STRUCTURAL),
            ],
            check: |clean, got| {
                assert_eq!(got.partitions, clean.table.partitions[..5]);
            },
        },
    },
    Damage {
        name: "apm-map-count",
        base: Base::Apm("apm-several-free"),
        // Entry 3 counts the map one entry longer than entry 1 does. Big-endian, as the map is.
        damage: |_, image| {
            let at = 3 * 512 + 4;
            let count = u32::from_be_bytes(image[at..at + 4].try_into().expect("four bytes"));
            image[at..at + 4].copy_from_slice(&(count + 1).to_be_bytes());
        },
        expect: Expect::Read {
            scheme: Scheme::Apm,
            anomalies: &[(AnomalyKind::MapCount, INTEGRITY)],
            check: same,
        },
    },
    Damage {
        name: "apm-past-end",
        base: Base::Apm("apm-several-tiled"),
        // The image cut in the middle of the last partition, sectors 1024 to 2047.
        damage: |_, image| image.truncate(1536 * 512),
        expect: Expect::Read {
            scheme: Scheme::Apm,
            anomalies: &[(AnomalyKind::PastEnd, STRUCTURAL)],
            check: |clean, got| {
                let mut clipped = clean.table.partitions.clone();
                clipped[3].len = 512 * 512;
                assert_eq!(got.partitions, clipped);
            },
        },
    },
    Damage {
        name: "apm-beside-mbr",
        base: Base::Apm("apm-several-free"),
        damage: |_, image| splice_mbr(image, BESIDE_APM),
        expect: Expect::Ambiguous {
            schemes: &[Scheme::Mbr, Scheme::Apm],
            check: |clean, tables| {
                assert_eq!(regions(&tables[0].partitions), [(1, 1024, 256)]);
                assert_eq!(tables[1].partitions, clean.table.partitions);
            },
        },
    },
];

/// The damaged disk `row` makes in `dir`, and the clean one it started from.
fn damaged(row: &Damage, dir: &Path) -> (Built, Vec<u8>) {
    let clean = row.base.build(dir);
    let mut image = clean.image.clone();
    (row.damage)(&clean, &mut image);
    (clean, image)
}

#[test]
fn every_damage_row_answers_with_the_deviation_or_refusal_it_names() {
    if !table_tools() || !util::available("python3") {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    for row in DAMAGE {
        let (clean, image) = damaged(row, dir.path());
        let name = row.name;
        let answer = partition::locate(Cursor::new(&image));
        match &row.expect {
            Expect::Read {
                scheme,
                anomalies,
                check,
            } => {
                let table = answer.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(table.scheme, *scheme, "{name}: the table");
                let got: Vec<_> = table
                    .anomalies
                    .iter()
                    .map(|a| (a.kind, a.severity))
                    .collect();
                assert_eq!(got, *anomalies, "{name}: {:#?}", table.anomalies);
                check(&clean, &table);
            }
            Expect::Malformed { scheme, names } => match answer {
                Err(LocateError::Malformed {
                    scheme: got,
                    detail,
                    ..
                }) => {
                    assert_eq!(got, *scheme, "{name}: the scheme refused");
                    assert!(detail.contains(names), "{name}: {detail}");
                }
                other => panic!("{name}: {other:?}"),
            },
            Expect::Ambiguous { schemes, check } => match answer {
                Err(LocateError::Ambiguous { tables, .. }) => {
                    let got: Vec<_> = tables.iter().map(|t| t.scheme).collect();
                    assert_eq!(got, *schemes, "{name}: the tables");
                    check(&clean, &tables);
                }
                other => panic!("{name}: {other:?}"),
            },
        }
        hand_out(name, &image);
    }
}

// ---------------------------------------------------------------------------------------------
// A disk formatted whole

/// A GPT disk of 128 MiB with one partition, which a formatter is then run over whole: large
/// enough for every pinned formatter's smallest volume.
#[cfg(all(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
const FORMATTED_OVER: &str = "label: gpt\nlabel-id: 5054A200-0000-4000-8000-000000000000\n\
    unit: sectors\n\n\
    disk1 : start=2048, size=16384, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, \
    uuid=5054A200-0000-4000-8000-000000000001\n";

/// The pinned formatters, each run over the whole of a GPT disk, the word detection names what
/// it writes by, and whether it leaves the GPT's backup behind.
///
/// Observed: `mke2fs` and `mkfs.btrfs` clear sector 0, LBA 1 and the disk's last sector, and no
/// table is left. `mkfs.fat` and `mkfs.exfat` write their boot sector over sector 0 and their
/// own structures over LBA 1, and leave the last sector, so the backup header still describes
/// the table that was there. Read through it, the disk is that GPT with no MBR in sector 0 and
/// no primary header, and such a GPT gives way to the filesystem that claims the disk.
#[cfg(all(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
const FORMATTERS: [(&str, &[&str], &str, bool); 6] = [
    ("mke2fs", &["-q", "-F", "-t", "ext4"], "ext4", false),
    ("mke2fs", &["-q", "-F", "-t", "ext2"], "ext2", false),
    ("mkfs.fat", &["-F", "32"], "fat32", true),
    ("mkfs.fat", &["-F", "16"], "fat16", true),
    ("mkfs.exfat", &["-q"], "exfat", true),
    ("mkfs.btrfs", &["-q", "-f"], "btrfs", false),
];

/// The word a detected filesystem is named by: the finer one where its family has one.
#[cfg(all(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
fn word_of(found: ferrosys::Filesystem) -> String {
    match found {
        ferrosys::Filesystem::Ext(profile) => profile.as_str().to_string(),
        ferrosys::Filesystem::Fat(width) => width.as_str().to_string(),
        other => other.family().as_str().to_string(),
    }
}

#[cfg(all(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
#[test]
fn a_gpt_disk_a_pinned_formatter_writes_over_whole_detects_as_its_filesystem() {
    if !util::available("sfdisk") {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    for (at, &(formatter, args, word, keeps_backup)) in FORMATTERS.iter().enumerate() {
        if !util::available(formatter) {
            return;
        }
        let what = format!("{formatter} {}", args.join(" "));
        let path = dir.path().join(format!("over-{at}.img"));
        blank(&path, 128 << 20);
        sfdisk(&path, 512, FORMATTED_OVER);
        let clean = located(&what, &std::fs::read(&path).expect("read the disk"));
        let disk = path.to_str().expect("a path in text");
        let out = util::tool(formatter)
            .args(args)
            .arg(disk)
            .output()
            .expect("run the formatter");
        assert!(out.status.success(), "{what}: {out:?}");
        let image = std::fs::read(&path).expect("read the disk");
        let detected = ferrosys::detect_with(Cursor::new(&image), &DetectOptions::new());
        assert_eq!(detected.map(word_of).ok().as_deref(), Some(word), "{what}");
        let answer = partition::locate(Cursor::new(&image));
        if keeps_backup {
            let table = answer.unwrap_or_else(|e| panic!("{what}: {e}"));
            let kinds: Vec<_> = table.anomalies.iter().map(|a| a.kind).collect();
            assert_eq!(
                kinds,
                [AnomalyKind::SectorZero, AnomalyKind::PrimaryHeader],
                "{what}"
            );
            assert_eq!(table.partitions, clean.partitions, "{what}");
        } else {
            assert_eq!(answer, Err(LocateError::NoTable), "{what}");
        }
    }
}

/// `mkfs.exfat` writes a table of its own where it is asked to (`-P`).
///
/// - `-P gpt` writes a GPT whose one partition holds the volume, which locates as `sfdisk`
///   reads it and detects as exFAT through the partition's region.
/// - `-P mbr` writes one record into the volume's own boot sector, naming the whole disk from
///   sector 0, which `sfdisk` reads as partition 1 at sector 0. A record that begins at sector 0
///   overlaps the sector it is in, so the locator reads no table there, as its rules for an MBR
///   say, and detection names the volume. This holds the two readings apart on purpose: the day
///   `mkfs.exfat` stops writing such a record, or `sfdisk` stops reading it, this says so.
#[cfg(feature = "exfat")]
#[test]
fn a_table_mkfs_exfat_writes_locates_as_sfdisk_reads_it_or_is_none_in_its_boot_sector() {
    if !util::available("sfdisk") || !util::available("mkfs.exfat") {
        return;
    }
    let dir = tempfile::tempdir().expect("a scratch directory");
    let make = |table: &str| {
        let path = dir.path().join(format!("exfat-{table}.img"));
        blank(&path, 64 << 20);
        let disk = path.to_str().expect("a path in text");
        run("mkfs.exfat", &["-q", "-P", table, disk], "");
        let json = run("sfdisk", &["--json", disk], "");
        let mut read: Value = serde_json::from_str(&json).expect("sfdisk --json prints JSON");
        let image = std::fs::read(&path).expect("read the disk");
        (path, read["partitiontable"].take(), image)
    };

    let (path, read, image) = make("gpt");
    let table = located("mkfs.exfat -P gpt", &image);
    hold_gpt("mkfs.exfat -P gpt", &read, &path, &table);
    let [p] = &table.partitions[..] else {
        panic!("mkfs.exfat -P gpt wrote {:?}", table.partitions)
    };
    let options = DetectOptions::new().base(p.offset).len(p.len);
    assert_eq!(
        ferrosys::detect_with(Cursor::new(&image), &options),
        Ok(ferrosys::Filesystem::ExFat)
    );

    let (_, read, image) = make("mbr");
    assert_eq!(read["label"], "dos");
    let parts = read["partitions"].as_array().expect("partitions");
    assert_eq!(parts.len(), 1, "mkfs.exfat -P mbr: {read}");
    assert_eq!(
        (number(&parts[0]["start"]), number(&parts[0]["size"])),
        (0, (64 << 20) / 512),
        "mkfs.exfat -P mbr: the record names the disk from sector 0"
    );
    assert_eq!(
        partition::locate(Cursor::new(&image)),
        Err(LocateError::NoTable)
    );
    assert_eq!(
        ferrosys::detect(Cursor::new(&image)),
        Ok(ferrosys::Filesystem::ExFat)
    );
}

// ---------------------------------------------------------------------------------------------
// False positives

/// Every image committed beside the crate that is not a disk: the fuzz corpus's but this
/// target's, the test suite's fixtures and the command line's, each expanded to a file under
/// `dir`, with its name.
fn committed_volumes(dir: &Path, in_repository: bool) -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    let mut sparse = |from: PathBuf| {
        for entry in std::fs::read_dir(&from).expect("a fixture directory") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|e| e == "sparse") {
                let name = path
                    .file_name()
                    .expect("a name")
                    .to_string_lossy()
                    .into_owned();
                let image = dir.join(&name);
                util::unsparse_to(&std::fs::read(&path).expect("read a fixture"), &image);
                found.push((name, image));
            }
        }
    };
    sparse(root.join("tests/fixtures"));
    if in_repository {
        sparse(root.join("../ferrosys-cli/tests/fixtures"));
        for corpus in std::fs::read_dir(root.join("fuzz/seeds")).expect("the fuzz corpus") {
            let corpus = corpus.expect("a corpus").path();
            if corpus.ends_with(SEED_CORPUS) {
                continue;
            }
            for seed in std::fs::read_dir(&corpus).expect("a corpus") {
                let path = seed.expect("a seed").path();
                if path.extension().is_some_and(|e| e == "img") {
                    found.push((path.display().to_string(), path));
                }
            }
        }
    }
    found
}

#[test]
fn no_volume_committed_beside_the_crate_locates_as_a_table() {
    let in_repository = util::in_repository("the fuzz corpus and the command line's fixtures");
    let dir = tempfile::tempdir().expect("a scratch directory");
    let volumes = committed_volumes(dir.path(), in_repository);
    for (name, path) in &volumes {
        let file = std::fs::File::open(path).expect("open the image");
        assert_eq!(partition::locate(file), Err(LocateError::NoTable), "{name}");
    }
    // The fixtures alone in the package; the seeds and the command line's beside them here.
    let least = if in_repository { 50 } else { 15 };
    assert!(
        volumes.len() >= least,
        "only {} volumes were read",
        volumes.len()
    );
}

/// The bare volumes the pinned formatters write: each family at each of its widths and sector
/// sizes the formatter offers, with and without what makes its bytes reproducible. Each is a
/// boot sector or a superblock where a table would be, which is where a false claim would come
/// from.
const BARE: &[(&str, &[&str], u64)] = &[
    ("mke2fs", &["-q", "-t", "ext2", "-b", "1024"], 8),
    ("mke2fs", &["-q", "-t", "ext3", "-b", "4096"], 8),
    ("mke2fs", &["-q", "-t", "ext4", "-b", "1024"], 8),
    ("mke2fs", &["-q", "-t", "ext4", "-b", "4096"], 8),
    ("mkfs.fat", &["-F", "12"], 4),
    ("mkfs.fat", &["-F", "12", "--invariant"], 4),
    ("mkfs.fat", &["-F", "12", "-S", "4096"], 4),
    ("mkfs.fat", &["-F", "16"], 16),
    ("mkfs.fat", &["-F", "16", "--invariant"], 16),
    ("mkfs.fat", &["-F", "32"], 64),
    ("mkfs.fat", &["-F", "32", "--invariant"], 64),
    ("mkfs.exfat", &["-q"], 8),
    ("mkfs.exfat", &["-q", "-s", "4096"], 16),
    ("mkfs.btrfs", &["-q"], 128),
];

#[test]
fn no_bare_volume_a_pinned_formatter_writes_locates_as_a_table() {
    let dir = tempfile::tempdir().expect("a scratch directory");
    for (at, &(formatter, args, mib)) in BARE.iter().enumerate() {
        if !util::available(formatter) {
            return;
        }
        let what = format!("{formatter} {}", args.join(" "));
        let path = dir.path().join(format!("bare-{at}.img"));
        blank(&path, mib << 20);
        let out = util::tool(formatter)
            .args(args)
            .arg(&path)
            .output()
            .expect("run the formatter");
        assert!(out.status.success(), "{what}: {out:?}");
        let file = std::fs::File::open(&path).expect("open the volume");
        assert_eq!(partition::locate(file), Err(LocateError::NoTable), "{what}");
    }
}

// ---------------------------------------------------------------------------------------------
// The fuzz target's seeds

/// The fuzz corpus the partition target starts from.
const SEED_CORPUS: &str = "partition_locate";

/// The rows committed as seeds: a GPT at each block size, an MBR chain and an empty one, an APM,
/// and the damage rows that reach each reading of two structures at once.
const SEEDS: [&str; 14] = [
    "gpt-3",
    "gpt-7",
    "mbr-9",
    "mbr-10",
    "apm-several-free",
    "gpt-my-lba",
    "gpt-hybrid",
    "gpt-stale",
    "gpt-residual-entry",
    "gpt-backup-only",
    "gpt-header-reserved",
    "mbr-residual-link",
    "mbr-chain-loop",
    "apm-beside-mbr",
];

/// The disk the row named `name` writes in `dir`, whichever gate it is a row of.
fn seed_image(name: &str, dir: &Path) -> Vec<u8> {
    if let Some(at) = GPT_ROWS.iter().position(|r| r.name == name) {
        return gpt_built(at, dir).image;
    }
    if let Some(at) = MBR_ROWS.iter().position(|r| r.name == name) {
        return mbr_built(at, dir).image;
    }
    if let Some(at) = APM_ROWS.iter().position(|r| r.name == name) {
        return apm_built(at, dir).image;
    }
    let row = DAMAGE
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no row {name}"));
    damaged(row, dir).1
}

/// Each committed seed is the disk its row writes, byte for byte, and every seed is a row's.
///
/// `FERROSYS_BLESS_PARTITION_SEEDS=1` writes them again, after a change to a row that means to
/// move them.
#[test]
fn every_committed_partition_seed_is_the_disk_its_row_writes() {
    if !util::in_repository("the fuzz corpus") || !table_tools() || !util::available("python3") {
        return;
    }
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds")
        .join(SEED_CORPUS);
    let bless = std::env::var_os("FERROSYS_BLESS_PARTITION_SEEDS").is_some();
    let dir = tempfile::tempdir().expect("a scratch directory");
    let mut committed: BTreeSet<String> = std::fs::read_dir(&seeds)
        .map(|entries| {
            entries
                .map(|e| {
                    e.expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect()
        })
        .unwrap_or_default();
    for name in SEEDS {
        let file = format!("{name}.img");
        let image = seed_image(name, dir.path());
        let path = seeds.join(&file);
        if bless {
            std::fs::create_dir_all(&seeds).expect("the seed directory");
            std::fs::write(&path, &image).expect("write the seed");
        } else {
            let held = std::fs::read(&path).unwrap_or_else(|e| {
                panic!(
                    "{}: {e}; FERROSYS_BLESS_PARTITION_SEEDS=1 writes it",
                    path.display()
                )
            });
            assert!(
                held == image,
                "{file} is not the disk its row writes; FERROSYS_BLESS_PARTITION_SEEDS=1 \
                 writes it again"
            );
        }
        committed.remove(&file);
    }
    assert!(committed.is_empty(), "seeds no row writes: {committed:?}");
}

// The disks macOS's own tools partitioned.

/// The `partitions` probe's directory for each macOS release the corpus holds it from, and the
/// release.
const MACOS_RELEASES: [(&str, &str); 3] = [
    ("partitions-macos-15", "15."),
    ("partitions-macos-26", "26."),
    ("partitions-xcode-27", "27."),
];

/// The rows of each release: forty, of which the probe keeps every one but `mbr-fat32`, whose
/// partition opens with a FAT boot sector, code it does not publish.
const MACOS_ROWS: usize = 40;

/// The name MediaKit gives the kernel's media for each MBR type the probe's rows hold
/// (observed).
const MEDIAKIT_MBR_TYPES: [(u8, &str); 2] = [(0x0B, "DOS_FAT_32"), (0xAF, "Apple_HFS")];

/// `row`'s value at `key`, which the probe always records.
fn field<'a>(row: &'a Value, key: &str) -> &'a Value {
    row.get(key).unwrap_or_else(|| panic!("no {key} in {row}"))
}

/// A partition the macOS kernel makes a device of: every one but an APM's free entries and an
/// MBR's extended record (observed: macOS makes no device of either, and numbers the rest as
/// the table does).
fn a_device(p: &partition::Partition) -> bool {
    match &p.entry {
        Entry::Apm { type_name, .. } => !type_name.eq_ignore_ascii_case(b"Apple_Free"),
        Entry::Mbr { role, .. } => *role != Role::Extended,
        _ => true,
    }
}

/// Hold `located` to the macOS kernel's `reading` of the same disk: one partition for each
/// device, at its offset and length, with its type, its name or the one macOS gives a nameless
/// partition, and a GPT entry's unique GUID and attributes.
fn hold_macos(label: &str, located: Result<Table, LocateError>, reading: &Value) {
    let devices = field(reading, "partitions")
        .as_array()
        .expect("the devices");
    // A disk with no map is content of no kind: an empty word (observed).
    let scheme = reading["disk"]["Content"]
        .as_str()
        .filter(|word| !word.is_empty());
    let table = match (located, scheme) {
        (Err(LocateError::NoTable), None) => {
            assert!(devices.is_empty(), "{label}: devices without a scheme");
            return;
        }
        (Ok(table), Some(scheme)) => {
            let want = match scheme {
                "GUID_partition_scheme" => Scheme::Gpt,
                "FDisk_partition_scheme" => Scheme::Mbr,
                "Apple_partition_scheme" => Scheme::Apm,
                other => panic!("{label}: macOS read a {other}"),
            };
            assert_eq!(table.scheme, want, "{label}");
            table
        }
        (located, scheme) => panic!("{label}: located {located:?}, and macOS read {scheme:?}"),
    };
    assert!(table.anomalies.is_empty(), "{label}: {:?}", table.anomalies);
    let listed: Vec<&partition::Partition> =
        table.partitions.iter().filter(|p| a_device(p)).collect();
    let regions: Vec<(u64, u64, u64)> = listed
        .iter()
        .map(|p| (u64::from(p.number), p.offset, p.len))
        .collect();
    let read: Vec<(u64, u64, u64)> = devices
        .iter()
        .map(|d| {
            let n = |key: &str| field(d, key).as_u64().expect("a number");
            (n("Partition ID"), n("Base"), n("Size"))
        })
        .collect();
    assert_eq!(regions, read, "{label}: number, offset and length");
    for (p, device) in listed.iter().zip(devices) {
        let at = format!("{label}: partition {}", p.number);
        let content = field(device, "Content").as_str().expect("a type");
        let named = field(device, "IORegistryEntryName")
            .as_str()
            .expect("a name");
        let (kind, name) = match &p.entry {
            Entry::Gpt {
                type_guid,
                unique_guid,
                attributes,
                name,
                ..
            } => {
                assert_eq!(
                    unique_guid.to_string(),
                    field(device, "UUID").as_str().expect("a GUID"),
                    "{at}"
                );
                if let Some(held) = device.get("GPT Attributes") {
                    assert_eq!(Some(*attributes), held.as_u64(), "{at}");
                }
                (type_guid.to_string(), String::from_utf16_lossy(name))
            }
            Entry::Apm {
                type_name, name, ..
            } => (
                String::from_utf8_lossy(type_name).into_owned(),
                String::from_utf8_lossy(name).into_owned(),
            ),
            Entry::Mbr { system_id, .. } => {
                let (_, word) = MEDIAKIT_MBR_TYPES
                    .iter()
                    .find(|(id, _)| id == system_id)
                    .unwrap_or_else(|| panic!("{at}: type {system_id:#04x} has no name here"));
                ((*word).to_string(), String::new())
            }
            other => panic!("{at}: {other:?}"),
        };
        assert_eq!(kind, content, "{at}: type");
        let name = if name.is_empty() {
            format!("Untitled {}", p.number)
        } else {
            name
        };
        assert_eq!(name, named, "{at}: name");
    }
}

#[test]
fn every_disk_macos_partitioned_locates_as_its_kernel_reads_it() {
    let Some(corpus) = util::macos_corpus() else {
        return;
    };
    let mut held = 0;
    for (release, version) in MACOS_RELEASES {
        let dir = corpus.join(release);
        let sw_vers = std::fs::read_to_string(dir.join("log/sw_vers.out")).expect("sw_vers");
        let product = sw_vers
            .lines()
            .find_map(|line| line.strip_prefix("ProductVersion:"))
            .expect("the run names its macOS")
            .trim()
            .to_string();
        assert!(product.starts_with(version), "{release} is macOS {product}");
        let index: Value =
            serde_json::from_slice(&std::fs::read(dir.join("partitions.json")).expect("the index"))
                .expect("JSON");
        let rows = field(&index, "rows").as_array().expect("the rows");
        assert_eq!(rows.len(), MACOS_ROWS, "{release}");
        for row in rows {
            let name = field(row, "name").as_str().expect("a name");
            let label = format!("macOS {product} {name}");
            let Some(dump) = row["dump"].as_str() else {
                assert_eq!(name, "mbr-fat32", "{label}: the one row not kept");
                assert_eq!(row["check"]["keep"], false, "{label}");
                continue;
            };
            let bytes = std::fs::read(dir.join(dump)).expect("the dump");
            let (disk, digest) = util::Dump::parse(&bytes);
            let info: Value = serde_json::from_slice(
                &std::fs::read(dir.join(format!("{dump}.json"))).expect("the dump's record"),
            )
            .expect("JSON");
            assert_eq!(
                Some(digest.as_str()),
                info["content_sha256"].as_str(),
                "{label}"
            );
            let made = field(row, "block").as_u64().expect("a block");
            let made = LogicalBlock::new(u32::try_from(made).expect("a block"))
                .unwrap_or_else(|| panic!("{label}: made at {made}"));
            let reading = |block: LogicalBlock| &row["kernel"][block.bytes().to_string()];
            let named = |block: LogicalBlock| {
                partition::locate_with(disk.clone(), &DetectOptions::new().block_size(block))
            };

            // At the block it was made in, named, the disk reads as the kernel reads it on a
            // device of that block.
            hold_macos(&label, named(made), reading(made));
            // Unnamed, an MBR counts in 512-byte sectors, as on a device of 512, and every
            // other table is found at the block it was made in.
            let plain = partition::locate(disk.clone());
            let mbr = matches!(&plain, Ok(table) if table.scheme == Scheme::Mbr);
            if mbr && made != LogicalBlock::B512 {
                hold_macos(&label, plain, reading(LogicalBlock::B512));
            } else {
                hold_macos(&label, plain, reading(made));
            }
            // At any other block: an APM reads the same, as macOS reads it on any device; a
            // GPT is none, where macOS makes a device of its protective record. An MBR read in
            // a block it was not made in is not held: its partitions past the disk's end are
            // listed with no bytes, and macOS makes no device of them.
            for block in LogicalBlock::ALL.into_iter().filter(|&b| b != made) {
                let at = format!("{label} at {}", block.bytes());
                match named(made).map(|table| table.scheme) {
                    Ok(Scheme::Apm) => hold_macos(&at, named(block), reading(block)),
                    Ok(Scheme::Gpt) => {
                        assert!(
                            matches!(
                                named(block),
                                Err(LocateError::Malformed {
                                    scheme: Scheme::Gpt,
                                    ..
                                })
                            ),
                            "{at}"
                        );
                        let devices = reading(block)["partitions"].as_array().expect("devices");
                        assert_eq!(reading(block)["disk"]["Content"], "FDisk_partition_scheme");
                        assert_eq!(devices.len(), 1, "{at}");
                        assert_eq!(devices[0]["Content"], "0xEE", "{at}");
                    }
                    _ => {}
                }
            }
            #[cfg(feature = "apfs")]
            {
                // A container in a partition is detected through the partition's region.
                let table = named(made).ok();
                for p in table.iter().flat_map(|t| &t.partitions) {
                    let apfs = match &p.entry {
                        Entry::Gpt { type_guid, .. } => {
                            type_guid.to_string() == "7C3457EF-0000-11AA-AA11-00306543ECAC"
                        }
                        _ => false,
                    };
                    if apfs {
                        let options = DetectOptions::new().base(p.offset).len(p.len);
                        let found = ferrosys::detect_with(disk.clone(), &options)
                            .unwrap_or_else(|e| panic!("{label}: {e}"));
                        assert_eq!(found.family(), ferrosys::Family::Apfs, "{label}");
                    }
                }
            }
            held += 1;
        }

        // A FAT or exFAT boot sector macOS's formatters write over a whole disk holds no
        // table: what its last 66 bytes read as, as an MBR's records, is no MBR.
        for fs in ["fat12", "fat16", "fat32", "exfat"] {
            let records: Value = serde_json::from_slice(
                &std::fs::read(dir.join(format!("bootsectors/{fs}.json"))).expect("the records"),
            )
            .expect("JSON");
            let mut sector = vec![0u8; 512];
            for record in field(&records, "records").as_array().expect("four") {
                let slot = field(record, "slot").as_u64().expect("a slot") as usize;
                let at = 446 + 16 * (slot - 1);
                let byte = |key: &str| field(record, key).as_u64().expect("a byte") as u8;
                let word = |key: &str| field(record, key).as_u64().expect("a number") as u32;
                sector[at] = byte("boot_indicator");
                sector[at + 4] = byte("type");
                sector[at + 8..at + 12].copy_from_slice(&word("start").to_le_bytes());
                sector[at + 12..at + 16].copy_from_slice(&word("size").to_le_bytes());
            }
            let signature = field(&records, "signature").as_str().expect("hex");
            sector[510] = u8::from_str_radix(&signature[..2], 16).expect("hex");
            sector[511] = u8::from_str_radix(&signature[2..], 16).expect("hex");
            assert_eq!(sector[510..], [0x55, 0xAA], "{release} {fs}");
            assert_eq!(
                partition::locate(Cursor::new(&sector)),
                Err(LocateError::NoTable),
                "{release} {fs}"
            );
        }
    }
    assert_eq!(held, 3 * (MACOS_ROWS - 1));
}
