//! `ferrosys detect`: say which filesystem an image holds.
//!
//! This answers "what is this, and is it here" — the question a partition table, a carver,
//! or a pipeline of unlabelled images asks — and nothing else. It is deliberately more
//! forgiving than `inspect`: an image whose identity is readable is classified even where a
//! strict read of it would be refused, because whether a filesystem *is one* and whether it
//! is *sound* are different questions, and `inspect` answers the second.
//!
//! An ext filesystem whose first superblock is lost is nothing a family claims, and copies of
//! that superblock can be further in. Where no ext claims a region, the copies in it are named
//! beside its answer, with the offsets `--superblock` takes. They change neither the answer nor
//! the exit status, since a copy also outlives the filesystem it was written for.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use ferrosys::ext::{CopiedFilesystem, SuperblockCopies, superblock_copies};
use ferrosys::partition::{Entry, Partition, Table};
use ferrosys::{DetectError, Family, Filesystem};

use crate::json::Object;
use crate::region::Span;
use crate::{Error, emit, from_read, render};

/// The two words a classified filesystem answers to: the family, and the finer variant
/// where the family has one.
///
/// The same pair `inspect`'s head carries and `detect` prints, kept in one table because
/// every command that names what an image holds must name it in the same words — a refusal
/// calling a volume by a word `detect` does not print would be two vocabularies for one
/// filesystem.
pub fn words(found: &Filesystem) -> (&'static str, Option<&'static str>) {
    match found {
        Filesystem::Ext(profile) => ("ext", Some(profile.as_str())),
        Filesystem::Fat(fat_type) => ("fat", Some(fat_type.as_str())),
        // No variant, and the null is the answer rather than a gap: these three families have
        // one format each, with no lineage to spell and no revisions to tell apart, so the
        // family *is* the finer answer and there is nothing finer to give.
        Filesystem::ExFat => ("exfat", None),
        Filesystem::Btrfs => ("btrfs", None),
        Filesystem::Apfs => ("apfs", None),
        // A family the library classified and this binary has no name for, which a newer
        // library linked against an older tool would produce. Saying `unknown` is honest;
        // saying `unrecognized` would not be, since something did recognize it.
        _ => ("unknown", None),
    }
}

/// The two words a partition table answers to beside a family's: `partitioned`, and the
/// scheme, as a family's pair names a filesystem.
fn table_words(table: &Table) -> Claim {
    ("partitioned", Some(table.scheme.as_str()))
}

/// One claim on a region, as the pair of words that names it.
type Claim = (&'static str, Option<&'static str>);

/// Every claim detection made on a region, or `None` where the source could not be read and
/// there is no answer about what it holds.
fn claims(found: &Result<Filesystem, DetectError>) -> Option<Vec<Claim>> {
    match found {
        Ok(one) => Some(vec![words(one)]),
        Err(DetectError::Unrecognized | DetectError::NotClaimed { .. }) => Some(Vec::new()),
        // A whole disk: its table is the one claim, and the scheme is the answer's word.
        Err(DetectError::Partitioned { table, .. }) => Some(vec![table_words(table)]),
        Err(DetectError::Ambiguous {
            families, tables, ..
        }) => Some(
            families
                .iter()
                .map(words)
                .chain(tables.iter().map(table_words))
                .collect(),
        ),
        Err(_) => None,
    }
}

/// The answer a region's claims make: the one claim, `unrecognized` where there is none, and
/// `ambiguous` where there are more.
fn answer(claims: &[Claim]) -> Claim {
    match claims {
        [one] => *one,
        [] => ("unrecognized", None),
        _ => ("ambiguous", None),
    }
}

/// The answer for a partition: the one its region's claims make, and `unread` where the region
/// was not read.
fn inside_answer(claims: Option<&[Claim]>) -> Claim {
    claims.map_or((UNREAD, None), answer)
}

/// The claims on a region, where it was read.
fn claims_of(held: Option<&Held>) -> Option<&[Claim]> {
    held.map(|held| held.claims.as_slice())
}

/// An answer as one word: the variant where there is one, since it is what a caller acts on
/// (ext2, ext3, and ext4 are read by the same reader but mounted by name, and so are fat12,
/// fat16, and fat32), and the family where there is none.
fn word((family, variant): Claim) -> &'static str {
    variant.unwrap_or(family)
}

/// The word for a partition whose region was not read, since the run had read all it reads of a
/// disk's partitions before it reached the region's answer.
const UNREAD: &str = "unread";

/// The most a run reads of what the partitions of one disk hold, in bytes, a read of fewer than
/// [`READ_AT_LEAST`] counted as that many.
///
/// Asking what one region holds may take tens of thousands of reads, where the region holds a
/// partition table of its own at a table's own bounds, and a table names as many regions as its
/// bounds allow. So the answers for a disk are bounded together, at some hundreds of times what a
/// disk of 128 partitions takes.
const PARTITION_READS: u64 = 2 << 30;

/// What a read counts at the least, whatever it returns, so that a region answered by many small
/// reads is bounded as one answered by a few large ones is.
const READ_AT_LEAST: u64 = 2048;

/// A file whose reads stop with an error once `left` is spent, which `refused` then says.
struct Metered<'a> {
    file: &'a File,
    left: &'a Cell<u64>,
    refused: &'a Cell<bool>,
}

impl Read for Metered<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left.get() == 0 {
            self.refused.set(true);
            return Err(io::Error::other("the bound on reading partitions is spent"));
        }
        let read = self.file.read(buf)?;
        let spent = READ_AT_LEAST.max(read as u64);
        self.left.set(self.left.get().saturating_sub(spent));
        Ok(read)
    }
}

impl Seek for Metered<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.file.seek(to)
    }
}

/// What a region holds: every claim on it, and the ext superblock copies in it where they were
/// looked for.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Held {
    claims: Vec<Claim>,
    copies: Option<SuperblockCopies>,
}

/// Whether the ext superblock copies in a region with these `claims` are looked for: always for a
/// document, which has a field for them, and for text where no ext claims the region. An ext that
/// does has its first superblock, and its copies are then no answer to what the region holds.
fn wants_copies(claims: &[Claim], json: bool) -> bool {
    json || !claims.iter().any(|(family, _)| *family == "ext")
}

/// What each region of a disk's partitions holds, each region asked once however many partitions
/// name it, and all of them within one bound of `left` bytes read.
struct Partitions<'a> {
    file: &'a File,
    /// Whether the run's answer is a document.
    json: bool,
    left: Cell<u64>,
    /// Whether a read was refused because nothing was left.
    refused: Cell<bool>,
    asked: HashMap<(u64, u64), Held>,
}

impl<'a> Partitions<'a> {
    fn new(file: &'a File, json: bool, bound: u64) -> Self {
        Self {
            file,
            json,
            left: Cell::new(bound),
            refused: Cell::new(false),
            asked: HashMap::new(),
        }
    }

    /// What the region `span` names holds, or `None` where the bound was spent before there was
    /// an answer.
    ///
    /// # Errors
    ///
    /// What detection says of a source that could not be read.
    fn held(&mut self, span: Span) -> Result<Option<Held>, DetectError> {
        let region = (span.offset, span.length.unwrap_or(u64::MAX));
        if let Some(known) = self.asked.get(&region) {
            return Ok(Some(known.clone()));
        }
        let metered = || Metered {
            file: self.file,
            left: &self.left,
            refused: &self.refused,
        };
        let options = span.detect_options();
        let found = ferrosys::detect_with(metered(), &options);
        // An answer made after a read was refused may rest on it, so it is none.
        if self.refused.get() {
            return Ok(None);
        }
        let Some(claims) = claims(&found) else {
            return found.map(|_| None);
        };
        // What was read says how long the region is, so a failure here is one the detection
        // above would have met.
        let copies = wants_copies(&claims, self.json)
            .then(|| superblock_copies(metered(), &options).ok())
            .flatten();
        if self.refused.get() {
            return Ok(None);
        }
        let held = Held { claims, copies };
        self.asked.insert(region, held.clone());
        Ok(Some(held))
    }
}

/// One filesystem's superblock copies, as a line for a person: where they are, and what they say
/// of the filesystem.
fn copies_line(filesystem: &CopiedFilesystem) -> String {
    let sb = &filesystem.superblock;
    let offsets: Vec<String> = filesystem
        .copies
        .iter()
        .map(|copy| copy.offset.to_string())
        .collect();
    let size = match filesystem.len_bytes() {
        Some(bytes) => format!("{bytes} bytes"),
        None => format!("{} blocks", sb.blocks_count),
    };
    let label = match render::label(&sb.volume_name) {
        Some(label) => format!("label {label}"),
        None => "no label".to_string(),
    };
    format!(
        "{} superblock {} at {}: {size}, made {}, uuid {}, {label}",
        filesystem.profile.as_str(),
        if offsets.len() == 1 { "copy" } else { "copies" },
        offsets.join(", "),
        render::iso8601(render::seconds(sb.mkfs_time)),
        render::uuid(&sb.uuid),
    )
}

/// Name on the standard error the superblock copies in what `place` names, except those the
/// standard output has as `listed`, and the places a read failed at. Answers whether a copy was
/// named in either.
fn note_copies(place: &str, copies: &SuperblockCopies, listed: bool) -> bool {
    let tool = crate::args::TOOL;
    if !listed {
        for filesystem in &copies.filesystems {
            noteln!("{tool}: {place}: {}", copies_line(filesystem));
        }
    }
    let unread = copies.unread.len();
    if unread > 0 {
        noteln!(
            "{tool}: {place}: {unread} of the places an ext superblock copy is looked for at \
             could not be read, the first at byte {}",
            copies.unread[0]
        );
    }
    !copies.filesystems.is_empty()
}

/// Classify the image the arguments name.
pub fn run(args: crate::args::DetectArgs) -> Result<(), Error> {
    let path = crate::render::path(&args.image);
    let file = File::open(&args.image).map_err(|e| Error::io(&args.image, e))?;
    let span = crate::region::resolve(&file, &args.image, args.region, args.block_size)?;
    let options = span.detect_options();
    // A family named with `-t` asks whether that family claims the image, and as what.
    let found = match args.family {
        Some(family) => ferrosys::detect_as(family, &file, &options),
        None => ferrosys::detect_with(&file, &options),
    };
    let not_detected = |source| Error::NotDetected {
        path: path.clone(),
        source,
        ext_alone: false,
    };
    // The source could not be read, so there is no answer about what it holds: the failure is
    // the whole of what the run says.
    let Some(claims) = claims(&found) else {
        return found.map(drop).map_err(not_detected);
    };

    // A whole disk, and what each of its partitions holds: the answer `detect --partition` gives
    // for the partition, a table in it counting in the block named as well.
    let table = match &found {
        Err(DetectError::Partitioned { table, .. }) => Some(table),
        _ => None,
    };
    // The copies of an ext superblock are the ext family's to have, so a run that asks another
    // family alone does not look for them.
    let asks_ext = args.family.is_none_or(|family| family == Family::Ext);
    let copies = if asks_ext && wants_copies(&claims, args.json) {
        Some(superblock_copies(&file, &options).map_err(from_read)?)
    } else {
        None
    };
    let mut inside = Partitions::new(&file, args.json, PARTITION_READS);
    let mut listed = Vec::new();
    for partition in table.iter().flat_map(|table| &table.partitions) {
        let region = Span {
            offset: partition.offset,
            length: Some(partition.len),
            block_size: span.block_size,
        };
        listed.push((partition, inside.held(region).map_err(not_detected)?));
    }

    // The classification is the artifact of the run, so it goes to the standard output —
    // including the negative answer, which is as much an answer as the positive one, a whole
    // disk, which is answered with its table's scheme and its partitions, and an image more
    // than one claim is made on, which is answered as that. None is a failure of the command;
    // the exit code says which it was.
    let text = if args.json {
        crate::json::document(|o| {
            put_claim(o, answer(&claims));
            o.u64("offset", span.offset);
            put_claims(o, &claims);
            put_copies(o, copies.as_ref());
            match table {
                Some(table) => {
                    let mut t = o.obj("table");
                    put_table(&mut t, table, &listed);
                    t.end();
                }
                None => o.raw("table", "null"),
            }
        })
    } else {
        // One word for the answer on the first line, so `$(ferrosys detect img | head -1)` is
        // usable in a shell test. After it, where nothing claims the image, is a line for each
        // ext filesystem that left superblock copies in it, and for a whole disk a line per
        // partition: its number, offset and length, and the word `detect` gives for its region.
        let mut text = format!("{}\n", word(answer(&claims)));
        if claims.is_empty() {
            for filesystem in copies.iter().flat_map(|copies| &copies.filesystems) {
                text.push_str(&copies_line(filesystem));
                text.push('\n');
            }
        }
        for (partition, held) in &listed {
            text.push_str(&format!(
                "{} {} {} {}\n",
                partition.number,
                partition.offset,
                partition.len,
                word(inside_answer(claims_of(held.as_ref())))
            ));
        }
        text
    };
    emit(text.as_bytes())?;
    // The copies the text has no line for: those another claim stands over, and a partition's.
    if !args.json {
        let mut named = false;
        if let Some(copies) = &copies {
            named |= note_copies(&path, copies, claims.is_empty());
        }
        for (partition, held) in &listed {
            if let Some(copies) = held.as_ref().and_then(|held| held.copies.as_ref()) {
                let place = format!("{path}: partition {}", partition.number);
                named |= note_copies(&place, copies, false);
            }
        }
        if named {
            let tool = crate::args::TOOL;
            noteln!(
                "{tool}: {path}: inspect and extract open the filesystem a copy is of by \
                 --superblock and the copy's offset{}",
                if listed.is_empty() {
                    ""
                } else {
                    ", with --partition N for a partition's"
                }
            );
        }
    }
    // What the table holds out of the ordinary, which the JSON carries as `anomalies`.
    if let (Some(table), false) = (table, args.json) {
        crate::region::note_anomalies(&path, table);
        let unread = listed.iter().filter(|(_, held)| held.is_none()).count();
        if unread > 0 {
            let tool = crate::args::TOOL;
            noteln!(
                "{tool}: {path}: what {unread} of the {} partitions hold is `{UNREAD}`: this run \
                 reads at most {} GiB of a disk's partitions in all, and detect --partition N \
                 reads one",
                listed.len(),
                PARTITION_READS >> 30
            );
        }
    }

    // Nothing was classified, a table was, or more than one claim was made: the bytes are not
    // one filesystem this build knows, which is the same verdict `inspect` reports when it
    // cannot open an image at all.
    found.map(drop).map_err(not_detected)
}

/// Every claim under `claims`, each as `family` and `variant` name it, so an ambiguous answer
/// says what it is between.
fn put_claims(o: &mut Object<'_>, claims: &[Claim]) {
    let mut each = o.arr("claims");
    for &claim in claims {
        let mut c = each.obj();
        put_claim(&mut c, claim);
        c.end();
    }
    each.end();
}

/// The ext superblock copies in a region under `superblock_copies`, by the filesystem each is of,
/// or `null` where they were not looked for.
fn put_copies(o: &mut Object<'_>, copies: Option<&SuperblockCopies>) {
    let Some(copies) = copies else {
        o.raw("superblock_copies", "null");
        return;
    };
    let mut c = o.obj("superblock_copies");
    let mut each = c.arr("filesystems");
    for filesystem in &copies.filesystems {
        let sb = &filesystem.superblock;
        let mut f = each.obj();
        f.str("variant", filesystem.profile.as_str());
        f.str("uuid", &render::uuid(&sb.uuid));
        f.bytes(
            "volume_name",
            ferrosys::ext::ondisk::unpadded(&sb.volume_name),
        );
        f.i64("created", render::seconds(sb.mkfs_time));
        f.u64("block_size", u64::from(filesystem.block_size()));
        f.u64("blocks", sb.blocks_count);
        let mut at = f.arr("copies");
        for copy in &filesystem.copies {
            let mut one = at.obj();
            one.u64("offset", copy.offset);
            one.u64("group", u64::from(copy.group));
            one.end();
        }
        at.end();
        f.end();
    }
    each.end();
    c.u64s("unread", &copies.unread);
    c.end();
}

/// One claim, as `family` and `variant`.
fn put_claim(o: &mut Object<'_>, (family, variant): Claim) {
    o.str("family", family);
    match variant {
        Some(name) => o.str("variant", name),
        None => o.raw("variant", "null"),
    }
}

/// A whole disk's table: its scheme and block, each partition in the table's own words with
/// the answer for its region, and what the table holds out of the ordinary.
fn put_table(o: &mut Object<'_>, table: &Table, listed: &[(&Partition, Option<Held>)]) {
    o.str("scheme", table.scheme.as_str());
    o.u64("block_size", u64::from(table.block_size));
    let mut each = o.arr("partitions");
    for (partition, held) in listed {
        let claims = claims_of(held.as_ref());
        let mut p = each.obj();
        put_region(&mut p, partition);
        put_entry(&mut p, &partition.entry);
        put_claim(&mut p, inside_answer(claims));
        put_claims(&mut p, claims.unwrap_or_default());
        put_copies(&mut p, held.as_ref().and_then(|held| held.copies.as_ref()));
        p.end();
    }
    each.end();
    let mut each = o.arr("anomalies");
    for anomaly in &table.anomalies {
        let mut a = each.obj();
        a.str("kind", anomaly.kind.as_str());
        a.str("severity", anomaly.severity.as_str());
        a.u64("offset", anomaly.offset);
        a.str("detail", &anomaly.detail);
        // The partitions another reading of the disk names, in that reading's own words: a hybrid
        // MBR's other records, a stale GPT's partitions, what only a GPT's backup lists, or the
        // region an unused entry still names.
        let mut named = a.arr("partitions");
        for partition in &anomaly.partitions {
            let mut p = named.obj();
            put_region(&mut p, partition);
            put_entry(&mut p, &partition.entry);
            p.end();
        }
        named.end();
        a.end();
    }
    each.end();
}

/// A partition's number, and its region as `offset` and `length`.
fn put_region(o: &mut Object<'_>, partition: &Partition) {
    o.u64("number", u64::from(partition.number));
    o.u64("offset", partition.offset);
    o.u64("length", partition.len);
}

/// A partition in its table's own words: its `type` and `name` in every scheme, the name
/// `null` where the scheme has none, and the fields only its scheme has.
fn put_entry(o: &mut Object<'_>, entry: &Entry) {
    match entry {
        Entry::Gpt {
            type_guid,
            unique_guid,
            attributes,
            name,
            ..
        } => {
            o.str("type", &type_guid.to_string());
            // `CHAR16` units, as text where they are UTF-16, and as the field's bytes beside
            // it where a unit stands for no character.
            o.str("name", &String::from_utf16_lossy(name));
            if String::from_utf16(name).is_err() {
                let bytes: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
                o.str("name_hex", &ferrosys::hex(&bytes));
            }
            o.str("guid", &unique_guid.to_string());
            o.u64("attributes", *attributes);
        }
        Entry::Mbr {
            system_id,
            bootable,
            role,
            ..
        } => {
            o.str("type", &format!("0x{system_id:02X}"));
            o.raw("name", "null");
            o.bool("bootable", *bootable);
            o.str("role", role.as_str());
        }
        Entry::Apm {
            type_name,
            name,
            status,
            ..
        } => {
            o.bytes("type", type_name);
            o.bytes("name", name);
            o.u64("status", u64::from(*status));
        }
        // A scheme the library reads and this binary has no words for, which a newer library
        // linked against an older tool would give: its region is still the partition's.
        _ => {
            o.raw("type", "null");
            o.raw("name", "null");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sector ending in the boot signature, with an MBR record of `system_id` in slot 1, from
    /// `start` for 64 sectors.
    fn mbr(system_id: u8, start: u32) -> [u8; 512] {
        let mut sector = [0u8; 512];
        sector[446 + 4] = system_id;
        sector[446 + 8..446 + 12].copy_from_slice(&start.to_le_bytes());
        sector[446 + 12..446 + 16].copy_from_slice(&64u32.to_le_bytes());
        sector[510..].copy_from_slice(&[0x55, 0xAA]);
        sector
    }

    #[test]
    fn regions_are_each_asked_once_and_share_one_bound() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let path = dir.path().join("disk.img");
        // Two regions of 128 sectors, each a disk with one partition.
        let mut disk = vec![0u8; 256 * 512];
        for at in [0, 128 * 512] {
            disk[at..at + 512].copy_from_slice(&mbr(0x83, 1));
        }
        std::fs::write(&path, &disk).expect("write");
        let file = File::open(&path).expect("open");
        let region = |at: u64| Span {
            offset: at * 512,
            length: Some(128 * 512),
            block_size: None,
        };
        let mbr = Some(Held {
            claims: vec![("partitioned", Some("mbr"))],
            copies: Some(SuperblockCopies::default()),
        });

        let mut inside = Partitions::new(&file, false, PARTITION_READS);
        assert_eq!(inside.held(region(0)).expect("read"), mbr);
        let one = PARTITION_READS - inside.left.get();
        assert!(one > 0, "the first region is read");
        assert_eq!(inside.held(region(0)).expect("read"), mbr);
        assert_eq!(
            PARTITION_READS - inside.left.get(),
            one,
            "the same region is answered from what was read of it"
        );

        // Room for one region and no more: it is answered, since nothing of it was refused.
        let mut inside = Partitions::new(&file, false, one);
        assert_eq!(inside.held(region(0)).expect("read"), mbr);
        assert_eq!(inside.left.get(), 0);
        assert_eq!(inside.held(region(128)).expect("read"), None);

        // Room for one region and part of the next: the second has no answer, and says so. The
        // first keeps its own.
        let mut inside = Partitions::new(&file, false, one + READ_AT_LEAST);
        assert_eq!(inside.held(region(0)).expect("read"), mbr);
        assert_eq!(inside.held(region(128)).expect("read"), None);
        assert_eq!(inside.held(region(0)).expect("read"), mbr);
        assert_eq!(word(inside_answer(None)), "unread");
        assert_eq!(word(inside_answer(Some(&[]))), "unrecognized");
    }
}
