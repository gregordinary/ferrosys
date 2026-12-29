//! The gate for the clock a FAT or exFAT volume's times are read by: each time a volume records
//! no zone beside becomes the instant the clock showed it at, one that a change of the clock
//! leaves in doubt is named by every output, and a reader told of no clock reads what is there.
#![cfg(all(feature = "fat", feature = "exfat", feature = "tar"))]

use std::collections::BTreeMap;
use std::io::{Cursor, Read as _};

use ferrosys::exfat::ondisk::entry_set_checksum;
use ferrosys::{
    AcceptedLoss, ArchiveSink, ClockDoubt, ClockZone, FidelityReport, FsTree, ImageSource,
    Manifest, Metadata, Property, Synthesis, Timestamp, TreeBuilder, TreeError, WriterClock, exfat,
    fat,
};

type Image<'i> = Cursor<&'i [u8]>;

const PARIS: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

/// The date and time `text` is, as `YYYY-MM-DD hh:mm:ss`, as though it were UTC.
fn at(text: &str) -> Timestamp {
    let mut parts = text.split(['-', ' ', ':']).map(|part| {
        let part: u32 = part.parse().expect("a number");
        part
    });
    let mut next = || parts.next().expect("a date and a time");
    let mut civil = Timestamp::from_secs(0).civil();
    civil.year = i64::from(next());
    civil.month = next();
    civil.day = next();
    civil.hour = next();
    civil.minute = next();
    civil.second = next();
    Timestamp::from_secs(civil.to_secs())
}

fn clock(zone: &str) -> WriterClock {
    WriterClock::new().zone(zone.parse().expect(zone))
}

/// A file whose clock showed `shown` when it was made, read and written.
fn file(tree: TreeBuilder, name: &str, shown: Timestamp) -> TreeBuilder {
    let meta = Metadata::new(0o644, shown).with_birth_time(shown);
    tree.file(name, name.as_bytes().to_vec(), meta)
}

/// Files `/0` and on, one for each time the clock showed.
fn files(shown: &[&str]) -> TreeBuilder {
    let each = shown.iter().enumerate();
    each.fold(TreeBuilder::new(), |tree, (n, shown)| {
        file(tree, &format!("/{n}"), at(shown))
    })
}

/// A FAT volume holding `tree`. The writer records each time as UTC, so what it is given is
/// what a clock showed.
fn fat_of(tree: TreeBuilder) -> Vec<u8> {
    let mut options = fat::FormatOptions::new(0x1234_5678, at("2024-01-01 00:00:00"));
    options.accepted_loss = AcceptedLoss::ALL;
    let image = fat::format(tree, 4 << 20, options);
    image.expect("FAT formats it").into_bytes()
}

/// An exFAT volume holding `tree`, each time with UTC recorded beside it.
fn exfat_of(tree: TreeBuilder) -> Vec<u8> {
    let mut options = exfat::FormatOptions::new(0x1234_5678);
    options.accepted_loss = AcceptedLoss::ALL;
    let image = exfat::format(tree, 4 << 20, options);
    image.expect("exFAT formats it").into_bytes()
}

/// `image`, with `offset` as the zone byte of every time of every file.
fn with_zone_byte(mut image: Vec<u8>, offset: u8) -> Vec<u8> {
    let mut changed = 0;
    for at in (0..image.len() - 32).step_by(32) {
        if image[at] != 0x85 || image[at + 32] != 0xc0 {
            continue;
        }
        let set = at..at + 32 * (1 + usize::from(image[at + 1]));
        image[at + 22..at + 25].fill(offset);
        let sum = entry_set_checksum(&image[set]).to_le_bytes();
        image[at + 2..at + 4].copy_from_slice(&sum);
        changed += 1;
    }
    assert!(changed > 0, "the volume holds a file");
    image
}

fn open_fat(image: &[u8], clock: WriterClock) -> fat::Reader<Image<'_>> {
    let options = fat::OpenOptions::new().clock(clock);
    fat::Reader::open_with(Cursor::new(image), &options).expect("a FAT volume opens")
}

fn open_exfat(image: &[u8], clock: WriterClock) -> exfat::Reader<Image<'_>> {
    let options = exfat::OpenOptions::new().clock(clock);
    exfat::Reader::open_with(Cursor::new(image), &options).expect("an exFAT volume opens")
}

/// What a read says of an entry's times: each instant, and what is in doubt.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Held {
    access: Timestamp,
    modify: Timestamp,
    create: Option<Timestamp>,
    doubts: Vec<(Property, ClockDoubt)>,
}

/// What a read says of every entry's, by path without its slash.
fn held<T: FsTree>(mut tree: T) -> BTreeMap<String, Held> {
    let mut out = BTreeMap::new();
    tree.walk_tree::<TreeError, _>(|tree, entry| {
        let attrs = tree.stat(&entry.node, &Synthesis::default())?;
        let path = String::from_utf8(entry.path).expect("text");
        let doubts = attrs.doubtful_times.iter();
        out.insert(
            path.trim_start_matches('/').to_string(),
            Held {
                access: attrs.meta.atime,
                modify: attrs.meta.mtime,
                create: attrs.meta.btime,
                doubts: doubts.map(|time| (time.property, time.doubt)).collect(),
            },
        );
        Ok(())
    })
    .expect("the tree walks");
    out
}

/// The zone of a clock, what it showed, the instant that was in UTC, the instant the midnight
/// before it was, and what is in doubt.
type Case = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<ClockDoubt>,
);

const CASES: [Case; 9] = [
    // Winter and summer.
    (
        PARIS,
        "2024-01-15 12:00:00",
        "2024-01-15 11:00:00",
        "2024-01-14 23:00:00",
        None,
    ),
    (
        PARIS,
        "2024-07-15 12:00:00",
        "2024-07-15 10:00:00",
        "2024-07-14 22:00:00",
        None,
    ),
    // The hour the clocks went over, the hour they went back over, and a time past each.
    (
        PARIS,
        "2024-03-31 02:30:00",
        "2024-03-31 01:30:00",
        "2024-03-30 23:00:00",
        Some(ClockDoubt::Impossible),
    ),
    (
        PARIS,
        "2024-03-31 03:00:00",
        "2024-03-31 01:00:00",
        "2024-03-30 23:00:00",
        None,
    ),
    (
        PARIS,
        "2024-10-27 02:30:00",
        "2024-10-27 00:30:00",
        "2024-10-26 22:00:00",
        Some(ClockDoubt::Ambiguous),
    ),
    (
        PARIS,
        "2024-10-27 03:00:00",
        "2024-10-27 02:00:00",
        "2024-10-26 22:00:00",
        None,
    ),
    // West of UTC, and a half hour east.
    (
        "-05:00",
        "2024-02-29 20:00:00",
        "2024-03-01 01:00:00",
        "2024-02-29 05:00:00",
        None,
    ),
    (
        "+05:30",
        "2024-03-01 00:00:00",
        "2024-02-29 18:30:00",
        "2024-02-29 18:30:00",
        None,
    ),
    // The first day the date has, which was 1979 in UTC.
    (
        "+01:00",
        "1980-01-01 00:30:00",
        "1979-12-31 23:30:00",
        "1979-12-31 23:00:00",
        None,
    ),
];

#[test]
fn a_fat_time_is_the_instant_the_clock_showed_it_at() {
    for (zone, shown, utc, midnight, doubt) in CASES {
        let image = fat_of(files(&[shown]));
        let read = |clock| held(open_fat(&image, clock))["0"].clone();
        let mut want = Held {
            // A date alone, so the midnight it begins with, of which nothing is in doubt.
            access: at(midnight),
            modify: at(utc),
            create: Some(at(utc)),
            doubts: [Property::ModificationTime, Property::BirthTime]
                .into_iter()
                .filter_map(|property| Some((property, doubt?)))
                .collect(),
        };
        assert_eq!(read(clock(zone)), want, "{zone}: {shown}");
        // The clock ninety seconds ahead, and then behind.
        for ahead in [90, -90] {
            let right = |t: Timestamp| Timestamp::from_secs(t.secs - ahead);
            want.access = right(at(midnight));
            want.modify = right(at(utc));
            want.create = Some(right(at(utc)));
            let clock = clock(zone).ahead(ahead);
            assert_eq!(read(clock), want, "{zone}: {shown}, {ahead} ahead");
        }
    }
}

#[test]
fn an_exfat_time_with_no_zone_is_by_the_clock_and_one_with_a_zone_keeps_it() {
    for (zone, shown, utc, _, doubt) in CASES {
        let image = exfat_of(files(&[shown]));
        let all = |time| Held {
            access: time,
            modify: time,
            create: Some(time),
            doubts: Vec::new(),
        };
        let named = [
            Property::AccessTime,
            Property::ModificationTime,
            Property::BirthTime,
        ];
        let doubts = named.into_iter().filter_map(|p| Some((p, doubt?)));
        let doubts: Vec<_> = doubts.collect();
        let clock = clock(zone);
        // An offset with its valid bit clear is no zone, whatever else the byte holds.
        for byte in [0, 0x14] {
            let bare = with_zone_byte(image.clone(), byte);
            let read = |clock| held(open_exfat(&bare, clock))["0"].clone();
            let want = Held {
                doubts: doubts.clone(),
                ..all(at(utc))
            };
            assert_eq!(read(clock), want, "{zone}: {shown}");
            let early = Timestamp::from_secs(at(utc).secs - 90);
            let want = Held {
                doubts: doubts.clone(),
                ..all(early)
            };
            assert_eq!(read(clock.ahead(90)), want, "{zone}: {shown}");
        }
        // UTC recorded, and five hours east of it. The error is the clock's own, so it applies.
        for (byte, minutes) in [(0x80, 0), (0x80 | 20, 300)] {
            let recorded = with_zone_byte(image.clone(), byte);
            let read = |clock| held(open_exfat(&recorded, clock))["0"].clone();
            let instant = at(shown).secs - minutes * 60;
            assert_eq!(read(clock), all(Timestamp::from_secs(instant)), "{shown}");
            let early = Timestamp::from_secs(instant - 90);
            assert_eq!(read(clock.ahead(90)), all(early), "{shown}");
        }
    }
}

#[test]
fn a_reader_told_of_no_clock_reads_each_time_as_utc() {
    let shown = CASES.map(|(_, shown, ..)| shown);
    let (fat, exfat) = (fat_of(files(&shown)), exfat_of(files(&shown)));
    let bare = with_zone_byte(exfat.clone(), 0);
    let utc = [WriterClock::new(), clock("+00:00"), clock("UTC0")];
    for clock in utc {
        for read in [
            held(open_fat(&fat, clock)),
            held(open_exfat(&exfat, clock)),
            held(open_exfat(&bare, clock)),
        ] {
            for (n, shown) in shown.iter().enumerate() {
                let entry = &read[&n.to_string()];
                assert_eq!(entry.modify, at(shown));
                assert_eq!(entry.create, Some(at(shown)));
                assert_eq!(entry.doubts, []);
            }
        }
    }
    let plain = fat::Reader::open(Cursor::new(&fat[..])).expect("opens");
    assert_eq!(held(plain), held(open_fat(&fat, WriterClock::new())));
    let plain = exfat::Reader::open(Cursor::new(&bare[..])).expect("opens");
    assert_eq!(held(plain), held(open_exfat(&bare, WriterClock::new())));
}

#[test]
fn a_fat_field_no_clock_wrote_is_left_as_it_is() {
    // The creation and access fields are the format's to leave empty.
    let mut image = fat_of(files(&["2024-07-15 12:00:00"]));
    let entry = short_entry(&image, b"0          ");
    image[entry + 13..entry + 20].fill(0);
    let clock = clock(PARIS).ahead(90);
    let read = &held(open_fat(&image, clock))["0"];
    let modify = Timestamp::from_secs(at("2024-07-15 10:00:00").secs - 90);
    assert_eq!(read.modify, modify);
    assert_eq!(read.create, None);
    // And the write field, which the format asks for and a volume may still hold empty.
    image[entry + 22..entry + 26].fill(0);
    let with = &held(open_fat(&image, clock))["0"];
    let without = &held(open_fat(&image, WriterClock::new()))["0"];
    assert_eq!(with, without);
}

#[test]
fn an_exfat_field_no_clock_wrote_is_moved_by_its_zone_alone() {
    let image = with_zone_byte(exfat_of(files(&["2024-07-15 12:00:00"])), 0x80 | 20);
    let start = (0..image.len() - 32)
        .step_by(32)
        .find(|&at| image[at] == 0x85 && image[at + 32] == 0xc0)
        .expect("a file");
    let mut image = image;
    // The three stamps, and the hundredths of two of them.
    image[start + 8..start + 22].fill(0);
    let image = with_zone_byte(image, 0x80 | 20);
    let with = held(open_exfat(&image, clock(PARIS).ahead(90)));
    assert_eq!(with, held(open_exfat(&image, WriterClock::new())));
}

#[test]
fn a_fraction_of_a_second_is_kept_through_the_correction() {
    // An odd second and twenty-three hundredths, which a creation field of either format holds.
    let shown = Timestamp {
        secs: at("2024-07-15 12:00:01").secs,
        nanos: 230_000_000,
    };
    let tree = || file(TreeBuilder::new(), "/0", shown);
    let want = |utc: &str| Timestamp {
        secs: at(utc).secs - 90,
        ..shown
    };
    let clock = clock(PARIS).ahead(90);
    let read = held(open_fat(&fat_of(tree()), clock))["0"].clone();
    assert_eq!(read.create, Some(want("2024-07-15 10:00:01")));
    let image = exfat_of(tree());
    let read = held(open_exfat(&image, clock))["0"].clone();
    assert_eq!(read.create, Some(want("2024-07-15 12:00:01")));
    assert_eq!(read.modify, want("2024-07-15 12:00:01"));
    let image = with_zone_byte(image, 0);
    let read = held(open_exfat(&image, clock))["0"].clone();
    assert_eq!(read.create, Some(want("2024-07-15 10:00:01")));
}

/// Where the one short entry named `name` is in `image`.
fn short_entry(image: &[u8], name: &[u8; 11]) -> usize {
    let mut found = (0..image.len())
        .step_by(32)
        .filter(|&at| image[at..].starts_with(name));
    let entry = found.next().expect("the entry");
    assert_eq!(found.next(), None, "one entry has the name");
    entry
}

#[test]
fn a_deleted_files_times_are_by_the_clock_too() {
    let shown = ["2024-07-15 12:00:00", "2024-10-27 02:30:00"];
    let utc = [at("2024-07-15 10:00:00"), at("2024-10-27 00:30:00")];
    let doubts = [None, Some(ClockDoubt::Ambiguous)];
    let clock = clock(PARIS);

    let mut image = fat_of(files(&shown));
    for name in [b"0          ", b"1          "] {
        let entry = short_entry(&image, name);
        image[entry] = 0xe5;
    }
    let mut reader = open_fat(&image, clock);
    let root = reader.root();
    let deleted = reader.deleted(&root).expect("a list");
    let times: Vec<_> = deleted
        .iter()
        .map(|entry| entry.node.times.expect("times"))
        .map(|times| (times.modify, times.modify_doubt, times.create_doubt))
        .collect();
    let want: Vec<_> = (0..2).map(|n| (utc[n], doubts[n], doubts[n])).collect();
    assert_eq!(times, want);

    let mut image = with_zone_byte(exfat_of(files(&shown)), 0);
    for at in (0..image.len() - 32).step_by(32) {
        if image[at] == 0x85 && image[at + 32] == 0xc0 {
            for slot in 0..=usize::from(image[at + 1]) {
                image[at + 32 * slot] &= 0x7f;
            }
        }
    }
    let mut reader = open_exfat(&image, clock);
    let root = reader.root();
    let deleted = reader.deleted(&root).expect("a list");
    let times: Vec<_> = deleted
        .iter()
        .map(|entry| entry.node.times.expect("times"))
        .map(|times| (times.modify, times.modify_doubt, times.access_doubt))
        .collect();
    assert_eq!(times, want);
}

/// The entries `report` names, and which of their times.
fn named(report: &FidelityReport) -> Vec<(String, Vec<(Property, ClockDoubt)>)> {
    let entries = report.doubtful_times().iter();
    entries
        .map(|entry| {
            let path = String::from_utf8(entry.path.clone()).expect("text");
            let times = entry.times.iter().map(|time| (time.property, time.doubt));
            (path, times.collect())
        })
        .collect()
}

/// Every output of a tree read by the clock, against the instants and the doubts it has.
fn every_output_agrees<T: FsTree>(
    mut open: impl FnMut() -> T,
    doubted: &[Property],
    source: impl FnOnce(T) -> ImageSource,
) {
    let utc = ["2024-07-15 10:00:00", "2024-10-27 00:30:00"].map(at);
    let doubts: Vec<_> = doubted
        .iter()
        .map(|&property| (property, ClockDoubt::Ambiguous))
        .collect();
    let named_one = vec![("/1".to_string(), doubts)];

    let mut archive = Vec::new();
    let sink = ArchiveSink::new(&mut archive);
    let report = sink.write_tree(&mut open()).expect("an archive");
    assert_eq!(named(&report), named_one);
    assert!(!report.has_more_doubtful_times());
    let mut members = BTreeMap::new();
    for member in tar::Archive::new(&archive[..]).entries().expect("reads") {
        let mut member = member.expect("a member");
        let path = member.path().expect("a path").display().to_string();
        let mtime = member.header().mtime().expect("a time");
        let mut bytes = Vec::new();
        member.read_to_end(&mut bytes).expect("bytes");
        members.insert(path.trim_start_matches("./").to_string(), mtime);
    }

    let mut manifest = Manifest::new(Vec::new());
    let report = manifest
        .tree(&mut open(), &Synthesis::default())
        .expect("a manifest");
    assert_eq!(named(&report), named_one);
    let text = String::from_utf8(manifest.finish().expect("bytes")).expect("text");
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("\"path\":")).collect();
    let line = |path: &str| {
        let key = format!("\"path\":\"{path}\"");
        let mut found = lines.iter().filter(|line| line.contains(&key));
        *found.next().expect(path)
    };
    assert!(!line("/0").contains("doubtful_times"));
    let words: Vec<_> = doubted
        .iter()
        .map(|property| format!("\"{}\":\"ambiguous\"", property.key()))
        .collect();
    let object = format!("\"doubtful_times\":{{{}}}", words.join(","));
    assert!(line("/1").contains(&object), "{}", line("/1"));

    let source = source(open());
    assert_eq!(named(source.fidelity()), named_one);
    for (n, utc) in utc.iter().enumerate() {
        assert_eq!(members[&n.to_string()], utc.secs as u64);
        let path = format!("/{n}").into_bytes();
        let entry = source.entries().iter().find(|e| e.path == path);
        assert_eq!(entry.expect("an entry").meta.mtime, *utc);
        assert!(line(&format!("/{n}")).contains(&utc.secs.to_string()));
    }

    #[cfg(all(feature = "dir", target_os = "linux"))]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().expect("a directory");
        let sink = ferrosys::DirectorySink::new(dir.path()).expect("an empty directory");
        let report = sink.skip_privileged().write_tree(&mut open());
        assert_eq!(named(&report.expect("a tree").fidelity), named_one);
        for (n, utc) in utc.iter().enumerate() {
            let meta = std::fs::metadata(dir.path().join(n.to_string())).expect("a file");
            assert_eq!(meta.mtime(), utc.secs);
        }
    }
}

#[test]
fn every_output_holds_the_instant_and_names_the_time_in_doubt() {
    let shown = ["2024-07-15 12:00:00", "2024-10-27 02:30:00"];
    let written = [Property::ModificationTime, Property::BirthTime];
    let image = fat_of(files(&shown));
    let read = |tree| ImageSource::read(tree, &Synthesis::default()).expect("a source");
    let open = || {
        let options = fat::OpenOptions::new().clock(clock(PARIS));
        fat::Reader::open_with(Cursor::new(image.clone()), &options).expect("opens")
    };
    every_output_agrees(open, &written, read);

    let image = with_zone_byte(exfat_of(files(&shown)), 0);
    let read = |tree| ImageSource::read(tree, &Synthesis::default()).expect("a source");
    let open = || {
        let options = exfat::OpenOptions::new().clock(clock(PARIS));
        exfat::Reader::open_with(Cursor::new(image.clone()), &options).expect("opens")
    };
    let all = [Property::AccessTime, written[0], written[1]];
    every_output_agrees(open, &all, read);
}

#[test]
fn a_report_names_so_many_entries_and_says_there_are_more() {
    let most = FidelityReport::MAX_DOUBTFUL_TIMES;
    for (count, more) in [(most, false), (most + 1, true)] {
        let shown = at("2024-10-27 02:30:00");
        let tree = (0..count).fold(TreeBuilder::new(), |tree, n| {
            file(tree, &format!("/{n}"), shown)
        });
        let image = with_zone_byte(exfat_of(tree), 0);
        let mut reader = open_exfat(&image, clock(PARIS));
        let sink = ArchiveSink::new(std::io::sink());
        let report = sink.write_tree(&mut reader).expect("an archive");
        assert_eq!(report.doubtful_times().len(), most);
        assert_eq!(report.has_more_doubtful_times(), more, "{count}");
    }
}

#[test]
fn a_zone_is_utc_where_none_is_named() {
    assert_eq!(WriterClock::default(), WriterClock::new());
    assert_eq!(WriterClock::new().zone, ClockZone::UTC);
    assert_eq!(ClockZone::default(), ClockZone::UTC);
    assert_eq!("+00:00".parse(), Ok(ClockZone::UTC));
}
