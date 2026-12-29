//! Which copy of the file allocation table an entry is read from, where the caller's list of bad
//! ranges takes in the live one's.
//!
//! A volume that mirrors its table holds each entry twice, and a driver writes both. So an entry in
//! listed bytes of the live table is read from the second one, where that holds it outside the
//! list. One that both have in the list is read from the live table, and is in doubt.
//!
//! An entry is taken from one copy whole. A FAT12 entry is in two bytes that may be in two sectors,
//! and half of it from each copy would be a value neither holds.
//!
//! Which copy holds an entry outside the list is a question about the list and the layout alone, so
//! it is answered once, at open.

use std::io::{Read, Seek};

use crate::bad_ranges::BadRange;
use crate::fat::{FatType, table};
use crate::io::read_exact_at;

use super::{ReadError, Reader};

/// Clusters, from the first to the last of them.
type Span = (u32, u32);

/// The copy beside the live one on a volume that mirrors its table, whose live one is the first. A
/// volume has two at most.
const SECOND: u32 = 1;

/// The clusters whose entries in the live table are in listed bytes. Each list is in the clusters'
/// order, joined, and has none of the other's.
#[derive(Default)]
pub(super) struct ListedEntries {
    /// Those the second copy holds outside the list, and which are read there.
    second: Vec<Span>,
    /// The rest, which are read from the live table all the same.
    doubted: Vec<Span>,
}

/// Those of `spans`, which are in order and apart, that take in any cluster from `first` to
/// `last`, each cut to them.
fn over(spans: &[Span], first: u32, last: u32) -> impl Iterator<Item = Span> + '_ {
    let from = spans.partition_point(|span| span.1 < first);
    spans[from..]
        .iter()
        .take_while(move |span| span.0 <= last)
        .map(move |span| (span.0.max(first), span.1.min(last)))
}

/// `spans` apart from `others`, and those of them in `others`. Each is in order and joined, and so
/// is each of the two returned.
fn split(spans: &[Span], others: &[Span]) -> (Vec<Span>, Vec<Span>) {
    let (mut apart, mut within) = (Vec::new(), Vec::new());
    let mut others = others.iter().copied().peekable();
    for &(first, last) in spans {
        let mut at = first;
        while at <= last {
            // One that ends before here is before every span still to come.
            while others.next_if(|other| other.1 < at).is_some() {}
            let (part, end) = match others.peek() {
                Some(other) if other.0 <= at => (&mut within, other.1.min(last)),
                Some(other) if other.0 <= last => (&mut apart, other.0 - 1),
                _ => (&mut apart, last),
            };
            part.push((at, end));
            at = end + 1;
        }
    }
    (apart, within)
}

impl<R: Read + Seek> Reader<R> {
    /// Settle where each entry that is in listed bytes of the live table is read, and hold the
    /// second copy to agreeing with the live one where a chain is followed through it.
    ///
    /// A copy that says otherwise of an entry neither has in the list is one that a driver did not
    /// keep, so what it says of the listed ones may be old. Nothing else would show that: it is read
    /// because it is outside the list, and the entry it stands in for is not one to compare it with.
    ///
    /// # Errors
    ///
    /// [`ReadError::TableMismatch`] for such a copy, under a policy that refuses it, and
    /// [`ReadError::Io`] where the source fails.
    pub(super) fn place_listed_entries(&mut self) -> Result<(), ReadError> {
        if self.listed.is_empty() {
            return Ok(());
        }
        let live = self.active_fat();
        let listed = self.listed_in_copy(live);
        // A copy the source ends inside is no copy to read from.
        let second = self.layout.fat_start_sector(SECOND);
        let whole =
            second.is_some_and(|start| start + self.layout.fat_sectors <= self.held_sectors);
        if !whole || self.mirroring_disabled() {
            self.listed_entries.doubted = listed;
            return Ok(());
        }
        let in_second = self.listed_in_copy(SECOND);
        let (second, doubted) = split(&listed, &in_second);
        // Entries 0 and 1 are no cluster's.
        let followed = second.last().is_some_and(|span| span.1 >= 2);
        self.listed_entries = ListedEntries { second, doubted };
        let batch = table_batch_entries(self.layout.bytes_per_sector);
        if followed && let Some(err) = self.second_differs(live, [&listed, &in_second], batch)? {
            let mut anomaly = err.anomaly();
            anomaly.detail = format!(
                "{err}, and table {SECOND} is read where bad ranges take in table {live}, so what \
                 is read by it may be out of date"
            );
            let unit = self.layout.bytes_per_sector;
            self.passed.hold(self.policy, err, &anomaly, unit)?;
        }
        Ok(())
    }

    /// The clusters whose entries copy `copy` of the table has in listed bytes, entries 0 and 1
    /// among them.
    fn listed_in_copy(&self, copy: u32) -> Vec<Span> {
        let highest = self.layout.clusters + 1;
        let Some((at, len)) = self.entries_place(copy, 0, highest + 1) else {
            return Vec::new();
        };
        let entry = |byte| table::entries_at(self.layout.fat_type, byte);
        let mut spans: Vec<Span> = self
            .listed
            .within(at, len)
            .map(|range| {
                let from = self.listed.in_file(&range, at, 0).offset;
                let last = entry(from + range.length - 1).1;
                (entry(from).0, last.min(highest))
            })
            .collect();
        // The ranges of each word are in order, and the words are not.
        spans.sort_unstable();
        let mut joined: Vec<Span> = Vec::with_capacity(spans.len());
        for span in spans {
            match joined.last_mut() {
                Some(before) if span.0 <= before.1 + 1 => before.1 = before.1.max(span.1),
                _ => joined.push(span),
            }
        }
        joined
    }

    /// The first cluster that the second copy of the table says something else of than the live one
    /// does, as the error that names it. `listed` are the clusters whose entries each of the two has
    /// in listed bytes, and none of those is read: a source may fail there. The two are read `batch`
    /// entries at a time.
    fn second_differs(
        &mut self,
        live: u32,
        listed: [&[Span]; 2],
        batch: u32,
    ) -> Result<Option<ReadError>, ReadError> {
        let fat_type = self.layout.fat_type;
        // Entries 0 and 1 are no cluster's.
        let all = [(2, self.layout.clusters + 1)];
        let (here, _) = split(&all, listed[0]);
        let (both, _) = split(&here, listed[1]);
        for (start, last) in both {
            let mut first = start;
            while first <= last {
                let count = batch.min(last - first + 1);
                let ours = self.entries_bytes(live, first, count)?;
                let theirs = self.entries_bytes(SECOND, first, count)?;
                let clusters = first..first + count;
                first += count;
                if ours == theirs {
                    continue;
                }
                for cluster in clusters.clone() {
                    let of = |bytes: &[u8]| entry_among(fat_type, bytes, clusters.start, cluster);
                    if let (Some(held), Some(other)) = (of(&ours), of(&theirs))
                        && held != other
                    {
                        return Ok(Some(ReadError::TableMismatch {
                            copy: SECOND,
                            cluster,
                            first: held,
                            other,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// The bytes the entries for the `count` clusters from `first` are read from, in one read, for
    /// [`entry_among`] to take each from, or `None` where they are to be read one at a time.
    ///
    /// One at a time is how a failure is placed at the entry that meets it, which a read of many
    /// cannot say. So it is for a part of the table the source does not give whole, and for one
    /// whose entries are not all read from the same copy.
    pub(super) fn entries_together(&mut self, first: u32, count: u32) -> Option<Vec<u8>> {
        let last = first.checked_add(count.checked_sub(1)?)?;
        let one_copy = self.listed.is_empty()
            || over(&self.listed_entries.second, first, last)
                .next()
                .is_none();
        if !one_copy || last >= self.layout.max_table_entries() {
            return None;
        }
        self.entries_bytes(self.active_fat(), first, count).ok()
    }

    /// The bytes copy `copy` of the table has the entries for the `count` clusters from `first` in,
    /// and no others.
    fn entries_bytes(&mut self, copy: u32, first: u32, count: u32) -> Result<Vec<u8>, ReadError> {
        let place = self.entries_place(copy, first, count);
        let (at, len) = place.ok_or(ReadError::ClusterOutOfRange { cluster: first })?;
        let unit = u64::from(self.layout.bytes_per_sector);
        // The last of the sectors they are in, which the source has to hold.
        let last = u32::try_from((at + len - 1) / unit).unwrap_or(u32::MAX);
        if last >= self.held_sectors {
            return Err(self.source_ends(last));
        }
        let at = self.base.checked_add(at);
        let at = at.ok_or(ReadError::ClusterOutOfRange { cluster: first })?;
        Ok(read_exact_at(&mut self.src, at, len as usize)?)
    }

    /// The copies of the table in the order their first entries are to be read in, those that have
    /// it outside the listed ranges before those that do not, each with whether it does.
    pub(super) fn first_entries(&self) -> Vec<(u32, bool)> {
        let mut copies: Vec<(u32, bool)> = (0..self.layout.fats)
            .map(|copy| (copy, !self.entry_is_listed(copy, 0)))
            .collect();
        copies.sort_by_key(|&(_, sound)| !sound);
        copies
    }

    /// Whether copy `copy` of the table has the entry for `cluster` in listed bytes.
    fn entry_is_listed(&self, copy: u32, cluster: u32) -> bool {
        self.entries_place(copy, cluster, 1)
            .is_some_and(|(at, len)| self.listed.within(at, len).next().is_some())
    }

    /// The copy of the table the entry for `cluster` is read from: the live one, or the second where
    /// that holds outside the list what the live one has in it. What the live one has is then kept
    /// as bytes another copy was read in place of.
    pub(super) fn copy_for(&mut self, cluster: u32) -> u32 {
        let live = self.active_fat();
        // A read that asks nothing of the list reads the live table.
        if self.listed.is_empty() {
            return live;
        }
        let mut second = over(&self.listed_entries.second, cluster, cluster);
        if second.next().is_none() {
            return live;
        }
        if let Some((at, len)) = self.entries_place(live, cluster, 1) {
            for range in self.listed.within(at, len) {
                self.passed.spare(&range);
            }
        }
        SECOND
    }

    /// The listed bytes that the entries for the `count` clusters from `first` are read from, which
    /// are the live table's where neither copy holds the entry outside the list.
    pub(super) fn listed_links(
        &self,
        first: u32,
        count: u32,
    ) -> impl Iterator<Item = BadRange> + '_ {
        let last = first.saturating_add(count.saturating_sub(1));
        let live = self.active_fat();
        over(&self.listed_entries.doubted, first, last)
            .filter_map(move |(first, last)| self.entries_place(live, first, last - first + 1))
            .flat_map(|(at, len)| self.listed.within(at, len))
    }

    /// Where copy `copy` of the table has the entries for the `count` clusters from `first`: how
    /// far into the volume, and how many bytes.
    fn entries_place(&self, copy: u32, first: u32, count: u32) -> Option<(u64, u64)> {
        let fat_type = self.layout.fat_type;
        let last = first.checked_add(count.checked_sub(1)?)?;
        let start = self.layout.fat_start_sector(copy)?;
        let start = u64::from(start) * u64::from(self.layout.bytes_per_sector);
        let (lo, hi) = (
            table::entry_offset(fat_type, first),
            table::entry_offset(fat_type, last) + table::entry_span(fat_type),
        );
        Some((start + lo, hi - lo))
    }
}

/// The entry for `cluster` in `bytes`, which are the entries from the one for `first` on.
pub(super) fn entry_among(
    fat_type: FatType,
    bytes: &[u8],
    first: u32,
    cluster: u32,
) -> Option<u32> {
    let from = table::entry_offset(fat_type, cluster) - table::entry_offset(fat_type, first);
    table::read_entry_at(fat_type, bytes.get(from as usize..)?, cluster)
}

/// How many entries of the table are read at a time where many are, on a volume of
/// `bytes_per_sector` bytes a sector: those of [`table_batch_sectors`], at the widest entry.
pub(super) fn table_batch_entries(bytes_per_sector: u32) -> u32 {
    table_batch_sectors(bytes_per_sector) * bytes_per_sector / 4
}

/// How many sectors of `bytes_per_sector` a comparison of two copies of the table reads of each at
/// a time: a mebibyte, which bounds the memory whatever the table's size. The copies of a maximal
/// FAT32 table are a gibibyte each, and a seek and an allocation a sector would make one comparison
/// millions of round trips.
pub(super) fn table_batch_sectors(bytes_per_sector: u32) -> u32 {
    ((1 << 20) / bytes_per_sector.max(1)).max(1)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::BadRanges;
    use crate::fat::{
        ClusterSize, FatType, FatTypeRequest, FormatOptions, OpenOptions, PlanRequest, format,
    };
    use crate::{Metadata, Timestamp, TreeBuilder};

    /// The runs of `held`, in order and joined.
    fn spans(held: impl Fn(u32) -> bool) -> Vec<Span> {
        let mut out: Vec<Span> = Vec::new();
        for n in (0..8).filter(|n| held(*n)) {
            match out.last_mut() {
                Some(last) if last.1 + 1 == n => last.1 = n,
                _ => out.push((n, n)),
            }
        }
        out
    }

    #[test]
    fn a_listed_entry_is_read_from_the_second_copy_where_the_list_leaves_it_there() {
        // Every set of eight clusters listed in the live table, against sets listed in the other.
        for live in 0..256u32 {
            for other in (0..256u32).step_by(3) {
                let has = |set: u32| move |n: u32| set & 1 << n != 0;
                let (second, doubted) = split(&spans(has(live)), &spans(has(other)));
                assert_eq!(second, spans(has(live & !other)), "{live:#b} {other:#b}");
                assert_eq!(doubted, spans(has(live & other)), "{live:#b} {other:#b}");
                for (first, last) in [(0, 7), (2, 5), (3, 3)] {
                    let within = |n: u32| (first..=last).contains(&n) && has(live)(n);
                    let found: Vec<Span> = over(&spans(has(live)), first, last).collect();
                    assert_eq!(found, spans(within), "{live:#b}: {first} to {last}");
                }
            }
        }
    }

    /// A FAT16 volume of `fats` tables, and where the entry for cluster 3 is in each.
    fn volume(fats: u32) -> (Vec<u8>, Vec<u64>) {
        let time = Timestamp::from_secs(1_700_000_000);
        let tree = TreeBuilder::new().file("/A", vec![7; 20_000], Metadata::new(0o644, time));
        let plan = PlanRequest::new(8 << 20)
            .fats(fats)
            .cluster_size(ClusterSize::Sectors(1))
            .fat_type(FatTypeRequest::Exactly(FatType::Fat16));
        let options = FormatOptions::new(1, time).plan(plan);
        let image = format(tree, 8 << 20, options).expect("format").into_bytes();
        let reader = Reader::open(Cursor::new(&image[..])).expect("open");
        let copies = (0..fats).map(|copy| reader.entries_place(copy, 3, 1).expect("a place").0);
        let places = copies.collect();
        (image, places)
    }

    fn read<'a>(image: &'a [u8], bad: &[u64]) -> Reader<Cursor<&'a [u8]>> {
        let list: String = bad.iter().map(|at| format!("{at} 1 failed\n")).collect();
        let options = OpenOptions::new()
            .policy(crate::ReadPolicy::Lenient)
            .bad_ranges(BadRanges::parse(list.as_bytes()).expect("a list"));
        Reader::open_with(Cursor::new(image), &options).expect("open")
    }

    #[test]
    fn a_difference_is_found_in_whichever_batch_of_the_table_it_is() {
        let (image, places) = volume(2);
        let highest = read(&image, &[]).layout().clusters + 1;
        for cluster in [2, 255, 256, 257, 1000, highest] {
            let mut image = image.clone();
            image[places[1] as usize + (cluster as usize) * 2 - 6] ^= 1;
            for batch in [1, 3, 256, 1 << 18] {
                let found = read(&image, &[])
                    .second_differs(0, [&[], &[]], batch)
                    .expect("it reads");
                let Some(ReadError::TableMismatch { cluster: at, .. }) = found else {
                    panic!("{cluster}, {batch} entries at a time: {found:?}")
                };
                assert_eq!(at, cluster, "{batch} entries at a time");
            }
        }
        let found = read(&image, &[]).second_differs(0, [&[], &[]], 1);
        assert_eq!(found, Ok(None));
    }

    #[test]
    fn a_volume_of_one_table_has_no_other_to_read() {
        let (image, places) = volume(1);
        let mut reader = read(&image, &places);
        assert_eq!(reader.copy_for(3), 0);
        assert_eq!(reader.listed_links(3, 1).count(), 1);
    }

    #[test]
    fn a_table_the_source_ends_inside_is_not_read_in_place_of_the_first() {
        let (image, places) = volume(2);
        let end = {
            let layout = *read(&image, &[]).layout();
            let end = layout.fat_start_sector(1).expect("a table") + layout.fat_sectors;
            (end * layout.bytes_per_sector) as usize
        };
        for (held, copy) in [(end, 1), (end - 1, 0)] {
            let mut reader = read(&image[..held], &places[..1]);
            assert_eq!(reader.copy_for(3), copy);
            assert!(reader.table_entry(3).is_ok(), "the entry reads");
        }
    }
}
