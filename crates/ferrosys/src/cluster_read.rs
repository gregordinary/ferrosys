//! Reading what a volume keeps in clusters, for the two families that keep files and directories
//! so.
//!
//! In FAT and exFAT a file is a list of clusters, given by a chain through the allocation table
//! or by a run its entry declares, and so is a directory. What a read of either does is one thing
//! in both: which sectors it asks the source for, what it makes of a chain that ends early or a
//! source that does, and which of the bytes it gives rest on ones the caller listed as bad. That
//! is [`ClusterReader`], which each family's reader is given by saying where its clusters and its
//! table are and what it calls each fault.
//!
//! What an entry of a directory means, and what a file's length and storage are, is the family's.

use std::ops::{ControlFlow, Range};

use crate::bad_ranges::{BadRange, BadRangeRead, Listed};
use crate::cluster_set::{ChainPlace, Sought};
use crate::finding::PassedDeviations;
use crate::policy::ReadPolicy;
use crate::tree::BODY_WINDOW;
use crate::walk::{Rests, Step};

/// The bytes of one slot of a directory, in both formats.
const SLOT: usize = 32;

/// Which clusters a file's bytes are in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Clusters {
    /// None: an empty file, or one whose entry names no cluster.
    None,
    /// The ones from this one on, in order. How many is what the file's length takes.
    Run(u32),
    /// The chain through the allocation table that begins at this one.
    Chain(u32),
}

impl Clusters {
    /// The first cluster, or zero where there is none, which is what an entry then records.
    fn first(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Run(first) | Self::Chain(first) => first,
        }
    }
}

/// A file's bytes, as a read of them sees it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stream {
    /// Where they are.
    pub(crate) clusters: Clusters,
    /// How many the file has.
    pub(crate) len: u64,
    /// How many of them were written. The rest read as zeros and are asked of no cluster: what
    /// is on the medium there is not the file's.
    pub(crate) written: u64,
}

/// The numbers of a volume that a read of its clusters goes by.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shape {
    pub(crate) bytes_per_sector: u32,
    pub(crate) sectors_per_cluster: u32,
    /// How many clusters the volume has.
    pub(crate) clusters: u32,
    /// The whole sectors the source holds from where the volume begins.
    pub(crate) held_sectors: u64,
}

impl Shape {
    fn bytes_per_cluster(self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }
}

/// What a family calls the faults a read of clusters meets.
pub(crate) trait ClusterFault: Clone + From<std::io::Error> + From<BadRangeRead> {
    /// Whether the source failed, which no policy goes past.
    fn is_io(&self) -> bool;
    /// The sector the source ends before, where that is the fault.
    fn source_end(&self) -> Option<u64>;
    /// Whether `policy` refuses it.
    fn is_fatal_under(&self, policy: ReadPolicy) -> bool;
    /// A cluster number the volume has no cluster for.
    fn outside(cluster: u32) -> Self;
    /// The chain beginning at `start` returning to a cluster it held, in a volume of `clusters`.
    fn repeats(start: u32, clusters: u32) -> Self;
    /// The clusters from `start` ending with a file of `len` bytes still to come from byte `at`
    /// on, `held` bytes into it or before.
    fn ends_short(start: u32, len: u64, at: u64, held: u64) -> Self;
    /// A file of `size` bytes, past the caller's `limit`.
    fn too_large(size: u64, limit: u64) -> Self;
}

/// How many bytes of an allocation table are read at once, where the source gives that many.
const TABLE_WINDOW: u64 = 8 << 10;

/// The part of an allocation table read last.
///
/// Following a chain reads one entry at a time, and the entries of a chain are usually near each
/// other, so a window makes a read of a large file one read of the source for each few thousand
/// clusters. The image does not change under a reader, so what is held stays what is there.
#[derive(Default)]
pub(crate) struct TableWindow {
    /// The sector it begins at, counted from the volume's start.
    first: u64,
    /// Its bytes, which are whole sectors.
    bytes: Vec<u8>,
    /// Whether the sectors around the one asked for are read with it, which they are for a file's
    /// contents alone. A failure to read one that nothing asks for is said to nobody, and a scan
    /// says of every read it makes whether it failed.
    takes_around: bool,
    /// Whether such a read failed, after which each sector is read by itself: a read that takes in
    /// a bad sector on the way to a sound one costs what the source spends failing.
    failed_around: bool,
}

/// What a reader keeps between one read of a file and the next.
pub(crate) struct ContentPlace<N, E> {
    /// Where the last read of a chain got to, and the way there.
    ///
    /// A read at an offset has to find the cluster holding it, and following the chain from its
    /// start every time makes reading one file quadratic in its length.
    chain: ChainPlace,
    /// The file whose contents a lenient read last went past a fault in, and the first fault
    /// that read met in it. A file is read a window at a time and each window past the fault
    /// meets it again, so each is passed as that first fault: the account holds one per file
    /// and counts every window that met it.
    ///
    /// Boxed, since a sound volume never fills it and a reader is held by value.
    faulted: Option<Box<(N, E)>>,
}

impl<N, E> Default for ContentPlace<N, E> {
    fn default() -> Self {
        Self {
            chain: ChainPlace::default(),
            faulted: None,
        }
    }
}

/// The bytes of a run of sectors as far as the source holds them, beside what the rest is refused
/// with, where there is a rest.
type Held<E> = (Vec<u8>, Option<E>);

/// One slot of a directory, as it sits on disk.
pub(crate) struct RawSlot {
    pub(crate) bytes: [u8; SLOT],
    /// Which slot of the directory it is, counting from zero.
    pub(crate) index: u32,
    /// The sector it is in, counted from the volume's start.
    pub(crate) sector: u64,
    /// How far into the volume it is, in bytes.
    pub(crate) at: u64,
    /// Whether it begins with an end mark that is in listed bytes, which ends nothing.
    pub(crate) mark_lost: bool,
}

/// How far a read of a directory has got, from one part of its storage to the next.
#[derive(Default)]
pub(crate) struct SlotPlace {
    /// The index of the next slot, which counts the whole directory.
    index: u32,
    /// Whether the end mark was met, past which nothing the directory rests on is asked about.
    pub(crate) ended: bool,
    /// Whether a link of the directory's chain was in listed bytes.
    doubted: bool,
}

/// A reader of a volume that keeps what it holds in clusters.
///
/// A family gives the methods without a body, and reads files and directories through the rest.
pub(crate) trait ClusterReader: Sized {
    /// A name in the tree, which a read of a file's contents is of.
    type Node: Copy + PartialEq;
    /// Where in the volume a finding is.
    type Location;
    /// The family's read error.
    type Error: ClusterFault;

    /// The volume's numbers.
    fn shape(&self) -> Shape;
    /// What a deviation does to a read.
    fn policy(&self) -> ReadPolicy;
    /// The bytes of the source that are not the medium's own, by the caller's list.
    fn listed(&self) -> &Listed;
    /// The deviations the reads met and went past, beside [`listed`](Self::listed).
    fn account(&mut self) -> (&mut PassedDeviations, &Listed);
    /// Where the last read of a file's contents got to.
    fn content_place(&mut self) -> &mut ContentPlace<Self::Node, Self::Error>;
    /// The part of the allocation table read last.
    fn table_window(&mut self) -> &mut TableWindow;
    /// The sector `cluster` begins at, or `None` where the volume has no such cluster.
    fn first_sector(&self, cluster: u32) -> Option<u64>;
    /// `count` sectors from `first`, refusing any the volume or the source does not have.
    fn sectors(&mut self, first: u64, count: u64) -> Result<Vec<u8>, Self::Error>;
    /// The cluster after `cluster` in its chain, or `None` where the chain ends.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, Self::Error>;
    /// The listed bytes the allocation table's entry for `cluster` is read from.
    fn listed_link(&self, cluster: u32) -> Vec<BadRange>;
    /// The listed bytes the directory entry `node` was read from is in.
    fn listed_entry(&self, node: &Self::Node) -> Vec<BadRange>;
    /// Go past `fault`, or return it where the policy refuses it.
    fn pass(&mut self, fault: Self::Error) -> Result<(), Self::Error>;
    /// The place `sector` is, as a finding names it.
    fn at_sector(sector: u64) -> Self::Location;
    /// The place `cluster` is, as a finding names it.
    fn at_cluster(cluster: u32) -> Self::Location;

    /// The deviations the reads met and went past.
    fn passed(&mut self) -> &mut PassedDeviations {
        self.account().0
    }

    // -- bytes --------------------------------------------------------------------------

    /// [`sectors`](Self::sectors), reading as many of them as the source holds: the bytes of the
    /// sectors before its end, beside what the rest is refused with.
    fn read_held(&mut self, first: u64, count: u64) -> Result<Held<Self::Error>, Self::Error> {
        let short = match self.sectors(first, count) {
            Ok(bytes) => return Ok((bytes, None)),
            Err(short) => short,
        };
        let bytes = match short.source_end() {
            None => return Err(short),
            Some(end) if end == first => Vec::new(),
            Some(end) => self.sectors(first, end - first)?,
        };
        Ok((bytes, Some(short)))
    }

    /// The bytes of the allocation table in the sectors `table` from `sector` on, `count` sectors
    /// of them at least.
    ///
    /// They are held in a [`TableWindow`], and for a file's contents are read with those around
    /// them. Where that read fails the ones asked for are read by themselves, so what fails is a
    /// read of a sector that does. With a list of bad ranges they are read by themselves from the
    /// first: the list is where the source fails.
    fn table_from(
        &mut self,
        table: Range<u64>,
        sector: u64,
        count: u64,
    ) -> Result<&[u8], Self::Error> {
        let shape = self.shape();
        let bytes_per_sector = u64::from(shape.bytes_per_sector);
        let joins = self.listed().is_empty();
        let window = self.table_window();
        let held = window.bytes.len() as u64 / bytes_per_sector;
        if sector < window.first || sector + count > window.first + held {
            let most = (TABLE_WINDOW / bytes_per_sector).max(1);
            let mut first = sector - (sector - table.start) % most;
            if sector + count > first + most {
                first = sector;
            }
            let end = (first + most).min(table.end).min(shape.held_sectors);
            let around = joins && window.takes_around && !window.failed_around;
            let around = around && end >= sector + count;
            let read = match around.then(|| self.sectors(first, end - first)) {
                Some(Ok(bytes)) => (first, bytes),
                failed => {
                    self.table_window().failed_around |= failed.is_some();
                    (sector, self.sectors(sector, count)?)
                }
            };
            let window = self.table_window();
            (window.first, window.bytes) = read;
        }
        let window = self.table_window();
        Ok(&window.bytes[((sector - window.first) * bytes_per_sector) as usize..])
    }

    // -- which cluster ------------------------------------------------------------------

    /// The cluster at `index` of `clusters`, or `None` where they end before it.
    ///
    /// A chain is followed on from where the last read of it stopped, so reading one file in
    /// order costs one pass over its chain and not one a read. The listed bytes a link is read
    /// from are kept with the place, and [`hold_links`](Self::hold_links) answers for them.
    fn cluster_of(&mut self, clusters: Clusters, index: u64) -> Result<Option<u32>, Self::Error> {
        let count = self.shape().clusters;
        match clusters {
            Clusters::None => Ok(None),
            Clusters::Run(first) => {
                // A run that leaves the volume is refused and not wrapped: the sum is computed in
                // 64 bits.
                let cluster = u64::from(first).saturating_add(index);
                match u32::try_from(cluster) {
                    Ok(cluster) if self.first_sector(cluster).is_some() => Ok(Some(cluster)),
                    _ => Err(Self::Error::outside(
                        u32::try_from(cluster).unwrap_or(u32::MAX),
                    )),
                }
            }
            Clusters::Chain(start) => {
                let mut place = std::mem::take(&mut self.content_place().chain);
                let sought = place.seek(start, index, count, |cluster, doubts| {
                    let met = self.listed_link(cluster);
                    let policy = self.policy();
                    self.passed().follow_through(policy, doubts, met);
                    self.next_cluster(cluster)
                });
                self.content_place().chain = place;
                match sought? {
                    Sought::At(cluster) => Ok(Some(cluster)),
                    Sought::Ended => Ok(None),
                    // A length long enough would follow such a chain round, so the repeat is
                    // where the read stops.
                    Sought::Repeats => Err(Self::Error::repeats(start, count)),
                    Sought::Outside => Err(Self::Error::outside(start)),
                }
            }
        }
    }

    /// How many of `clusters` from the one at `index`, which is `cluster`, one read can take: at
    /// most `most`, which lie together and which the source holds whole.
    ///
    /// Where a link past the first is at fault, the clusters before it are the answer, and the
    /// read that comes to the fault meets it.
    fn together(&mut self, clusters: Clusters, index: u64, cluster: u32, most: u64) -> u64 {
        let shape = self.shape();
        let first = self.first_sector(cluster).unwrap_or(u64::MAX);
        let held = shape.held_sectors.saturating_sub(first) / u64::from(shape.sectors_per_cluster);
        let most = most.min(held);
        let mut count = 1;
        while count < most {
            match self.cluster_of(clusters, index + count) {
                Ok(Some(next)) if u64::from(next) == u64::from(cluster) + count => count += 1,
                _ => break,
            }
        }
        count
    }

    // -- a file's contents --------------------------------------------------------------

    /// Fill `buf` from `offset` in the contents of `file`, which are `stream`, returning how many
    /// bytes were placed. A short fill means the file ends there.
    ///
    /// The sectors that hold those bytes are read, and no others: a cluster may be thirty-two
    /// mebibytes, and a sector of it the source fails at is no fault of a read that asks for none
    /// of it. Clusters that lie together are read together. Where such a read fails they are read
    /// one at a time, so what fails is the cluster that does.
    ///
    /// Clusters that end before the file does, or that cannot be followed, are a fault. A read
    /// that goes past it gives zeros for the rest of the file, none of which is reachable, and so
    /// for the sectors the source ends before.
    fn fill_stream(
        &mut self,
        file: &Self::Node,
        stream: Stream,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let (done, read) = self.fill_as_far(file, stream, offset, buf);
        read.map(|()| done)
    }

    /// [`fill_stream`](Self::fill_stream), with how many bytes it placed whether or not it failed:
    /// where it did, those in front of the cluster it failed at.
    fn fill_as_far(
        &mut self,
        file: &Self::Node,
        stream: Stream,
        offset: u64,
        buf: &mut [u8],
    ) -> (usize, Result<(), Self::Error>) {
        let mut done = 0;
        self.table_window().takes_around = true;
        let read = self.fill_clusters(file, stream, offset, buf, &mut done);
        self.table_window().takes_around = false;
        (done, read)
    }

    /// The reads of [`fill_as_far`](Self::fill_as_far), counting in `done` the bytes placed.
    fn fill_clusters(
        &mut self,
        file: &Self::Node,
        stream: Stream,
        offset: u64,
        buf: &mut [u8],
        done: &mut usize,
    ) -> Result<(), Self::Error> {
        if offset >= stream.len || buf.is_empty() {
            return Ok(());
        }
        let left = usize::try_from(stream.len - offset).unwrap_or(usize::MAX);
        let want = buf.len().min(left);
        self.hold_entry(file, offset, want)?;
        let shape = self.shape();
        let bytes_per_sector = u64::from(shape.bytes_per_sector);
        let bytes_per_cluster = shape.bytes_per_cluster();
        // What each byte rests on is asked a cluster at a time, so with a list to ask of nothing
        // is joined.
        let mut joins = self.listed().is_empty();
        while *done < want {
            let at = offset + *done as u64;
            if at >= stream.written {
                buf[*done..want].fill(0);
                *done = want;
                return Ok(());
            }
            let (index, within) = (at / bytes_per_cluster, at % bytes_per_cluster);
            let found = match self.cluster_of(stream.clusters, index) {
                Err(e) if e.is_io() => return Err(e),
                Ok(Some(cluster)) => Ok(cluster),
                Ok(None) => Err(Self::Error::ends_short(
                    stream.clusters.first(),
                    stream.len,
                    at,
                    index * bytes_per_cluster,
                )),
                Err(fault) => Err(fault),
            };
            let cluster = match found {
                Ok(cluster) => cluster,
                Err(fault) => {
                    self.hold_links(stream.clusters, at, want - *done)?;
                    self.pass_content_fault(file, fault)?;
                    buf[*done..want].fill(0);
                    *done = want;
                    return Ok(());
                }
            };
            let first = self
                .first_sector(cluster)
                .ok_or_else(|| Self::Error::outside(cluster))?;
            let left = ((want - *done) as u64).min(stream.written - at);
            let most = (within + left).div_ceil(bytes_per_cluster);
            let count = if joins && most > 1 {
                self.together(stream.clusters, index, cluster, most)
            } else {
                1
            };
            // At most what is left of the buffer.
            let take = left.min(count * bytes_per_cluster - within) as usize;
            self.hold_links(stream.clusters, at, take)?;
            let skip = (within % bytes_per_sector) as usize;
            let read = self.read_held(
                first + within / bytes_per_sector,
                ((skip + take) as u64).div_ceil(bytes_per_sector),
            );
            let (bytes, short) = match read {
                // For the rest of this read, since each further one that failed would be read
                // twice.
                Err(e) if count > 1 && e.is_io() => {
                    joins = false;
                    continue;
                }
                read => read?,
            };
            if let Some(short) = short {
                self.pass_content_fault(file, short)?;
            }
            // What the file is given of them: the bytes the source holds from `skip` on.
            let given = bytes.len().saturating_sub(skip).min(take) as u64;
            self.hold_content(first * bytes_per_sector + within, given, at)?;
            crate::io::fill_from(&mut buf[*done..*done + take], &bytes, skip);
            *done += take;
        }
        Ok(())
    }

    /// Stream the contents of `file`, which are `stream`, into `out`, returning how many bytes
    /// were written. A file longer than `limit` is refused before any is.
    ///
    /// Nothing accumulates, so a file of any size costs one window of memory: a mebibyte, or a
    /// cluster where that is longer.
    fn stream_to(
        &mut self,
        file: &Self::Node,
        stream: Stream,
        limit: u64,
        mut out: impl std::io::Write,
    ) -> Result<u64, Self::Error> {
        if stream.len > limit {
            return Err(Self::Error::too_large(stream.len, limit));
        }
        self.passed().begin_content();
        let window = self.shape().bytes_per_cluster().max(BODY_WINDOW as u64);
        let window = usize::try_from(window.min(stream.len)).unwrap_or(BODY_WINDOW);
        let mut buf = vec![0u8; window];
        let mut written = 0u64;
        while written < stream.len {
            let (placed, read) = self.fill_as_far(file, stream, written, &mut buf);
            // What was read in front of a fault is written before it is returned.
            out.write_all(&buf[..placed])?;
            read?;
            written += placed as u64;
        }
        Ok(written)
    }

    /// [`pass`](Self::pass), for a fault in the contents of `file`.
    ///
    /// Every fault is passed, so each read of a file that meets one counts in the account. A
    /// later fault in the file the last one was met in is passed as that first one met again,
    /// which the account holds once: the file's first fault stands for the rest of its read.
    fn pass_content_fault(
        &mut self,
        file: &Self::Node,
        fault: Self::Error,
    ) -> Result<(), Self::Error> {
        let policy = self.policy();
        let fault = match self.content_place().faulted.as_deref() {
            Some((last, first)) if last == file && !fault.is_fatal_under(policy) => first.clone(),
            _ => fault,
        };
        self.pass(fault.clone())?;
        self.content_place().faulted = Some(Box::new((*file, fault)));
        Ok(())
    }

    // -- the listed bytes ---------------------------------------------------------------

    /// Hold the `len` bytes of `file` from `place` on to the entry they were found by, which
    /// leaves all of them in doubt where it is in listed bytes.
    fn hold_entry(&mut self, file: &Self::Node, place: u64, len: usize) -> Result<(), Self::Error> {
        let met = self.listed_entry(file);
        let policy = self.policy();
        let what = "the file's directory entry";
        Ok(self
            .passed()
            .hold_made(policy, what, met, place, len as u64)?)
    }

    /// Hold the `len` bytes of a file from `place` on to the links its chain was followed through
    /// to reach them, each of which leaves in doubt all that is past it. A run is found by no
    /// link.
    fn hold_links(
        &mut self,
        clusters: Clusters,
        place: u64,
        len: usize,
    ) -> Result<(), Self::Error> {
        if !matches!(clusters, Clusters::Chain(_)) || self.content_place().chain.doubts.is_empty() {
            return Ok(());
        }
        let met = self.content_place().chain.doubts.clone();
        let policy = self.policy();
        let what = "the chain of the file's clusters";
        Ok(self
            .passed()
            .hold_made(policy, what, met, place, len as u64)?)
    }

    /// Hold the `len` bytes `at` bytes into the volume, which a file is given from its byte
    /// `place` on, to the listed ranges.
    fn hold_content(&mut self, at: u64, len: u64, place: u64) -> Result<(), Self::Error> {
        let policy = self.policy();
        let (passed, listed) = self.account();
        Ok(passed.hold_content(policy, listed, at, len, place)?)
    }

    // -- a directory's slots ------------------------------------------------------------

    /// Hand each slot in the `count` sectors from `first`, a part of a directory's storage, to
    /// `visit` in order, as far as the source holds them.
    ///
    /// The storage up to the directory's end mark is handed to `visit` in front of the slots,
    /// where it is in listed bytes. Nothing past the mark is a name, so what lies there is not
    /// asked about. A mark that is itself in listed bytes ends nothing, and its slot is handed on
    /// as [`mark_lost`](RawSlot::mark_lost).
    ///
    /// Breaks where `visit` does, with `None`, and at the end of the source, with the fault that
    /// is.
    fn slots_of<E: From<Self::Error>>(
        &mut self,
        place: &mut SlotPlace,
        first: u64,
        count: u64,
        mut visit: impl FnMut(&mut Self, Step<RawSlot, Self::Location>) -> Result<ControlFlow<()>, E>,
    ) -> Result<ControlFlow<Option<Self::Error>>, E> {
        let bytes_per_sector = u64::from(self.shape().bytes_per_sector);
        let (bytes, short) = self.read_held(first, count)?;
        let region = first * bytes_per_sector;
        // How many bytes the listing rests on, where that was asked.
        let mut held = 0;
        if !place.ended && !self.listed().is_empty() {
            let listed = self.listed();
            (held, place.ended) = crate::walk::rests_on(&bytes, |at| {
                listed.within(region + at as u64, 1).next().is_some()
            });
            let met: Vec<BadRange> = listed.within(region, held as u64).collect();
            if let Some(from) = met.first() {
                let from = region + listed.in_file(from, region, 0).offset;
                let rests = Rests {
                    what: "the directory's storage",
                    at: Self::at_sector(from / bytes_per_sector),
                    met,
                    again: false,
                };
                let _ = visit(self, Step::Listed(rests))?;
            }
        }
        for (i, slot) in bytes.as_chunks::<SLOT>().0.iter().enumerate() {
            let at = region + (i * SLOT) as u64;
            let slot = RawSlot {
                bytes: *slot,
                index: place.index,
                sector: at / bytes_per_sector,
                at,
                mark_lost: crate::walk::mark_is_lost(i, slot[0], held),
            };
            place.index = place.index.saturating_add(1);
            if visit(self, Step::Slot(slot))?.is_break() {
                return Ok(ControlFlow::Break(None));
            }
        }
        Ok(match short {
            Some(short) => ControlFlow::Break(Some(short)),
            None => ControlFlow::Continue(()),
        })
    }

    /// What a listing rests on where it goes on past `cluster` of the directory's chain, whose
    /// entry in the allocation table is in listed bytes, or `None` where it is not.
    fn rests_on_link(
        &mut self,
        place: &mut SlotPlace,
        cluster: u32,
    ) -> Option<Rests<Self::Location>> {
        let met = self.listed_link(cluster);
        if place.ended || met.is_empty() {
            return None;
        }
        Some(Rests {
            what: "the chain of the directory's clusters",
            met,
            at: Self::at_cluster(cluster),
            again: std::mem::replace(&mut place.doubted, true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the table of a [`Volume`] is, in sectors.
    const TABLE: Range<u64> = 4..104;

    #[derive(Clone, PartialEq, Debug)]
    enum Fault {
        Io,
        Other,
    }

    impl From<std::io::Error> for Fault {
        fn from(_: std::io::Error) -> Self {
            Self::Io
        }
    }

    impl From<BadRangeRead> for Fault {
        fn from(_: BadRangeRead) -> Self {
            Self::Other
        }
    }

    impl ClusterFault for Fault {
        fn is_io(&self) -> bool {
            *self == Self::Io
        }
        fn source_end(&self) -> Option<u64> {
            None
        }
        fn is_fatal_under(&self, _: ReadPolicy) -> bool {
            true
        }
        fn outside(_: u32) -> Self {
            Self::Other
        }
        fn repeats(_: u32, _: u32) -> Self {
            Self::Other
        }
        fn ends_short(_: u32, _: u64, _: u64, _: u64) -> Self {
            Self::Other
        }
        fn too_large(_: u64, _: u64) -> Self {
            Self::Other
        }
    }

    /// A volume that is a table and nothing else, each sector of it holding its own number.
    struct Volume {
        held_sectors: u64,
        bad: Range<u64>,
        listed: Listed,
        passed: PassedDeviations,
        place: ContentPlace<(), Fault>,
        window: TableWindow,
        /// Each read, as the sectors it asked for.
        reads: Vec<Range<u64>>,
    }

    impl Volume {
        fn new(held_sectors: u64, bad: Range<u64>) -> Self {
            Self {
                held_sectors,
                bad,
                listed: Listed::none(),
                passed: PassedDeviations::default(),
                place: ContentPlace::default(),
                window: TableWindow {
                    takes_around: true,
                    ..TableWindow::default()
                },
                reads: Vec::new(),
            }
        }

        /// The sectors a read of `count` from `sector` gives, by the number in each.
        fn read(&mut self, sector: u64, count: u64) -> Result<Vec<u8>, Fault> {
            let bytes = self.table_from(TABLE, sector, count)?;
            Ok(bytes.iter().step_by(512).copied().collect())
        }
    }

    impl ClusterReader for Volume {
        type Node = ();
        type Location = ();
        type Error = Fault;

        fn shape(&self) -> Shape {
            Shape {
                bytes_per_sector: 512,
                sectors_per_cluster: 1,
                clusters: 0,
                held_sectors: self.held_sectors,
            }
        }
        fn policy(&self) -> ReadPolicy {
            ReadPolicy::Strict
        }
        fn listed(&self) -> &Listed {
            &self.listed
        }
        fn account(&mut self) -> (&mut PassedDeviations, &Listed) {
            (&mut self.passed, &self.listed)
        }
        fn content_place(&mut self) -> &mut ContentPlace<(), Fault> {
            &mut self.place
        }
        fn table_window(&mut self) -> &mut TableWindow {
            &mut self.window
        }
        fn first_sector(&self, _: u32) -> Option<u64> {
            None
        }
        fn sectors(&mut self, first: u64, count: u64) -> Result<Vec<u8>, Fault> {
            let asked = first..first + count;
            self.reads.push(asked.clone());
            if asked.end > self.held_sectors {
                return Err(Fault::Other);
            }
            if asked.start < self.bad.end && self.bad.start < asked.end {
                return Err(Fault::Io);
            }
            Ok(asked.flat_map(|sector| [sector as u8; 512]).collect())
        }
        fn next_cluster(&mut self, _: u32) -> Result<Option<u32>, Fault> {
            Ok(None)
        }
        fn listed_link(&self, _: u32) -> Vec<BadRange> {
            Vec::new()
        }
        fn listed_entry(&self, (): &()) -> Vec<BadRange> {
            Vec::new()
        }
        fn pass(&mut self, fault: Fault) -> Result<(), Fault> {
            Err(fault)
        }
        fn at_sector(_: u64) {}
        fn at_cluster(_: u32) {}
    }

    #[test]
    fn a_table_read_an_entry_at_a_time_takes_one_read_a_window() {
        let mut volume = Volume::new(200, 0..0);
        for sector in TABLE {
            assert_eq!(volume.read(sector, 1).expect("reads")[0], sector as u8);
        }
        // Windows of sixteen sectors from where the table begins, the last ending where it does.
        assert_eq!(volume.reads.len(), 7);
        assert_eq!(volume.reads[..2], [4..20, 20..36]);
        assert_eq!(volume.reads[6], 100..104);
        // Two sectors a window ends between.
        assert_eq!(volume.read(19, 2).expect("reads")[..2], [19, 20]);
        assert_eq!(volume.reads[7], 19..35);
        // And the table's last with nothing after it.
        assert_eq!(volume.read(103, 1).expect("reads"), [103]);
        // What is not a file's contents takes the sector and no other.
        volume.window.takes_around = false;
        assert_eq!(volume.read(50, 1).expect("reads"), [50]);
        assert_eq!(volume.reads.last(), Some(&(50..51)));
    }

    #[test]
    fn a_bad_sector_of_a_table_fails_the_entries_in_it_and_no_other() {
        for order in [false, true] {
            let mut volume = Volume::new(200, 25..26);
            let mut sectors: Vec<u64> = TABLE.collect();
            if order {
                sectors.reverse();
            }
            for sector in sectors {
                let read = volume.read(sector, 1);
                assert_eq!(read.is_err(), sector == 25, "{sector}");
                assert!(read.is_err() || read.expect("read")[0] == sector as u8);
            }
            let across = volume
                .reads
                .iter()
                .filter(|read| read.contains(&25) && read.end - read.start > 1);
            assert_eq!(across.count(), 1, "the source is asked past it once");
        }
    }

    #[test]
    fn a_table_the_source_ends_inside_is_read_as_far_as_it_is_held() {
        let mut volume = Volume::new(30, 0..0);
        for sector in TABLE {
            assert_eq!(volume.read(sector, 1).is_ok(), sector < 30, "{sector}");
        }
        assert!(volume.read(29, 1).is_ok() && volume.read(29, 2).is_err());
    }
}
