//! A manifest: what an image is, and what it was made from or what it holds.
//!
//! A format is reproducible: the same source and the same inputs make the same image, byte
//! for byte. A manifest records both ends of that, so another run can be held to it without
//! the image being kept: the image's length and SHA-256, and every entry of the source with
//! its metadata and its content's SHA-256. A caller adds what it asked for beside them, such
//! as a command line.
//!
//! A read is reproducible too: the same image read the same way gives the same tree. So a
//! manifest records a tree an image holds in the same lines, as an extraction writes the tree
//! out, and an image can be held to what it held when it was first recorded.
//!
//! The text is one JSON object a line, written as each thing is recorded, so what a manifest costs
//! in memory is a bounded number of lines: one, or on several threads the lines of the entries
//! read at once, and those held back for a digest still being taken. Two runs that made the same
//! image from the same source and recorded the same requests write the same text, and a
//! [`ManifestCheck`] holds one run's manifest to a recorded one as it is written. Each line that
//! differs is a whole record a person can read: an entry, the image, or a request.

mod check;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::ScopedJoinHandle;

pub use check::{ManifestCheck, ManifestDifferences};

use crate::bad_ranges::RangesMet;
use crate::digest::{Digest, DigestAlgorithm};
use crate::escape::{hex, printable};
use crate::fidelity::{Direction, DoubtfulTime, FidelityReport, Property, Synthesis};
use crate::image_source::{Gathered, gather};
use crate::json::Object;
use crate::source::{EntryKind, FileContent, SourceEntry};
use crate::threads::Threads;
use crate::time::Timestamp;
use crate::tree::{Budget, FsTree, Part, TreeError, write_part};

/// The version of a manifest's shape, carried as `schema` on its first line.
///
/// It names the shape of the text [`Manifest`] writes, and moves when a field is taken away or
/// comes to mean something else, independently of the crate's own version, which the same line
/// also carries. A field may be added without moving it, so a reader of a manifest passes over
/// a field it does not know.
pub const MANIFEST_SCHEMA_VERSION: u64 = 1;

/// The most bytes a manifest reads at once, of a file's content or of an image.
const READ_WINDOW: usize = 1 << 20;

/// How many entries of a source are read before their lines are written.
const LISTED_AT_ONCE: usize = 16 << 10;

/// The most bytes of lines a manifest holds back for the digest of a run that is still being
/// read.
const HELD_BACK: usize = 32 << 20;

/// A record of an image and what it was made from, written to `W` one JSON object a line.
///
/// The first line is `{"schema":1,"ferrosys":"<version>"}`: the shape's version and the
/// crate's. After it comes what the caller records, in the order it records it:
///
/// - A line of the caller's own with [`record`](Self::record) or [`digest`](Self::digest).
///   `{"image":{"bytes":…,"sha256":"…"}}` is the one a format records.
/// - `{"entry":{…}}` for each entry of a source given to [`source`](Self::source) or
///   [`source_named`](Self::source_named), in path order, and of a tree given to
///   [`tree`](Self::tree), in the order the walk reaches them.
///
/// An entry records its path from the root, with one separator between components and one in
/// front; its `type`; its `mode`, `uid` and `gid`; each time as whole seconds and
/// nanoseconds (`mtime` and `mtime_nanos`), the birth time where the source states one or the
/// image records one; and its `xattrs`, each a `name` and a `value`, in the order the source or
/// the reader gives them. A file adds its `size` and the `sha256` of its content, a symbolic
/// link its `target`, a hard link the path it `link`s to, and a device its `major` and `minor`
/// numbers. A hard link's `mode`, owner and times are those its source states, and for a tree
/// those of the file it names. An entry carrying what a Darwin filesystem records adds
/// its `bsd_flags`, and a compressed form's header and the length and SHA-256 of its fork. A
/// name that is not text is written as text with a `_hex` field beside it holding the bytes.
///
/// Every digest is a SHA-256. [`digests`](Self::digests) records others beside each one, under
/// their own names.
///
/// An entry of a tree an image holds says what of it the image did not: `synthesized` names
/// each property the reader filled from the caller's [`Synthesis`], in the words
/// [`Property::key`] gives, and `read_past` is `true` where the reader went on past a deviation
/// from the format to reach the entry or to read it. `bad_ranges` holds the parts of a file's
/// content that came from the [`BadRanges`](crate::BadRanges) the reader was opened with, by the
/// word each was listed under and then by place: an `offset` into the file, a `length`, and that
/// word as `why`. `more_bad_ranges` is `true` where there were more than [`RangesMet::MAX`]. A
/// compressed form has `fork_bad_ranges` and `more_fork_bad_ranges` for its fork, counted from
/// the fork's start. `doubtful_times` holds each time whose instant is in doubt, by the same
/// words, as `ambiguous` or `impossible`: see [`ClockDoubt`](crate::ClockDoubt). Each is absent
/// where it says nothing.
/// What a caller adds with [`tree_with`](Self::tree_with) comes after them.
///
/// A line is written as it is recorded. A `W` that writes a line in several calls, as a file
/// does, is worth a [`BufWriter`](std::io::BufWriter).
///
/// ```
/// # use ferrosys::{EntryKind, FileContent, Metadata, SourceEntry, Timestamp};
/// use ferrosys::{Manifest, ManifestCheck};
///
/// let entries = vec![SourceEntry::new(
///     "/hello",
///     EntryKind::File(FileContent::Owned(b"hi\n".to_vec())),
///     Metadata::new(0o644, Timestamp::from_secs(1_700_000_000)),
/// )];
/// let mut manifest = Manifest::new(Vec::new());
/// manifest.source(&entries)?;
/// # let image: &[u8] = &[];
/// manifest.digest("image", image)?;
/// let recorded = manifest.finish()?;
///
/// // A later run writes its own into a check of the recorded one.
/// let mut again = Manifest::new(ManifestCheck::new(&recorded[..])?);
/// again.source(&entries)?;
/// again.digest("image", image)?;
/// assert!(again.finish()?.finish()?.is_empty());
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Manifest<W> {
    out: W,
    /// Whether the first line is written.
    begun: bool,
    /// What is recorded of a run of bytes beside its SHA-256: each once, in order.
    beside: Vec<DigestAlgorithm>,
    /// What [`tree`](Self::tree) may read and write.
    budget: Budget,
    /// The most threads a digest is taken on at once.
    threads: Threads,
}

impl<W: Write> Manifest<W> {
    /// A manifest written to `out`, holding its first line alone.
    #[must_use]
    pub const fn new(out: W) -> Self {
        Self {
            out,
            begun: false,
            beside: Vec::new(),
            budget: Budget::new(u64::MAX),
            threads: Threads::ONE,
        }
    }

    /// Take digests on at most `threads` threads at once: the files of a source, the run of bytes
    /// [`digest_while`](Self::digest_while) reads beside what is recorded after it, and each of
    /// the [`digests`](Self::digests) of one run beside the others.
    ///
    /// The lines are the same, in the same order, for any number.
    #[must_use]
    pub const fn threads(mut self, threads: Threads) -> Self {
        self.threads = threads;
        self
    }

    /// Record each of `digests` beside each SHA-256, for matching what the manifest holds to a
    /// record that names a file or an image by one.
    ///
    /// Each is a field after the SHA-256's, named by its [name](DigestAlgorithm::as_str): `md5`
    /// after `sha256`, and `fork_md5` after `fork_sha256`. The fields are in the order of
    /// [`DigestAlgorithm::NAMES`], whatever the order `digests` gives.
    ///
    /// ```
    /// # use ferrosys::{DigestAlgorithm, Manifest};
    /// let mut manifest = Manifest::new(Vec::new()).digests([DigestAlgorithm::Md5]);
    /// manifest.digest("image", &b"abc"[..])?;
    /// let text = String::from_utf8(manifest.finish()?).expect("a manifest is text");
    /// assert!(text.contains(r#""md5":"900150983cd24fb0d6963f7d28e17f72""#));
    /// # Ok::<_, std::io::Error>(())
    /// ```
    #[must_use]
    pub fn digests(mut self, digests: impl IntoIterator<Item = DigestAlgorithm>) -> Self {
        let mut beside: Vec<_> = digests
            .into_iter()
            .filter(|&digest| digest != DigestAlgorithm::Sha256)
            .collect();
        beside.sort_unstable();
        beside.dedup();
        self.beside = beside;
        self
    }

    /// Hold what [`tree`](Self::tree) records to `bytes`: the content and the forks it reads,
    /// and the lines it writes, summed over every tree this manifest records.
    ///
    /// A small image may declare any number of long files, and may reach one node, or one
    /// attribute, by any number of long names, so neither sum follows from its length. A
    /// manifest has no budget unless it is given one.
    #[must_use]
    pub const fn budget(mut self, bytes: u64) -> Self {
        self.budget = Budget::new(bytes);
        self
    }

    /// Write a line of the caller's own, the object `build` fills.
    ///
    /// The object should lead with a key no other line does, which says what the line
    /// records: `{"arguments":[…]}`, say.
    ///
    /// # Errors
    ///
    /// What writing the line fails with.
    pub fn record(&mut self, build: impl FnOnce(&mut Object<'_>)) -> std::io::Result<()> {
        let mut line = String::new();
        let mut o = Object::new(&mut line);
        build(&mut o);
        o.end();
        self.put(line)
    }

    /// Write a line recording the length and SHA-256 of what `content` reads to its end, under
    /// `key`: `{"<key>":{"bytes":…,"sha256":"…"}}`, and any digest
    /// [`digests`](Self::digests) names after it.
    ///
    /// # Errors
    ///
    /// What reading `content` or writing the line fails with.
    pub fn digest(&mut self, key: &str, content: impl Read) -> std::io::Result<()> {
        let read = ReadThrough::of(content, &self.beside, self.threads)?;
        self.put(read.line(key))
    }

    /// Write the line [`digest`](Self::digest) writes for `content`, and after it what `record`
    /// records, reading `content` on a thread of its own while `record` runs.
    ///
    /// The lines are the ones the two give one after the other, in that order: what `record`
    /// writes is held back until `content` is read to its end, up to 32 MiB of it, past which it
    /// waits. What `record` gives is what this gives. With [`Threads::ONE`], or where the system starts no thread, `content` is read
    /// first.
    ///
    /// ```
    /// # use ferrosys::{Manifest, Threads};
    /// let mut manifest = Manifest::new(Vec::new()).threads(Threads::available());
    /// manifest.digest_while("image", &b"abc"[..], |manifest| {
    ///     manifest.record(|line| line.str("case", "2026-114"))
    /// })??;
    /// let text = String::from_utf8(manifest.finish()?).expect("a manifest is text");
    /// assert!(text.find("image") < text.find("case"));
    /// # Ok::<_, std::io::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// What reading `content` or writing its line fails with, whatever `record` answers.
    pub fn digest_while<T>(
        &mut self,
        key: &str,
        content: impl Read + Send,
        record: impl FnOnce(&mut Manifest<&mut dyn Write>) -> T,
    ) -> std::io::Result<T> {
        begin(&mut self.out, &mut self.begun)?;
        let (beside, threads) = (&self.beside, self.threads);
        let content = Mutex::new(Some(content));
        let read = || {
            let mut content = content.lock().unwrap_or_else(PoisonError::into_inner);
            let content = content.take().expect("one thread reads the content, once");
            ReadThrough::of(content, beside, threads)
        };
        std::thread::scope(|scope| {
            let reading = if threads == Threads::ONE {
                None
            } else {
                std::thread::Builder::new().spawn_scoped(scope, read).ok()
            };
            let mut out = Behind {
                out: &mut self.out,
                key,
                held: Vec::new(),
                run: match reading {
                    Some(reading) => Ahead::Reading(reading),
                    None => Ahead::Read(read()),
                },
            };
            if matches!(out.run, Ahead::Read(_)) {
                out.settle()?;
            }
            let mut after = Manifest {
                out: &mut out as &mut dyn Write,
                begun: true,
                beside: beside.clone(),
                budget: std::mem::replace(&mut self.budget, Budget::new(0)),
                threads,
            };
            let recorded = record(&mut after);
            self.budget = after.budget;
            out.settle()?;
            Ok(recorded)
        })
    }

    /// Write a line for each of `entries`, in path order, reading each file's content to take
    /// its SHA-256.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Content`] for the first entry whose content does not read, a file
    /// declared by its length alone among them, and [`ManifestError::Write`] where a line does
    /// not write.
    pub fn source(&mut self, entries: &[SourceEntry]) -> Result<(), ManifestError> {
        self.list(None, entries)
    }

    /// Write a line for each of `entries`, as [`source`](Self::source) does, with each line
    /// naming the source `name` it belongs to: for a filesystem made from more than one,
    /// where one path may be in several.
    ///
    /// # Errors
    ///
    /// What [`source`](Self::source) fails with.
    pub fn source_named(
        &mut self,
        name: &str,
        entries: &[SourceEntry],
    ) -> Result<(), ManifestError> {
        self.list(Some(name), entries)
    }

    /// Both of the above. Entries at one path keep the order they were given in.
    fn list(&mut self, name: Option<&str>, entries: &[SourceEntry]) -> Result<(), ManifestError> {
        let mut ordered: Vec<&SourceEntry> = entries.iter().collect();
        ordered.sort_by_cached_key(|entry| crate::path::canonical_key(&entry.path));
        for some in ordered.chunks(LISTED_AT_ONCE) {
            let bytes = some
                .iter()
                .flat_map(|entry| <[_; 2]>::from(contents_of(entry)))
                .flatten()
                .map(FileContent::len)
                .fold(0, u64::saturating_add);
            let mut read: Vec<_> = some.iter().map(|_| None).collect();
            // The entries are taken in order and one that is taken is read, so the first that
            // fails in that order is among them however many threads there are.
            let failed = AtomicBool::new(false);
            self.threads.for_bytes(bytes).share(
                some.iter()
                    .zip(&mut read)
                    .take_while(|_| !failed.load(Ordering::Relaxed)),
                |(entry, read)| {
                    let recorded = Recorded::of(entry, &self.beside);
                    if recorded.is_err() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    *read = Some(recorded);
                },
            );
            for (entry, recorded) in some.iter().zip(read) {
                let recorded = recorded.expect("every entry before one that fails is read")?;
                self.put(entry_line(name, entry, &recorded, |_| {}))?;
            }
        }
        Ok(())
    }

    /// Write a line for each entry `tree` holds, as an extraction writes the tree out and as
    /// the walk reaches it: the root, as `/`, and every entry below it, a second name for a
    /// node as a link to the first. An ext filesystem's `/lost+found` is not among them where
    /// it is an empty directory, which the format makes for itself.
    ///
    /// Each regular file's SHA-256 is of the bytes [`write_content`](crate::write_content)
    /// gives, so it is of the file an extraction writes. Through a lenient reader those are the
    /// bytes that fail a check as the image holds them, and zeros for what the image cannot
    /// give. A property the family's format does not record is filled from `synthesis`, as
    /// the reader's [`stat`](FsTree::stat) fills it.
    ///
    /// The report names each property filled that way and each entry the reader went on past a
    /// deviation to reach or to read, as an extraction's does, and is not faithful where the
    /// reader went past any.
    ///
    /// # Errors
    ///
    /// The [`TreeError`] the walk, a stat, a link's target, the reader's cap on a file's length,
    /// or a read of a file reports; one naming [`Bound::TotalBytes`](crate::Bound::TotalBytes)
    /// where the tree comes to more than the [`budget`](Self::budget), before what passes it is
    /// read or written; and [`TreeError::Io`] for a line that does not write.
    pub fn tree<T: FsTree>(
        &mut self,
        tree: &mut T,
        synthesis: &Synthesis,
    ) -> Result<FidelityReport, TreeError> {
        self.tree_with(tree, synthesis, |_, _, _| {})
    }

    /// Write a line for each entry `tree` holds, as [`tree`](Self::tree) does, with what `add`
    /// writes of the entry's node as the last fields of its `entry` object: for what a caller
    /// knows of a node and [`FsTree`] has no question for.
    ///
    /// `add` is handed the node of every line, a second name for a node among them.
    ///
    /// ```
    /// # #[cfg(feature = "fat")] {
    /// use ferrosys::fat::{FormatOptions, Reader, Timestamp, format};
    /// use ferrosys::{Manifest, Synthesis, TreeBuilder};
    ///
    /// let options = FormatOptions::new(0x1234_abcd, Timestamp::from_secs(1_700_000_000));
    /// let image = format(TreeBuilder::new(), 1 << 20, options)?;
    /// let mut reader = Reader::open(std::io::Cursor::new(image.as_bytes()))?;
    ///
    /// let mut manifest = Manifest::new(Vec::new());
    /// manifest.tree_with(&mut reader, &Synthesis::default(), |_, _, line| {
    ///     line.str("case", "2026-114");
    /// })?;
    /// let text = String::from_utf8(manifest.finish()?)?;
    /// assert!(text.ends_with(",\"case\":\"2026-114\"}}\n"));
    /// # }
    /// # Ok::<_, Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// What [`tree`](Self::tree) fails with.
    pub fn tree_with<T: FsTree>(
        &mut self,
        tree: &mut T,
        synthesis: &Synthesis,
        add: impl FnMut(&T, &T::Node, &mut Object<'_>),
    ) -> Result<FidelityReport, TreeError> {
        let Self {
            out,
            begun,
            beside,
            budget,
            threads,
        } = self;
        let taking = Taking {
            beside,
            threads: *threads,
            contents: true,
        };
        each_line(tree, synthesis, taking, budget, add, |line| {
            put(out, begun, line).map_err(|e| {
                let (kind, message) = crate::io::io_fault(&e);
                TreeError::Io { kind, message }
            })
        })
    }

    /// What recording `tree` comes to against a [`budget`](Self::budget), with no content read
    /// and nothing written: the length of every file and fork [`tree`](Self::tree) would read,
    /// and of every line it would write.
    ///
    /// A lenient reader may go on past more as it reads the content, and `tree` says so in the
    /// line, so the answer is the least `tree` comes to. What [`tree_with`](Self::tree_with)
    /// adds to a line is not in it.
    ///
    /// # Errors
    ///
    /// What [`tree`](Self::tree) fails with, but for reading a file and writing a line.
    pub fn declared_bytes<T: FsTree>(
        &self,
        tree: &mut T,
        synthesis: &Synthesis,
    ) -> Result<u64, TreeError> {
        let mut budget = Budget::new(u64::MAX);
        each_line(
            tree,
            synthesis,
            Taking {
                beside: &self.beside,
                threads: self.threads,
                contents: false,
            },
            &mut budget,
            |_, _, _| {},
            |_| Ok(()),
        )?;
        Ok(budget.declared())
    }

    /// Flush what was written, the first line where nothing else was recorded, and give back
    /// what it was written to.
    ///
    /// # Errors
    ///
    /// What writing or flushing fails with.
    pub fn finish(mut self) -> std::io::Result<W> {
        begin(&mut self.out, &mut self.begun)?;
        self.out.flush()?;
        Ok(self.out)
    }

    /// Write `line`, ending it.
    fn put(&mut self, line: String) -> std::io::Result<()> {
        put(&mut self.out, &mut self.begun, line)
    }
}

/// Write `line` to `out`, ending it, after the first line where `begun` says it is yet to come.
fn put(out: &mut impl Write, begun: &mut bool, mut line: String) -> std::io::Result<()> {
    begin(out, begun)?;
    line.push('\n');
    out.write_all(line.as_bytes())
}

/// Write a manifest's first line to `out` where `begun` says it is yet to come.
fn begin(out: &mut impl Write, begun: &mut bool) -> std::io::Result<()> {
    if std::mem::replace(begun, true) {
        return Ok(());
    }
    out.write_all(first_line().as_bytes())
}

/// A manifest's first line: the shape's version and the crate's.
fn first_line() -> String {
    let mut line = String::new();
    let mut o = Object::new(&mut line);
    o.u64("schema", MANIFEST_SCHEMA_VERSION);
    o.str("ferrosys", env!("CARGO_PKG_VERSION"));
    o.end();
    line.push('\n');
    line
}

/// How the digests of a tree's files are taken.
#[derive(Clone, Copy)]
struct Taking<'a> {
    /// What is taken beside each SHA-256.
    beside: &'a [DigestAlgorithm],
    /// The most threads one file's digests are taken on.
    threads: Threads,
    /// Whether the files are read at all.
    contents: bool,
}

/// Hand `put` the line of each entry `tree` holds, in the order the walk reaches them, with the
/// digests `taking` names and what `add` writes of its node, and answer what the read filled in
/// or went past.
///
/// `budget` counts each file and fork before it is read and each line before it is handed on.
/// Where no content is read, each digest stands in at its length. What
/// only reading a file's content says of it is not counted, so the two come to the same: the
/// parts of it from the reader's listed ranges, no more of them than the bytes counted for the
/// file, and whether the read went past a deviation.
fn each_line<T: FsTree>(
    tree: &mut T,
    synthesis: &Synthesis,
    taking: Taking<'_>,
    budget: &mut Budget,
    mut add: impl FnMut(&T, &T::Node, &mut Object<'_>),
    mut put: impl FnMut(String) -> Result<(), TreeError>,
) -> Result<FidelityReport, TreeError> {
    let mut fidelity = FidelityReport::new();
    gather(tree, synthesis, |tree, gathered| -> Result<(), TreeError> {
        let Gathered {
            node,
            entry,
            file,
            synthesized,
            doubtful_times,
            mut read_past,
        } = gathered;
        let mut recorded = Recorded::default();
        let reached_past = read_past;
        if let Some(file) = file {
            let mut taken = |part: Part, len: u64| -> Result<Run, TreeError> {
                budget.declare(|| tree.family(), &entry.path, len)?;
                let mut digests = Digests::new(taking.beside, taking.threads);
                let mut bad_ranges = RangesMet::new();
                if taking.contents {
                    let read = write_part(tree, &node, part, len, &mut digests)?;
                    read_past |= read.read_past;
                    bad_ranges = read.bad_ranges;
                }
                Ok(Run {
                    len,
                    taken: digests.finish(),
                    bad_ranges,
                })
            };
            recorded.content = Some(taken(Part::Content, file.len)?);
            if let Some(len) = file.fork {
                recorded.fork = Some(taken(Part::Fork, len)?);
            }
        }
        if read_past {
            fidelity.note_read_past(&entry.path);
        }
        if let Some(content) = &recorded.content {
            fidelity.note_bad_ranges(&entry.path, &content.bad_ranges);
        }
        for &property in &synthesized {
            fidelity.record(Direction::Synthesized, &entry.path, property);
        }
        recorded.synthesized = synthesized;
        fidelity.note_doubtful_times(&entry.path, doubtful_times.clone());
        recorded.doubtful_times = doubtful_times;
        recorded.read_past = reached_past;
        let met = recorded.take_bad_ranges();
        let mut line = entry_line(None, &entry, &recorded, |o| add(tree, &node, o));
        // And the newline that ends it.
        budget.declare(|| tree.family(), &entry.path, line.len() as u64 + 1)?;
        if read_past != reached_past || met.iter().any(|met| !met.is_empty()) {
            recorded.read_past = read_past;
            recorded.put_bad_ranges(met);
            line = entry_line(None, &entry, &recorded, |o| add(tree, &node, o));
        }
        put(line)
    })?;
    fidelity.note_reader(tree.passed_deviations());
    Ok(fidelity)
}

/// Why a manifest could not record a source.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    /// An entry's content did not read: a file's, or a compressed form's fork.
    #[error("{}: the content does not read: {message}", printable(path))]
    #[non_exhaustive]
    Content {
        /// The entry's path, as the source gives it.
        path: Vec<u8>,
        /// The kind of the failure.
        kind: std::io::ErrorKind,
        /// What the failure said.
        message: String,
    },
    /// A line did not write.
    #[error("writing the manifest: {message}")]
    #[non_exhaustive]
    Write {
        /// The kind of the failure.
        kind: std::io::ErrorKind,
        /// What the failure said.
        message: String,
    },
}

/// Every i/o failure that is not an entry's content is a line's.
impl From<std::io::Error> for ManifestError {
    fn from(e: std::io::Error) -> Self {
        let (kind, message) = crate::io::io_fault(&e);
        Self::Write { kind, message }
    }
}

/// `path` from the root: its components joined by one separator, with one in front.
fn rooted(path: &[u8]) -> Vec<u8> {
    let mut out = vec![b'/'];
    out.extend(crate::path::canonical_key(path));
    out
}

/// A run of bytes an entry holds: its length, its digests, and the parts of it that came from
/// the reader's listed ranges.
struct Run {
    len: u64,
    taken: Taken,
    bad_ranges: RangesMet,
}

impl Run {
    /// One read from a source, which no list says anything of.
    fn of(content: &FileContent, beside: &[DigestAlgorithm]) -> std::io::Result<Self> {
        Ok(Self {
            len: content.len(),
            taken: digested(content, beside)?,
            bad_ranges: RangesMet::new(),
        })
    }

    /// Write the parts that came from listed ranges into `o`, under `key`, and whether there
    /// were more of them, where there are any.
    fn bad_ranges(&self, o: &mut Object<'_>, key: &str) {
        if self.bad_ranges.is_empty() {
            return;
        }
        let mut a = o.arr(key);
        for range in self.bad_ranges.iter() {
            let mut r = a.obj();
            r.u64("offset", range.offset);
            r.u64("length", range.length);
            r.str("why", &range.why);
            r.end();
        }
        a.end();
        if self.bad_ranges.has_more() {
            o.bool(&format!("more_{key}"), true);
        }
    }
}

/// What an entry's line records beside the entry itself: what its content and its fork hold,
/// read by whoever gave the entry, and what of it the image did not hold.
#[derive(Default)]
struct Recorded {
    /// A regular file's length and the digests of its content.
    content: Option<Run>,
    /// The length and digests of the resource fork a compressed file is stored in.
    fork: Option<Run>,
    /// The properties a reader filled in rather than read.
    synthesized: Vec<Property>,
    /// The times whose instants are in doubt.
    doubtful_times: Vec<DoubtfulTime>,
    /// Whether a reader went on past a deviation to reach the entry or to read it.
    read_past: bool,
}

impl Recorded {
    /// The runs of bytes the entry holds.
    fn runs(&mut self) -> [Option<&mut Run>; 2] {
        [self.content.as_mut(), self.fork.as_mut()]
    }

    /// The parts of each run that came from listed ranges, leaving it with none.
    fn take_bad_ranges(&mut self) -> [RangesMet; 2] {
        self.runs().map(|run| {
            run.map_or_else(RangesMet::new, |run| {
                std::mem::replace(&mut run.bad_ranges, RangesMet::new())
            })
        })
    }

    /// Give each run back what [`take_bad_ranges`](Self::take_bad_ranges) took from it.
    fn put_bad_ranges(&mut self, met: [RangesMet; 2]) {
        for (run, met) in self.runs().into_iter().zip(met) {
            if let Some(run) = run {
                run.bad_ranges = met;
            }
        }
    }
}

/// The runs of bytes a source's `entry` gives: a file's content, and the resource fork a
/// compressed file is stored in.
fn contents_of(entry: &SourceEntry) -> (Option<&FileContent>, Option<&FileContent>) {
    let content = match &entry.kind {
        EntryKind::File(content) => Some(content),
        _ => None,
    };
    let compressed = entry
        .darwin
        .as_ref()
        .and_then(|darwin| darwin.compressed.as_ref());
    (content, compressed.and_then(|form| form.fork.as_ref()))
}

/// The digests of one run of bytes as it is read: its SHA-256, and those recorded beside it.
struct Digests {
    each: Vec<(DigestAlgorithm, Digest)>,
    /// The most threads they are taken on, one to a digest.
    threads: Threads,
}

impl Digests {
    /// A SHA-256 of no bytes yet, and each of `beside`.
    fn new(beside: &[DigestAlgorithm], threads: Threads) -> Self {
        Self {
            each: std::iter::once(&DigestAlgorithm::Sha256)
                .chain(beside)
                .map(|&algorithm| (algorithm, Digest::new(algorithm)))
                .collect(),
            threads,
        }
    }

    /// The digests of every byte written.
    fn finish(self) -> Taken {
        Taken(
            self.each
                .into_iter()
                .map(|(algorithm, digest)| (algorithm, hex(&digest.finish())))
                .collect(),
        )
    }
}

/// Every byte goes to each digest.
impl std::io::Write for Digests {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.threads
            .for_bytes(bytes.len() as u64)
            .share(self.each.iter_mut(), |(_, digest)| {
                digest.write_all(bytes).expect("a digest takes every write");
            });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a run of bytes digested to: each algorithm, and its digest in hexadecimal.
struct Taken(Vec<(DigestAlgorithm, String)>);

impl Taken {
    /// Write each digest into `o`, under the algorithm's name with `before` in front.
    fn fields(&self, o: &mut Object<'_>, before: &str) {
        for (algorithm, digest) in &self.0 {
            o.str(&format!("{before}{}", algorithm.as_str()), digest);
        }
    }
}

impl Recorded {
    /// What a source's `entry` holds, read from the content it gives, each run of it by its
    /// SHA-256 and by each of `beside`.
    fn of(entry: &SourceEntry, beside: &[DigestAlgorithm]) -> Result<Self, ManifestError> {
        let unread = |e: std::io::Error| ManifestError::Content {
            path: entry.path.clone(),
            kind: e.kind(),
            message: e.to_string(),
        };
        let mut recorded = Self::default();
        let (content, fork) = contents_of(entry);
        if let Some(content) = content {
            recorded.content = Some(Run::of(content, beside).map_err(unread)?);
        }
        if let Some(fork) = fork {
            recorded.fork = Some(Run::of(fork, beside).map_err(unread)?);
        }
        Ok(recorded)
    }
}

/// The line recording `entry`, in the source `name` where one is named, with what `recorded`
/// holds of it and then what `add` writes.
fn entry_line(
    name: Option<&str>,
    entry: &SourceEntry,
    recorded: &Recorded,
    add: impl FnOnce(&mut Object<'_>),
) -> String {
    let mut line = String::new();
    let mut o = Object::new(&mut line);
    let mut x = o.obj("entry");
    if let Some(name) = name {
        x.str("source", name);
    }
    x.bytes("path", &rooted(&entry.path));
    x.str("type", kind_name(&entry.kind));
    let meta = &entry.meta;
    x.u64("mode", u64::from(meta.mode));
    x.u64("uid", u64::from(meta.uid));
    x.u64("gid", u64::from(meta.gid));
    time(&mut x, "atime", meta.atime);
    time(&mut x, "ctime", meta.ctime);
    time(&mut x, "mtime", meta.mtime);
    if let Some(btime) = meta.btime {
        time(&mut x, "btime", btime);
    }
    match &entry.kind {
        EntryKind::File(_) => {
            if let Some(run) = &recorded.content {
                x.u64("size", run.len);
                run.taken.fields(&mut x, "");
            }
        }
        EntryKind::Symlink(target) => x.bytes("target", target),
        EntryKind::HardLink { target } => x.bytes("link", &rooted(target)),
        EntryKind::CharDevice { major, minor } | EntryKind::BlockDevice { major, minor } => {
            x.u64("major", u64::from(*major));
            x.u64("minor", u64::from(*minor));
        }
        EntryKind::Directory | EntryKind::Fifo | EntryKind::Socket => {}
    }
    let mut a = x.arr("xattrs");
    for xattr in &entry.xattrs {
        let mut v = a.obj();
        v.bytes("name", &xattr.name);
        v.bytes("value", &xattr.value);
        v.end();
    }
    a.end();
    if let Some(darwin) = &entry.darwin {
        x.u64("bsd_flags", u64::from(darwin.bsd_flags));
        if let Some(form) = &darwin.compressed {
            let mut c = x.obj("compressed");
            c.str("header", &hex(&form.header));
            if let Some(run) = &recorded.fork {
                c.u64("fork_size", run.len);
                run.taken.fields(&mut c, "fork_");
                run.bad_ranges(&mut c, "fork_bad_ranges");
            }
            c.end();
        }
    }
    if !recorded.synthesized.is_empty() {
        let keys: Vec<&str> = recorded.synthesized.iter().map(|p| p.key()).collect();
        x.strings("synthesized", &keys);
    }
    if !recorded.doubtful_times.is_empty() {
        let mut d = x.obj("doubtful_times");
        for time in &recorded.doubtful_times {
            d.str(time.property.key(), time.doubt.as_str());
        }
        d.end();
    }
    if recorded.read_past {
        x.bool("read_past", true);
    }
    if let Some(run) = &recorded.content {
        run.bad_ranges(&mut x, "bad_ranges");
    }
    add(&mut x);
    x.end();
    o.end();
    line
}

/// What an entry is, by the name `extract --list --json` gives a node of the same kind.
fn kind_name(kind: &EntryKind) -> &'static str {
    match kind {
        EntryKind::Directory => "directory",
        EntryKind::File(_) => "file",
        EntryKind::Symlink(_) => "symlink",
        EntryKind::HardLink { .. } => "hard_link",
        EntryKind::CharDevice { .. } => "char_device",
        EntryKind::BlockDevice { .. } => "block_device",
        EntryKind::Fifo => "fifo",
        EntryKind::Socket => "socket",
    }
}

/// A time as two fields: the whole seconds, signed, and the nanoseconds within the second.
fn time(o: &mut Object<'_>, key: &str, t: Timestamp) {
    o.i64(key, t.secs);
    o.u64(&format!("{key}_nanos"), u64::from(t.nanos));
}

/// The SHA-256 of a file's content, and each of `beside`, read a window at a time on the calling
/// thread.
fn digested(content: &FileContent, beside: &[DigestAlgorithm]) -> std::io::Result<Taken> {
    let mut digests = Digests::new(beside, Threads::ONE);
    content.for_each_window(|_, window| digests.write_all(window))?;
    Ok(digests.finish())
}

/// A run of bytes read to its end: how many there were, and their digests.
struct ReadThrough {
    bytes: u64,
    taken: Taken,
}

impl ReadThrough {
    /// Read `content` to its end, taking its SHA-256 and each of `beside`.
    fn of(
        mut content: impl Read,
        beside: &[DigestAlgorithm],
        threads: Threads,
    ) -> std::io::Result<Self> {
        let mut digests = Digests::new(beside, threads);
        let mut buf = vec![0u8; READ_WINDOW];
        let mut bytes = 0u64;
        loop {
            match content.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    digests.write_all(&buf[..n])?;
                    bytes += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            bytes,
            taken: digests.finish(),
        })
    }

    /// The line recording it under `key`.
    fn line(&self, key: &str) -> String {
        let mut line = String::new();
        let mut o = Object::new(&mut line);
        let mut d = o.obj(key);
        d.u64("bytes", self.bytes);
        self.taken.fields(&mut d, "");
        d.end();
        o.end();
        line
    }
}

/// Where the lines go that come after the line of a run of bytes still being read.
///
/// They are held until the run is read to its end, and its line is then written before them.
struct Behind<'a, 'scope, W> {
    out: &'a mut W,
    /// What the run's line records it under.
    key: &'a str,
    run: Ahead<'scope>,
    /// The bytes held back.
    held: Vec<u8>,
}

/// How far the run has come.
enum Ahead<'scope> {
    /// A thread is reading it.
    Reading(ScopedJoinHandle<'scope, std::io::Result<ReadThrough>>),
    /// It is read, or it failed, and its line is yet to be written.
    Read(std::io::Result<ReadThrough>),
    /// Its line is written, and what was held back.
    Written,
}

impl<W: Write> Behind<'_, '_, W> {
    /// Hold `bytes` back, and answer whether there was room for them. The room is taken a
    /// mebibyte at a time, so what is held costs little more than its length.
    fn hold(&mut self, bytes: &[u8]) -> bool {
        const ROOM: usize = 1 << 20;
        let len = self.held.len() + bytes.len();
        if len > HELD_BACK {
            return false;
        }
        if len > self.held.capacity() && self.held.try_reserve_exact(bytes.len().max(ROOM)).is_err()
        {
            return false;
        }
        self.held.extend_from_slice(bytes);
        true
    }

    /// Wait for the run, and write its line and what was held back, where that is yet to be done.
    fn settle(&mut self) -> std::io::Result<()> {
        let read = match std::mem::replace(&mut self.run, Ahead::Written) {
            Ahead::Reading(reading) => reading
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Ahead::Read(read) => read,
            Ahead::Written => return Ok(()),
        };
        let mut line = read?.line(self.key);
        line.push('\n');
        self.out.write_all(line.as_bytes())?;
        self.out.write_all(&std::mem::take(&mut self.held))
    }
}

impl<W: Write> Write for Behind<'_, '_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ahead::Reading(reading) = &self.run
            && !reading.is_finished()
            && self.hold(bytes)
        {
            return Ok(bytes.len());
        }
        if let Err(e) = self.settle() {
            // Said here so that whoever is recording stops, and kept for the caller, whose
            // failure it is.
            let (kind, message) = crate::io::io_fault(&e);
            self.run = Ahead::Read(Err(e));
            return Err(std::io::Error::new(kind, message));
        }
        self.out.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.run {
            Ahead::Written => self.out.flush(),
            Ahead::Reading(_) | Ahead::Read(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Metadata;
    use crate::xattr::Xattr;

    fn file(path: &str, content: &[u8]) -> SourceEntry {
        SourceEntry::new(
            path,
            EntryKind::File(FileContent::Owned(content.to_vec())),
            Metadata::new(0o644, Timestamp::from_secs(1_700_000_000)),
        )
    }

    fn dir(path: &str) -> SourceEntry {
        SourceEntry::new(
            path,
            EntryKind::Directory,
            Metadata::new(0o755, Timestamp::from_secs(1_700_000_000)),
        )
    }

    /// A manifest held in memory.
    fn held() -> Manifest<Vec<u8>> {
        Manifest::new(Vec::new())
    }

    /// The text a manifest held in memory comes to.
    fn written(manifest: Manifest<Vec<u8>>) -> String {
        String::from_utf8(manifest.finish().unwrap()).unwrap()
    }

    /// The whole text of a small manifest, byte for byte. This is what pins the shape: a field
    /// renamed, moved or added fails here, beside the change to
    /// [`MANIFEST_SCHEMA_VERSION`] it calls for.
    #[test]
    fn a_manifest_is_its_lines_in_a_fixed_order() {
        let mut m = held();
        m.record(|o| o.strings("arguments", &["-t", "fat32"]))
            .unwrap();
        m.digest("image", &b"abc"[..]).unwrap();
        m.source(&[file("etc//hostname", b"box\n"), dir("/etc"), dir("/")])
            .unwrap();
        let version = env!("CARGO_PKG_VERSION");
        let times = "\"atime\":1700000000,\"atime_nanos\":0,\"ctime\":1700000000,\
                     \"ctime_nanos\":0,\"mtime\":1700000000,\"mtime_nanos\":0";
        assert_eq!(
            written(m),
            format!(
                "{{\"schema\":1,\"ferrosys\":\"{version}\"}}\n\
                 {{\"arguments\":[\"-t\",\"fat32\"]}}\n\
                 {{\"image\":{{\"bytes\":3,\"sha256\":\
                 \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"}}}}\n\
                 {{\"entry\":{{\"path\":\"/\",\"type\":\"directory\",\"mode\":493,\"uid\":0,\
                 \"gid\":0,{times},\"xattrs\":[]}}}}\n\
                 {{\"entry\":{{\"path\":\"/etc\",\"type\":\"directory\",\"mode\":493,\"uid\":0,\
                 \"gid\":0,{times},\"xattrs\":[]}}}}\n\
                 {{\"entry\":{{\"path\":\"/etc/hostname\",\"type\":\"file\",\"mode\":420,\
                 \"uid\":0,\"gid\":0,{times},\"size\":4,\"sha256\":\
                 \"9d8f48dbb150f0403fe850ddeace30e2844a311d05e9bd232c7a0e99388773d1\",\
                 \"xattrs\":[]}}}}\n"
            )
        );
    }

    /// Eight threads, whatever the machine has.
    fn eight() -> Threads {
        Threads::new(std::num::NonZeroUsize::new(8).unwrap())
    }

    #[test]
    fn a_source_is_recorded_the_same_on_any_number_of_threads() {
        // More entries than are read at once, and files on either side of a window's length.
        let mut entries: Vec<_> = (0..LISTED_AT_ONCE + 100)
            .map(|n| file(&format!("/d/{n:05}"), n.to_string().as_bytes()))
            .collect();
        for (name, len) in [("/a", 0), ("/z", READ_WINDOW), ("/m", 2 * READ_WINDOW + 3)] {
            entries.push(file(name, &vec![name.as_bytes()[1]; len]));
        }
        let of = |threads| {
            let mut m = held().threads(threads).digests([DigestAlgorithm::Md5]);
            m.source(&entries).unwrap();
            m.digest("image", &vec![9; READ_WINDOW * 2][..]).unwrap();
            written(m)
        };
        let alone = of(Threads::ONE);
        assert_eq!(alone.lines().count(), entries.len() + 2);
        assert!(alone == of(eight()));
    }

    #[test]
    fn the_first_entry_that_fails_is_the_one_named_on_any_number_of_threads() {
        // Files enough to be worth several threads, and two among them that hold no bytes.
        let mut entries: Vec<_> = (0..64)
            .map(|n| file(&format!("/{n:02}"), &[7; 100_000]))
            .collect();
        for n in [20, 40] {
            entries[n].kind = EntryKind::File(FileContent::Declared {
                len: 1,
                key: n as u64,
            });
        }
        for threads in [Threads::ONE, eight()] {
            let mut m = held().threads(threads);
            match m.source(&entries).unwrap_err() {
                ManifestError::Content { path, .. } => assert_eq!(path, b"/20"),
                other => panic!("{other}"),
            }
            // The lines before it are written, and none after.
            assert_eq!(written(m).lines().count(), 21);
        }
    }

    #[test]
    fn what_is_recorded_while_a_run_is_read_comes_after_its_line() {
        for threads in [Threads::ONE, eight()] {
            let mut m = held().threads(threads);
            let answered = m
                .digest_while("image", &b"abc"[..], |m| {
                    m.record(|o| o.str("then", "this")).unwrap();
                    7
                })
                .unwrap();
            assert_eq!(answered, 7);
            m.record(|o| o.str("last", "that")).unwrap();
            let mut plain = held();
            plain.digest("image", &b"abc"[..]).unwrap();
            plain.record(|o| o.str("then", "this")).unwrap();
            plain.record(|o| o.str("last", "that")).unwrap();
            assert_eq!(written(m), written(plain));
        }
    }

    /// A run of bytes that comes to its end, or to a failure, once it is let.
    struct Held(std::sync::mpsc::Receiver<std::io::Result<usize>>);

    impl Read for Held {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0.recv().unwrap_or(Ok(0))
        }
    }

    #[test]
    fn no_more_is_held_back_for_a_run_than_the_bound() {
        // The run ends only once the bound is all but reached, and what is recorded then goes on
        // past it.
        let (end, run) = std::sync::mpsc::channel();
        let line = "x".repeat(1 << 20);
        let mut m = held().threads(eight());
        m.digest_while("image", Held(run), |m| {
            for _ in 0..HELD_BACK / (1 << 20) - 1 {
                m.record(|o| o.str("line", &line)).unwrap();
            }
            end.send(Ok(0)).unwrap();
            for _ in 0..8 {
                m.record(|o| o.str("line", &line)).unwrap();
            }
        })
        .unwrap();
        let text = written(m);
        let mut lines = text.lines().skip(1);
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with("{\"image\":{\"bytes\":0,")
        );
        assert_eq!(lines.count(), HELD_BACK / (1 << 20) + 7);
    }

    #[test]
    fn a_run_that_does_not_read_is_the_failure_whatever_was_recorded_beside_it() {
        // On a thread of its own the run fails while lines are being held back, and what is
        // recording them is told.
        let (end, run) = std::sync::mpsc::channel();
        let mut m = held().threads(eight());
        let mut stopped = false;
        let failed = m
            .digest_while("image", Held(run), |m| {
                m.record(|o| o.str("then", "this")).unwrap();
                end.send(Err(std::io::ErrorKind::PermissionDenied.into()))
                    .unwrap();
                while m.record(|o| o.str("then", "this")).is_ok() {
                    std::thread::yield_now();
                }
                assert!(m.record(|o| o.str("then", "this")).is_err());
                stopped = true;
            })
            .unwrap_err();
        assert!(stopped);
        assert_eq!(failed.kind(), std::io::ErrorKind::PermissionDenied);
        // Its line is not written, and nothing that would come after it is.
        assert_eq!(written(m).lines().count(), 1);

        // On the calling thread it is read first, so nothing is recorded.
        let (end, run) = std::sync::mpsc::channel();
        end.send(Err(std::io::ErrorKind::PermissionDenied.into()))
            .unwrap();
        let mut m = held();
        m.digest_while("image", Held(run), |_| unreachable!("the run comes first"))
            .unwrap_err();
    }

    #[test]
    fn each_digest_asked_for_is_recorded_after_the_sha256() {
        // The algorithms as given, twice and out of order, are each once and in one order, and
        // the SHA-256 is recorded whether or not it is among them.
        let given = [
            DigestAlgorithm::Md5,
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Md5,
        ];
        let mut m = held().digests(given);
        m.digest("image", &b"abc"[..]).unwrap();
        let mut compressed = file("/hostname", b"box\n");
        compressed.darwin = Some(crate::source::Darwin {
            bsd_flags: 0x20,
            compressed: Some(crate::source::CompressedFile {
                header: vec![1],
                fork: Some(FileContent::Owned(b"abc".to_vec())),
            }),
        });
        m.source(&[compressed]).unwrap();
        let text = written(m);
        // Each the figure CPython's `hashlib` gives.
        let of = |before: &str, sha256, sha1, md5| {
            format!(
                "\"{before}sha256\":\"{sha256}\",\"{before}sha1\":\"{sha1}\",\
                 \"{before}md5\":\"{md5}\""
            )
        };
        let abc = |before| {
            of(
                before,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "a9993e364706816aba3e25717850c26c9cd0d89d",
                "900150983cd24fb0d6963f7d28e17f72",
            )
        };
        let content = of(
            "",
            "9d8f48dbb150f0403fe850ddeace30e2844a311d05e9bd232c7a0e99388773d1",
            "b62a974035b128f4005ffc66a8d62d585725378d",
            "19a86833023ec6d40d08fad62097ae5b",
        );
        let image = format!("{{\"image\":{{\"bytes\":3,{}}}}}\n", abc(""));
        assert!(text.contains(&image), "{text}");
        assert!(text.contains(&format!("\"size\":4,{content}")), "{text}");
        assert!(
            text.contains(&format!("\"fork_size\":3,{}", abc("fork_"))),
            "{text}"
        );

        // One that asks for the SHA-256 alone is the manifest that asks for none.
        let mut plain = held().digests([DigestAlgorithm::Sha256]);
        plain.digest("image", &b"abc"[..]).unwrap();
        let mut none = held();
        none.digest("image", &b"abc"[..]).unwrap();
        assert_eq!(written(plain), written(none));
    }

    #[test]
    fn the_order_a_source_gives_its_entries_in_is_not_recorded() {
        let entries = vec![
            dir("/"),
            dir("/a"),
            file("/a/x", b"1"),
            file("/b", b"2"),
            SourceEntry::new(
                "/a/y",
                EntryKind::HardLink {
                    target: b"a/x".to_vec(),
                },
                Metadata::new(0o644, Timestamp::from_secs(0)),
            ),
        ];
        let mut forward = held();
        forward.source(&entries).unwrap();
        let mut backward = held();
        let reversed: Vec<_> = entries.iter().rev().cloned().collect();
        backward.source(&reversed).unwrap();
        let forward = written(forward);
        assert_eq!(forward, written(backward));
        assert!(forward.contains("\"link\":\"/a/x\""));
    }

    #[test]
    fn each_line_that_differs_is_named_whole() {
        let of = |entries: &[SourceEntry]| {
            let mut m = held();
            m.source(entries).unwrap();
            written(m)
        };
        let recorded = of(&[dir("/"), file("/a", b"one"), file("/b", b"same")]);
        let compare = |entries: &[SourceEntry], recorded: &str| {
            let mut m = Manifest::new(ManifestCheck::new(recorded.as_bytes()).unwrap());
            m.source(entries).unwrap();
            m.finish().unwrap().finish().unwrap()
        };

        let same = [file("/b", b"same"), file("/a", b"one"), dir("/")];
        assert!(compare(&same, &recorded).is_empty());
        // Line endings a checkout converted compare as written.
        assert!(compare(&same, &recorded.replace('\n', "\r\n")).is_empty());

        let changed = [dir("/"), file("/a", b"two"), file("/b", b"same")];
        let differences = compare(&changed, &recorded);
        assert_eq!(differences.removed.len(), 1);
        assert_eq!(differences.added.len(), 1);
        assert!(differences.removed[0].starts_with("{\"entry\":{\"path\":\"/a\""));
        assert!(differences.added[0].starts_with("{\"entry\":{\"path\":\"/a\""));

        // A line held twice where the other holds it once is one line unmatched.
        let doubled = format!("{recorded}{}\n", recorded.lines().last().unwrap());
        let differences = compare(&same, &doubled);
        assert_eq!((differences.removed.len(), differences.added.len()), (1, 0));
    }

    #[test]
    fn a_line_that_does_not_write_is_no_fault_of_an_entry() {
        /// Room for a few bytes, and then for none.
        struct Full(usize);
        impl Write for Full {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let n = bytes.len().min(self.0);
                self.0 -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let err = Manifest::new(Full(40)).source(&[dir("/")]).unwrap_err();
        assert!(matches!(err, ManifestError::Write { .. }), "{err:?}");
        // One nothing was recorded in is its first line, which has to write too.
        assert!(Manifest::new(Full(4)).finish().is_err());
        assert_eq!(written(held()), first_line());
    }

    #[test]
    fn a_named_source_names_itself_on_each_line() {
        let mut m = held();
        m.source(&[dir("/")]).unwrap();
        m.source_named("volume 2", &[dir("/")]).unwrap();
        let text = written(m);
        let entries: Vec<&str> = text.lines().filter(|l| l.contains("entry")).collect();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].starts_with("{\"entry\":{\"path\":\"/\""));
        assert!(entries[1].starts_with("{\"entry\":{\"source\":\"volume 2\",\"path\":\"/\""));
    }

    #[test]
    fn what_an_entry_carries_beside_its_kind_is_recorded() {
        let mut device = SourceEntry::new(
            "/dev/null",
            EntryKind::CharDevice { major: 1, minor: 3 },
            Metadata::new(0o666, Timestamp::from_secs(-1))
                .owned_by(0, 5)
                .with_birth_time(Timestamp { secs: 7, nanos: 9 }),
        );
        device.xattrs = vec![Xattr {
            name: b"user.k".to_vec(),
            value: vec![0xff, 0x00],
        }];
        let link = SourceEntry::new(
            "/l",
            EntryKind::Symlink(b"/dev/null".to_vec()),
            Metadata::new(0o777, Timestamp::from_secs(0)),
        );
        let mut m = held();
        m.source(&[device, link]).unwrap();
        let text = written(m);
        assert!(text.contains("\"type\":\"char_device\""), "{text}");
        assert!(text.contains("\"major\":1,\"minor\":3"), "{text}");
        assert!(text.contains("\"mtime\":-1"), "{text}");
        assert!(text.contains("\"btime\":7,\"btime_nanos\":9"), "{text}");
        assert!(text.contains("\"gid\":5"), "{text}");
        assert!(text.contains("\"value_hex\":\"ff00\""), "{text}");
        assert!(text.contains("\"target\":\"/dev/null\""), "{text}");
    }

    #[test]
    fn a_file_declared_by_its_length_alone_has_no_content_to_record() {
        let declared = SourceEntry::new(
            "/big",
            EntryKind::File(FileContent::Declared { len: 10, key: 1 }),
            Metadata::new(0o644, Timestamp::from_secs(0)),
        );
        let err = held().source(&[declared]).unwrap_err();
        assert!(
            matches!(&err, ManifestError::Content { path, .. } if path == b"/big"),
            "{err:?}"
        );
    }

    #[test]
    fn content_longer_than_one_window_is_read_whole() {
        let big: Vec<u8> = (0..READ_WINDOW * 2 + 5).map(|i| (i % 251) as u8).collect();
        let mut m = held();
        m.source(&[file("/big", &big)]).unwrap();
        let mut whole = Digest::new(DigestAlgorithm::Sha256);
        whole.write_all(&big).unwrap();
        assert!(written(m).contains(&hex(&whole.finish())));
        let mut image = held();
        image.digest("image", big.as_slice()).unwrap();
        let image = written(image);
        assert_eq!(image.lines().count(), 2);
        assert!(image.contains(&format!("\"bytes\":{}", big.len())));
    }
}
