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
//! The text is one JSON object a line. Two runs that made the same image from the same source
//! and recorded the same requests write the same text, so [`Manifest::compare`] holds a
//! manifest to a recorded one line by line, and each line that differs is a whole record a
//! person can read: an entry, the image, or a request.

use std::collections::BTreeMap;
use std::io::Read;

use crate::digest::Sha256;
use crate::escape::{hex, printable};
use crate::fidelity::{Direction, FidelityReport, Property, Synthesis};
use crate::image_source::{Gathered, gather};
use crate::json::Object;
use crate::source::{EntryKind, FileContent, SourceEntry};
use crate::time::Timestamp;
use crate::tree::{FsTree, Part, TreeError, write_part};

/// The version of a manifest's shape, carried as `schema` on its first line.
///
/// It names the shape of the text [`Manifest`] writes, and moves when that shape does,
/// independently of the crate's own version, which the same line also carries.
pub const MANIFEST_SCHEMA_VERSION: u64 = 1;

/// The most bytes a manifest reads at once, of a file's content or of an image.
const READ_WINDOW: usize = 1 << 20;

/// A record of an image and what it was made from, one JSON object a line.
///
/// The lines are, in order:
///
/// - `{"schema":1,"ferrosys":"<version>"}`: the shape's version and the crate's.
/// - Each line a caller adds with [`record`](Self::record) or [`digest`](Self::digest), in
///   the order added. `{"image":{"bytes":…,"sha256":"…"}}` is the one a format records.
/// - `{"entry":{…}}` for each entry of each source given to [`source`](Self::source) or
///   [`source_named`](Self::source_named), and of each tree given to [`tree`](Self::tree): the
///   unnamed ones' first and then each named one's by name, each in path order.
///
/// An entry records its path from the root, with one separator between components and one in
/// front; its `type`; its `mode`, `uid` and `gid`; each time as whole seconds and
/// nanoseconds (`mtime` and `mtime_nanos`), the birth time where the source states one; and
/// its `xattrs`, each a `name` and a `value`. A file adds its `size` and the `sha256` of its
/// content, a symbolic link its `target`, a hard link the path it `link`s to, and a device
/// its `major` and `minor` numbers. An entry carrying what a Darwin filesystem records adds
/// its `bsd_flags`, and a compressed form's header and the length and SHA-256 of its fork. A
/// name that is not text is written as text with a `_hex` field beside it holding the bytes.
///
/// An entry of a tree an image holds says what of it the image did not: `synthesized` names
/// each property the reader filled from the caller's [`Synthesis`], in the words
/// [`Property::key`] gives, and `read_past` is `true` where the reader went on past a deviation
/// from the format to reach the entry or to read it. Each is absent where it says nothing, so
/// an entry an image holds whole and records every property of is the line its source would
/// write.
///
/// ```
/// # use ferrosys::{EntryKind, FileContent, Manifest, Metadata, SourceEntry, Timestamp};
/// let entries = vec![SourceEntry::new(
///     "/hello",
///     EntryKind::File(FileContent::Owned(b"hi\n".to_vec())),
///     Metadata::new(0o644, Timestamp::from_secs(1_700_000_000)),
/// )];
/// let mut manifest = Manifest::new();
/// manifest.source(&entries)?;
/// # let image: &[u8] = &[];
/// manifest.digest("image", image)?;
/// let text = manifest.text();
/// assert!(manifest.compare(&text).is_empty());
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Manifest {
    /// The lines a caller added, in order.
    records: Vec<String>,
    /// One line for each entry of each source, by the source's name and then the entry's
    /// path: the unnamed source first.
    entries: BTreeMap<(Option<String>, Vec<u8>), Vec<String>>,
}

impl Manifest {
    /// A manifest holding its first line alone.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a line of the caller's own, the object `build` fills.
    ///
    /// The object should lead with a key no other line does, which says what the line
    /// records: `{"arguments":[…]}`, say.
    pub fn record(&mut self, build: impl FnOnce(&mut Object<'_>)) {
        let mut line = String::new();
        let mut o = Object::new(&mut line);
        build(&mut o);
        o.end();
        self.records.push(line);
    }

    /// Add a line recording the length and SHA-256 of what `content` reads to its end, under
    /// `key`: `{"<key>":{"bytes":…,"sha256":"…"}}`.
    ///
    /// # Errors
    ///
    /// What reading `content` fails with.
    pub fn digest(&mut self, key: &str, mut content: impl Read) -> std::io::Result<()> {
        let mut digest = Sha256::new();
        let mut buf = vec![0u8; READ_WINDOW];
        let mut bytes = 0u64;
        loop {
            match content.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    digest.update(&buf[..n]);
                    bytes += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let sha256 = hex(&digest.finish());
        self.record(|o| {
            let mut d = o.obj(key);
            d.u64("bytes", bytes);
            d.str("sha256", &sha256);
            d.end();
        });
        Ok(())
    }

    /// Add a line for each of `entries`, in path order, reading each file's content to take
    /// its SHA-256.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Content`] for the first entry whose content does not read, a file
    /// declared by its length alone among them.
    pub fn source(&mut self, entries: &[SourceEntry]) -> Result<(), ManifestError> {
        self.list(None, entries)
    }

    /// Add a line for each of `entries`, as [`source`](Self::source) does, with each line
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
        for entry in entries {
            let recorded = Recorded::of(entry)?;
            self.add(name, entry, &recorded);
        }
        Ok(())
    }

    /// Add a line for each entry `tree` holds, as an extraction writes the tree out: the root,
    /// as `/`, and every entry below it, a second name for a node as a link to the first. An ext
    /// filesystem's `/lost+found` is not among them where it is an empty directory, which the
    /// format makes for itself.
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
    /// or a read of a file reports.
    pub fn tree<T: FsTree>(
        &mut self,
        tree: &mut T,
        synthesis: &Synthesis,
    ) -> Result<FidelityReport, TreeError> {
        let mut fidelity = FidelityReport::new();
        gather(tree, synthesis, |tree, gathered| -> Result<(), TreeError> {
            let Gathered {
                entry,
                file,
                synthesized,
                mut read_past,
            } = gathered;
            let mut recorded = Recorded::default();
            if let Some(file) = file {
                let mut content = Sha256::new();
                read_past |= write_part(tree, &file.node, Part::Content, file.len, &mut content)?;
                recorded.content = Some((file.len, content.finish()));
                if let Some(len) = file.fork {
                    let mut fork = Sha256::new();
                    read_past |= write_part(tree, &file.node, Part::Fork, len, &mut fork)?;
                    recorded.fork = Some((len, fork.finish()));
                }
            }
            if read_past {
                fidelity.note_read_past(&entry.path);
            }
            for &property in &synthesized {
                fidelity.record(Direction::Synthesized, &entry.path, property);
            }
            recorded.synthesized = synthesized;
            recorded.read_past = read_past;
            self.add(None, &entry, &recorded);
            Ok(())
        })?;
        fidelity.note_reader(tree.passed_deviations());
        Ok(fidelity)
    }

    /// Add the line recording `entry`, in the source `name` where one is named.
    fn add(&mut self, name: Option<&str>, entry: &SourceEntry, recorded: &Recorded) {
        let path = rooted(&entry.path);
        let line = entry_line(name, &path, entry, recorded);
        self.entries
            .entry((name.map(str::to_string), path))
            .or_default()
            .push(line);
    }

    /// The manifest's text: every line, each ending in a newline.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::new();
        let mut o = Object::new(&mut out);
        o.u64("schema", MANIFEST_SCHEMA_VERSION);
        o.str("ferrosys", env!("CARGO_PKG_VERSION"));
        o.end();
        out.push('\n');
        for line in self.records.iter().chain(self.entries.values().flatten()) {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// The lines that differ between `recorded`, a manifest's text, and this one.
    ///
    /// Each line is compared whole, as text: a line `recorded` holds that this one does not is
    /// [`removed`](ManifestDifferences::removed), and one this one holds that `recorded` does
    /// not is [`added`](ManifestDifferences::added). A line ending in a carriage return
    /// compares as the line without it, and an empty line is no line, so a manifest that
    /// passed through a checkout converting line endings compares as written.
    #[must_use]
    pub fn compare(&self, recorded: &str) -> ManifestDifferences {
        let text = self.text();
        let ours: Vec<&str> = lines(&text).collect();
        let theirs: Vec<&str> = lines(recorded).collect();
        ManifestDifferences {
            removed: unmatched(&theirs, &ours),
            added: unmatched(&ours, &theirs),
        }
    }
}

/// What differs between two manifests, line by line: what [`Manifest::compare`] answers.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ManifestDifferences {
    /// The lines of the recorded manifest the compared one does not hold, in the recorded
    /// one's order.
    pub removed: Vec<String>,
    /// The lines of the compared manifest the recorded one does not hold, in its order.
    pub added: Vec<String>,
}

impl ManifestDifferences {
    /// Whether the two manifests hold the same lines.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty() && self.added.is_empty()
    }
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
}

/// The lines of `text` a comparison takes: without a carriage return before the newline, and
/// without the empty ones.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.is_empty())
}

/// The lines of `these` that `those` does not hold, counting each line as often as it
/// appears: a line `these` holds twice and `those` once is one line unmatched.
fn unmatched(these: &[&str], those: &[&str]) -> Vec<String> {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for line in those {
        *counts.entry(line).or_default() += 1;
    }
    let mut out = Vec::new();
    for line in these {
        match counts.get_mut(line) {
            Some(n) if *n > 0 => *n -= 1,
            _ => out.push((*line).to_string()),
        }
    }
    out
}

/// `path` from the root: its components joined by one separator, with one in front.
fn rooted(path: &[u8]) -> Vec<u8> {
    let mut out = vec![b'/'];
    out.extend(crate::path::canonical_key(path));
    out
}

/// What an entry's line records beside the entry itself: what its content and its fork hold,
/// read by whoever gave the entry, and what of it the image did not hold.
#[derive(Default)]
struct Recorded {
    /// A regular file's length and the SHA-256 of its content.
    content: Option<(u64, [u8; 32])>,
    /// The length and SHA-256 of the resource fork a compressed file is stored in.
    fork: Option<(u64, [u8; 32])>,
    /// The properties a reader filled in rather than read.
    synthesized: Vec<Property>,
    /// Whether a reader went on past a deviation to reach the entry or to read it.
    read_past: bool,
}

impl Recorded {
    /// What a source's `entry` holds, read from the content it gives.
    fn of(entry: &SourceEntry) -> Result<Self, ManifestError> {
        let unread = |e: std::io::Error| ManifestError::Content {
            path: entry.path.clone(),
            kind: e.kind(),
            message: e.to_string(),
        };
        let mut recorded = Self::default();
        if let EntryKind::File(content) = &entry.kind {
            recorded.content = Some((content.len(), content_sha256(content).map_err(unread)?));
        }
        if let Some(fork) = entry
            .darwin
            .as_ref()
            .and_then(|darwin| darwin.compressed.as_ref())
            .and_then(|form| form.fork.as_ref())
        {
            recorded.fork = Some((fork.len(), content_sha256(fork).map_err(unread)?));
        }
        Ok(recorded)
    }
}

/// The line recording `entry`, at `path` from the root, in the source `name` where one is
/// named, with what `recorded` holds of it.
fn entry_line(name: Option<&str>, path: &[u8], entry: &SourceEntry, recorded: &Recorded) -> String {
    let mut line = String::new();
    let mut o = Object::new(&mut line);
    let mut x = o.obj("entry");
    if let Some(name) = name {
        x.str("source", name);
    }
    x.bytes("path", path);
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
            if let Some((size, sha256)) = recorded.content {
                x.u64("size", size);
                x.str("sha256", &hex(&sha256));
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
            if let Some((size, sha256)) = recorded.fork {
                c.u64("fork_size", size);
                c.str("fork_sha256", &hex(&sha256));
            }
            c.end();
        }
    }
    if !recorded.synthesized.is_empty() {
        let keys: Vec<&str> = recorded.synthesized.iter().map(|p| p.key()).collect();
        x.strings("synthesized", &keys);
    }
    if recorded.read_past {
        x.bool("read_past", true);
    }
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

/// The SHA-256 of a file's content, read a window at a time.
fn content_sha256(content: &FileContent) -> std::io::Result<[u8; 32]> {
    let len = content.len();
    let mut buf = vec![0u8; usize::try_from(len).unwrap_or(usize::MAX).min(READ_WINDOW)];
    let mut digest = Sha256::new();
    let mut at = 0u64;
    while at < len {
        let n = usize::try_from(len - at)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        content.read_at(at, &mut buf[..n])?;
        digest.update(&buf[..n]);
        at += n as u64;
    }
    Ok(digest.finish())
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

    /// The whole text of a small manifest, byte for byte. This is what pins the shape: a field
    /// renamed, moved or added fails here, beside the change to
    /// [`MANIFEST_SCHEMA_VERSION`] it calls for.
    #[test]
    fn a_manifest_is_its_lines_in_a_fixed_order() {
        let mut m = Manifest::new();
        m.record(|o| o.strings("arguments", &["-t", "fat32"]));
        m.digest("image", &b"abc"[..]).unwrap();
        m.source(&[file("etc//hostname", b"box\n"), dir("/etc"), dir("/")])
            .unwrap();
        let version = env!("CARGO_PKG_VERSION");
        let times = "\"atime\":1700000000,\"atime_nanos\":0,\"ctime\":1700000000,\
                     \"ctime_nanos\":0,\"mtime\":1700000000,\"mtime_nanos\":0";
        assert_eq!(
            m.text(),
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
                 \"{}\",\"xattrs\":[]}}}}\n",
                hex(&crate::digest::Sha256::finish({
                    let mut d = Sha256::new();
                    d.update(b"box\n");
                    d
                }))
            )
        );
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
        let mut forward = Manifest::new();
        forward.source(&entries).unwrap();
        let mut backward = Manifest::new();
        let reversed: Vec<_> = entries.iter().rev().cloned().collect();
        backward.source(&reversed).unwrap();
        assert_eq!(forward.text(), backward.text());
        assert!(forward.text().contains("\"link\":\"/a/x\""));
    }

    #[test]
    fn each_line_that_differs_is_named_whole() {
        let mut recorded = Manifest::new();
        recorded
            .source(&[dir("/"), file("/a", b"one"), file("/b", b"same")])
            .unwrap();
        let recorded = recorded.text();

        let mut same = Manifest::new();
        same.source(&[file("/b", b"same"), file("/a", b"one"), dir("/")])
            .unwrap();
        assert!(same.compare(&recorded).is_empty());
        // Line endings a checkout converted compare as written.
        assert!(same.compare(&recorded.replace('\n', "\r\n")).is_empty());

        let mut changed = Manifest::new();
        changed
            .source(&[dir("/"), file("/a", b"two"), file("/b", b"same")])
            .unwrap();
        let differences = changed.compare(&recorded);
        assert_eq!(differences.removed.len(), 1);
        assert_eq!(differences.added.len(), 1);
        assert!(differences.removed[0].starts_with("{\"entry\":{\"path\":\"/a\""));
        assert!(differences.added[0].starts_with("{\"entry\":{\"path\":\"/a\""));

        // A line held twice where the other holds it once is one line unmatched.
        let doubled = format!("{recorded}{}\n", recorded.lines().last().unwrap());
        let differences = same.compare(&doubled);
        assert_eq!((differences.removed.len(), differences.added.len()), (1, 0));
    }

    #[test]
    fn a_named_source_names_itself_on_each_line() {
        let mut m = Manifest::new();
        m.source(&[dir("/")]).unwrap();
        m.source_named("volume 2", &[dir("/")]).unwrap();
        let text = m.text();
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
        let mut m = Manifest::new();
        m.source(&[device, link]).unwrap();
        let text = m.text();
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
        let err = Manifest::new().source(&[declared]).unwrap_err();
        assert!(
            matches!(&err, ManifestError::Content { path, .. } if path == b"/big"),
            "{err:?}"
        );
    }

    #[test]
    fn content_longer_than_one_window_is_read_whole() {
        let big: Vec<u8> = (0..READ_WINDOW * 2 + 5).map(|i| (i % 251) as u8).collect();
        let mut m = Manifest::new();
        m.source(&[file("/big", &big)]).unwrap();
        let mut whole = Sha256::new();
        whole.update(&big);
        assert!(m.text().contains(&hex(&whole.finish())));
        let mut image = Manifest::new();
        image.digest("image", big.as_slice()).unwrap();
        assert_eq!(image.records.len(), 1);
        assert!(image.records[0].contains(&format!("\"bytes\":{}", big.len())));
    }
}
