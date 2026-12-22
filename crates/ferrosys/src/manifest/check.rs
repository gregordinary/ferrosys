//! Holding a manifest to a recorded one, as it is written.
//!
//! Two manifests of one thing hold the same lines in the same order, so the two are read side
//! by side, and a line that is the same in both is done with at once. A line that is not may
//! still be in the other further on, so it is kept until it is met there: by its SHA-256, which
//! is one size however long the line, and by its text while there is room for it, so a line in
//! neither place is named whole.

use std::collections::HashMap;
use std::io::{BufRead, ErrorKind, Read as _, Write};

use crate::digest::{Digest, DigestAlgorithm};

/// How much of a recorded manifest is looked through for its first line, which is a few dozen
/// bytes long.
const FIRST_LINE: u64 = 4096;

/// A recorded manifest, and what another written into it differs in.
///
/// It is what a [`Manifest`](super::Manifest) is written to, in place of a file:
/// [`finish`](Self::finish) answers the lines that differ. Each line is compared whole, as
/// bytes. A line ending in a carriage return compares as the line without it, and an empty line
/// is no line, so a manifest that passed through a checkout converting line endings compares as
/// written. Two manifests that hold the same lines in another order are the same.
///
/// Neither manifest is held in memory. What is kept is a digest of each line one holds and the
/// other has not yet shown, and the text of as many of them as
/// [`MAX_TEXT`](ManifestDifferences::MAX_TEXT) leaves room for.
#[derive(Debug)]
pub struct ManifestCheck<R> {
    recorded: R,
    /// The recorded manifest's first line, until the other's is written.
    first: Option<Vec<u8>>,
    /// Whether a version of the crate other than the recorded one is no difference.
    any_version: bool,
    /// The line being written, as far as it has come.
    line: Vec<u8>,
    /// Each line one manifest holds and the other has not shown, by its SHA-256.
    unmatched: HashMap<[u8; 32], Unmatched>,
    /// How many lines were kept, which numbers each by when it was met.
    met: u64,
    /// The bytes of text the kept lines take.
    held: usize,
    recorded_version: Option<String>,
}

/// A line one manifest holds more often than the other has shown it.
#[derive(Debug)]
struct Unmatched {
    /// Whether the recorded manifest is the one that holds it.
    recorded: bool,
    /// How many times more.
    times: u64,
    /// When it was first met.
    met: u64,
    /// Its text, where there was room for it.
    text: Option<Box<[u8]>>,
}

impl<R: BufRead> ManifestCheck<R> {
    /// A check against the manifest `recorded` reads, whose first line is read here.
    ///
    /// # Errors
    ///
    /// What reading it fails with, and [`ErrorKind::InvalidData`] where it does not open as a
    /// manifest does.
    pub fn new(mut recorded: R) -> std::io::Result<Self> {
        let first = next_line(&mut recorded.by_ref().take(FIRST_LINE))?;
        let Some(first) = first.filter(|line| Opening::of(line).is_some()) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "not a manifest: a manifest opens with a line naming its schema",
            ));
        };
        Ok(Self {
            recorded,
            first: Some(first),
            any_version: false,
            line: Vec::new(),
            unmatched: HashMap::new(),
            met: 0,
            held: 0,
            recorded_version: None,
        })
    }

    /// Let the recorded manifest be one another version of this crate wrote.
    ///
    /// The two are then compared by their schema and by every line after the first, and a
    /// version that differs is [`recorded_version`](ManifestDifferences::recorded_version), which
    /// is no difference. Where the version is part of what was asked for, as it is of an image
    /// written over again, it is left to be one.
    #[must_use]
    pub const fn any_version(mut self) -> Self {
        self.any_version = true;
        self
    }

    /// Read the recorded manifest to its end, and answer what differs.
    ///
    /// # Errors
    ///
    /// What reading it fails with.
    pub fn finish(mut self) -> std::io::Result<ManifestDifferences> {
        if !self.line.is_empty() {
            self.end_line()?;
        }
        while let Some(line) = self.next_recorded()? {
            self.keep(true, &line);
        }
        let mut differences = ManifestDifferences {
            recorded_version: self.recorded_version,
            ..ManifestDifferences::default()
        };
        let mut left = ManifestDifferences::MAX_TEXT;
        let mut unmatched: Vec<Unmatched> = self.unmatched.into_values().collect();
        unmatched.sort_unstable_by_key(|line| line.met);
        for line in unmatched {
            let (named, more) = if line.recorded {
                (&mut differences.removed, &mut differences.more_removed)
            } else {
                (&mut differences.added, &mut differences.more_added)
            };
            let mut times = line.times;
            if let Some(text) = line.text {
                while times > 0 && text.len() <= left {
                    left -= text.len();
                    times -= 1;
                    named.push(String::from_utf8_lossy(&text).into_owned());
                }
            }
            *more += times;
        }
        Ok(differences)
    }

    /// The recorded manifest's next line.
    fn next_recorded(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.first.take() {
            Some(first) => Ok(Some(first)),
            None => next_line(&mut self.recorded),
        }
    }

    /// Hold the line that was written to the next recorded one.
    fn end_line(&mut self) -> std::io::Result<()> {
        let mut line = std::mem::take(&mut self.line);
        if trim(&mut line) {
            let first = self.first.is_some();
            match self.next_recorded()? {
                Some(recorded) if recorded == line => {}
                Some(recorded) if first && self.any_version && self.versions(&recorded, &line) => {}
                recorded => {
                    if let Some(recorded) = recorded {
                        self.keep(true, &recorded);
                    }
                    self.keep(false, &line);
                }
            }
        }
        // The buffer serves the next line.
        line.clear();
        self.line = line;
        Ok(())
    }

    /// Whether `recorded` and `line` open two manifests of one schema that two versions wrote,
    /// noting the recorded one's.
    fn versions(&mut self, recorded: &[u8], line: &[u8]) -> bool {
        let (Some(theirs), Some(ours)) = (Opening::of(recorded), Opening::of(line)) else {
            return false;
        };
        match (theirs.version, ours.version) {
            (Some(version), Some(_)) if theirs.schema == ours.schema => {
                self.recorded_version = Some(version.to_string());
                true
            }
            _ => false,
        }
    }

    /// Match `line`, of the recorded manifest where `recorded` says, with one the other was
    /// found to hold, or keep it until the other shows it.
    fn keep(&mut self, recorded: bool, line: &[u8]) {
        let mut digest = Digest::new(DigestAlgorithm::Sha256);
        digest.write_all(line).expect("a digest takes every write");
        let key: [u8; 32] = digest.finish().try_into().expect("a SHA-256 is 32 bytes");
        if let Some(kept) = self.unmatched.get_mut(&key) {
            if kept.recorded == recorded {
                kept.times += 1;
            } else if kept.times > 1 {
                kept.times -= 1;
            } else {
                self.held -= kept.text.as_ref().map_or(0, |text| text.len());
                self.unmatched.remove(&key);
            }
            return;
        }
        let room = ManifestDifferences::MAX_TEXT - self.held;
        let text: Option<Box<[u8]>> = (line.len() <= room).then(|| Box::from(line));
        self.held += text.as_ref().map_or(0, |text| text.len());
        self.met += 1;
        let kept = Unmatched {
            recorded,
            times: 1,
            met: self.met,
            text,
        };
        self.unmatched.insert(key, kept);
    }
}

/// Each line written is held to the recorded manifest as it ends.
impl<R: BufRead> Write for ManifestCheck<R> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(at) => {
                self.line.extend_from_slice(&bytes[..at]);
                self.end_line()?;
                Ok(at + 1)
            }
            None => {
                self.line.extend_from_slice(bytes);
                Ok(bytes.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a manifest's first line says.
struct Opening<'a> {
    schema: &'a str,
    /// The crate's version, where the line is one this version of the schema writes.
    version: Option<&'a str>,
}

impl<'a> Opening<'a> {
    /// What `line` says, where it is an object that opens with a schema's number.
    fn of(line: &'a [u8]) -> Option<Self> {
        let rest = std::str::from_utf8(line)
            .ok()?
            .strip_prefix("{\"schema\":")?;
        let end = rest.find(|c: char| !c.is_ascii_digit())?;
        let (schema, rest) = rest.split_at(end);
        if schema.is_empty() || !rest.starts_with([',', '}']) {
            return None;
        }
        let version = rest
            .strip_prefix(",\"ferrosys\":\"")
            .and_then(|rest| rest.strip_suffix("\"}"))
            .filter(|version| !version.contains(['"', '\\']));
        Some(Self { schema, version })
    }
}

/// The next line `text` reads that is one, without what ends it, or `None` at its end.
fn next_line(text: &mut impl BufRead) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    while text.read_until(b'\n', &mut line)? > 0 {
        if line.ends_with(b"\n") {
            line.pop();
        }
        if trim(&mut line) {
            return Ok(Some(line));
        }
        line.clear();
    }
    Ok(None)
}

/// Take a carriage return off the end of `line`, and answer whether it is a line at all, which
/// an empty one is not.
fn trim(line: &mut Vec<u8>) -> bool {
    if line.ends_with(b"\r") {
        line.pop();
    }
    !line.is_empty()
}

/// What differs between two manifests, line by line: what [`ManifestCheck::finish`] answers.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ManifestDifferences {
    /// The lines of the recorded manifest the other does not hold, in the recorded one's order.
    ///
    /// A recorded manifest is whatever its file holds, so a line may hold anything a terminal
    /// acts on. A byte in one that is not UTF-8 is `U+FFFD` here.
    pub removed: Vec<String>,
    /// The lines the other holds that the recorded one does not, in its order.
    pub added: Vec<String>,
    /// How many more lines [`removed`](Self::removed) would hold with room for them.
    pub more_removed: u64,
    /// How many more lines [`added`](Self::added) would hold with room for them.
    pub more_added: u64,
    /// The version of this crate that wrote the recorded manifest, where it is another than
    /// this one and the check was asked to [let it be](ManifestCheck::any_version). It is not
    /// counted as a difference.
    pub recorded_version: Option<String>,
}

impl ManifestDifferences {
    /// The most bytes of text [`removed`](Self::removed) and [`added`](Self::added) hold
    /// between them. A line past it is counted.
    pub const MAX_TEXT: usize = 1 << 20;

    /// Whether the two manifests hold the same lines.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.lines() == 0
    }

    /// How many lines differ, on either side, those named and those counted.
    #[must_use]
    pub const fn lines(&self) -> u64 {
        self.removed.len() as u64 + self.added.len() as u64 + self.more_removed + self.more_added
    }
}

#[cfg(test)]
mod tests {
    use super::super::first_line;
    use super::*;

    /// What a manifest of `lines` after its first differs in from a recorded one of `recorded`
    /// after its own.
    fn between(recorded: &[&str], lines: &[&str]) -> ManifestDifferences {
        let text = |lines: &[&str]| format!("{}{}\n", first_line(), lines.join("\n"));
        let recorded = text(recorded);
        let mut check = ManifestCheck::new(recorded.as_bytes()).expect("a manifest");
        check.write_all(text(lines).as_bytes()).expect("write");
        check.finish().expect("read")
    }

    #[test]
    fn each_line_one_holds_and_the_other_does_not_is_named_in_order() {
        // One line in, one out, and one changed: the lines after each are matched though the
        // two are out of step.
        let d = between(&["a", "b", "c", "d", "e"], &["a", "c", "x", "D", "e", "f"]);
        assert_eq!(d.removed, ["b", "d"]);
        assert_eq!(d.added, ["x", "D", "f"]);
        assert_eq!((d.more_removed, d.more_added, d.lines()), (0, 0, 5));
        // Another order is no difference, nor is a carriage return, nor an empty line.
        assert!(between(&["a", "b", "c"], &["c", "a", "b"]).is_empty());
        assert!(between(&["a\r", "", "b\r"], &["a", "b"]).is_empty());
        // A line held twice where the other holds it once is one line.
        assert_eq!(between(&["a", "a"], &["a"]).removed, ["a"]);
        assert_eq!(between(&["b", "a"], &["a", "a", "b"]).added, ["a"]);
    }

    #[test]
    fn what_a_check_holds_is_bounded_and_the_rest_is_counted() {
        let long = "x".repeat(ManifestDifferences::MAX_TEXT / 4 - 8);
        let lines: Vec<String> = (0..9).map(|n| format!("{n:08}{long}")).collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let d = between(&[], &lines);
        assert_eq!((d.added.len(), d.more_added, d.lines()), (4, 5, 9));
        // A line that is matched after all gives its room back, and one kept by its digest alone
        // is matched as any other is.
        let mut turned = lines.clone();
        turned.rotate_left(5);
        assert!(between(&lines, &turned).is_empty());
    }

    #[test]
    fn a_version_is_a_difference_unless_the_check_is_told_otherwise() {
        let first = "{\"schema\":1,\"ferrosys\":\"0.0.0\"}";
        let recorded = format!("{first}\nsame\n");
        let ours = format!("{}same\n", first_line());
        let mut whole = ManifestCheck::new(recorded.as_bytes()).expect("a manifest");
        whole.write_all(ours.as_bytes()).expect("write");
        let d = whole.finish().expect("read");
        assert_eq!(d.removed, [first]);
        assert_eq!(d.added, [first_line().trim_end()]);
        assert_eq!(d.recorded_version, None);

        let any = |recorded: &str| {
            let mut check = ManifestCheck::new(recorded.as_bytes())
                .expect("a manifest")
                .any_version();
            check.write_all(ours.as_bytes()).expect("write");
            check.finish().expect("read")
        };
        let d = any(&recorded);
        assert!(d.is_empty(), "{d:?}");
        assert_eq!(d.recorded_version.as_deref(), Some("0.0.0"));
        // The version this one is says nothing, and another schema is a difference.
        assert_eq!(any(&ours), ManifestDifferences::default());
        let d = any(&recorded.replace("\"schema\":1", "\"schema\":2"));
        assert_eq!((d.removed.len(), d.added.len()), (1, 1));
        assert_eq!(d.recorded_version, None);
    }

    #[test]
    fn a_file_that_opens_as_no_manifest_does_is_refused() {
        for text in [
            &b""[..],
            b"\n\n",
            b"{\"schema\":}\n",
            b"{\"schema\":1",
            b"{\"schema\":one}\n",
            b"\xef\xbb\xbf{\"schema\":1}\n",
            b"\x00\x01\x02",
        ] {
            let refused = ManifestCheck::new(text).expect_err("not a manifest");
            assert_eq!(refused.kind(), ErrorKind::InvalidData, "{text:?}");
        }
        // Its first line is looked for no further than one reaches.
        let mut endless = std::io::BufReader::new(std::io::repeat(b'{'));
        assert!(ManifestCheck::new(&mut endless).is_err());
        assert!(ManifestCheck::new(&b"\n{\"schema\":1}\n"[..]).is_ok());
    }
}
