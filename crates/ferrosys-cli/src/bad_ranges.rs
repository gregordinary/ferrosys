//! The list `--bad-ranges` names: which bytes of the image are not to be taken for the
//! medium's own, and what a run says of having read them.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use ferrosys::{BadRanges, BadRangesError, PassedDeviations, RangesMet};

use crate::Error;
use crate::render;

/// A list as one read of its file gave it, so what a manifest records of it is what the run
/// read by.
pub struct BadList {
    pub path: PathBuf,
    pub ranges: BadRanges,
    /// The file, whole.
    pub bytes: Vec<u8>,
}

/// A reader that keeps what passes through it.
struct Kept<R> {
    from: R,
    bytes: Vec<u8>,
}

impl<R: Read> Read for Kept<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.from.read(buf)?;
        self.bytes.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl BadList {
    /// The list at `path`. A line that is no range is an error naming it.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let file = File::open(path).map_err(|e| Error::io(path, e))?;
        let mut list = BufReader::new(Kept {
            from: file,
            bytes: Vec::new(),
        });
        let ranges = BadRanges::parse(&mut list).map_err(|e| match e {
            BadRangesError::Io { kind, message } => {
                Error::io(path, std::io::Error::new(kind, message))
            }
            source => Error::BadRanges {
                path: render::path(path),
                source,
            },
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            ranges,
            bytes: list.into_inner().bytes,
        })
    }

    /// Say, on the standard error, how much of the list the reads `passed` accounts for met.
    pub fn note(&self, passed: &PassedDeviations) {
        let (met, spared) = (passed.bad_bytes(), passed.spared_bytes());
        let given = match self.ranges.iter().count() {
            1 => "1 range".to_string(),
            n => format!("{n} ranges"),
        };
        let mut said = format!(
            "{}{} of the bytes listed were read",
            least(met),
            met.bytes()
        );
        if !spared.is_empty() {
            said.push_str(&format!(
                ", and another copy was read in place of {}{}",
                least(spared),
                spared.bytes()
            ));
        }
        noteln!(
            "{}: {} lists {given}: {said}",
            crate::args::TOOL,
            render::path(&self.path)
        );
    }
}

/// What goes in front of a count of what `met` holds, which is not all there was.
fn least(met: &RangesMet) -> &'static str {
    if met.has_more() { "at least " } else { "" }
}

/// How many parts of one file a line names before it counts the rest.
const NAMED_PARTS: usize = 4;

/// The line that names the parts of the file at `path` that came from bad ranges.
pub fn file_line(path: &[u8], ranges: &RangesMet) -> String {
    let mut parts: Vec<String> = ranges
        .iter()
        .take(NAMED_PARTS)
        .map(|range| {
            format!(
                "{} bytes at {} ({})",
                range.length,
                range.offset,
                render::printable(range.why.as_bytes())
            )
        })
        .collect();
    let rest = ranges.len() - parts.len();
    if parts.is_empty() {
        // The run holds no part of this one, having held as many of others as it holds.
        parts.push("parts that a manifest names".to_string());
    } else if rest > 0 {
        parts.push(format!("and {}{rest} more parts", least(ranges)));
    } else if ranges.has_more() {
        parts.push("and more parts".to_string());
    }
    format!(
        "{}: {}: read from bad ranges: {}",
        crate::args::TOOL,
        render::printable(path),
        parts.join(", ")
    )
}

/// Write each of `lines`, a [`file_line`], on the standard error, saying that there are others
/// where there are `more`.
pub fn note_files(lines: impl Iterator<Item = String>, more: bool) {
    for line in lines {
        noteln!("{line}");
    }
    if more {
        noteln!(
            "{}: and more files read from bad ranges; a manifest names every one",
            crate::args::TOOL
        );
    }
}
