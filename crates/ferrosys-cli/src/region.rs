//! Where in an image the filesystem a verb reads is: the bytes `--offset` and `--length` name,
//! or the partition `--partition` names, found in the partition table at the image's start.
//!
//! A partition's region is its table's, so a filesystem longer than its partition reads as
//! truncated, as one longer than `--length` does, and nothing past the partition's end is read
//! or written.

use std::fs::File;
use std::path::Path;

use ferrosys::DetectOptions;
use ferrosys::partition::{self, LogicalBlock, Table};

use crate::Error;
use crate::args::Region;

/// A region as bytes, and the block a partition table in the image or in it counts in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    /// Where it begins within the image.
    pub offset: u64,
    /// How many bytes it holds, or `None` for the rest of the image.
    pub length: Option<u64>,
    /// The logical block `--block-size` named, or `None`.
    pub block_size: Option<LogicalBlock>,
}

impl Span {
    /// The options a detection over this region takes.
    pub fn detect_options(self) -> DetectOptions {
        let mut options = DetectOptions::new().base(self.offset);
        options.len = self.length;
        options.block_size = self.block_size;
        options
    }
}

/// The bytes `region` names in `image`, the file at `path`: the ones given, or the partition
/// the table at the image's start numbers so, read in the logical block `block_size` names.
///
/// What the table holds out of the ordinary is named on the standard error, since whatever is
/// read through the partition is read through the table.
pub fn resolve(
    image: &File,
    path: &Path,
    region: Region,
    block_size: Option<LogicalBlock>,
) -> Result<Span, Error> {
    let number = match region {
        Region::Bytes { offset, length } => {
            return Ok(Span {
                offset,
                length,
                block_size,
            });
        }
        Region::Partition(number) => number,
    };
    let shown = crate::render::path(path);
    let mut whole = DetectOptions::new();
    whole.block_size = block_size;
    let table = partition::locate_with(image, &whole).map_err(|source| Error::Locate {
        path: shown.clone(),
        number,
        source,
    })?;
    note_anomalies(&shown, &table);
    match table.partition(number) {
        Some(found) => Ok(Span {
            offset: found.offset,
            length: Some(found.len),
            block_size,
        }),
        None => Err(Error::NoSuchPartition {
            path: shown,
            number,
            table: Box::new(table),
        }),
    }
}

/// How many of a table's anomalies are named one by one before the rest are counted.
const NAMED_ANOMALIES: usize = 16;

/// Name, on the standard error, what the table in the image at `path` holds out of the
/// ordinary, each anomaly as the library writes one.
pub fn note_anomalies(path: &str, table: &Table) {
    let tool = crate::args::TOOL;
    let scheme = table.scheme.as_str();
    for anomaly in table.anomalies.iter().take(NAMED_ANOMALIES) {
        noteln!("{tool}: {path}: {scheme} table: {anomaly}");
    }
    let rest = table.anomalies.len().saturating_sub(NAMED_ANOMALIES);
    if rest > 0 {
        noteln!("{tool}: {path}: {scheme} table: and {rest} more");
    }
}
