//! What a run does with a manifest beside what it does to an image: holds itself to the one
//! `--check-manifest` names, or writes one for a later run to be held to.
//!
//! `format` records the image it writes and what it was made from, and `extract` the bytes it
//! reads a filesystem from and the tree it holds. What each records is its own. Reading a
//! recorded manifest and holding a run to it is the same for both, and is here.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;

use ferrosys::{Manifest, ManifestCheck};

use crate::Error;
use crate::args::os;

/// The recorded manifest a run is held to, open and read as far as its first line.
pub type Recorded = ManifestCheck<BufReader<File>>;

/// Write into `manifest` the arguments that asked for what it records, `given`, in order:
/// `{"arguments":[…]}`.
///
/// Each argument is written as text, with what is not printable escaped as this tool prints a
/// name.
pub fn requested<W: Write>(manifest: &mut Manifest<W>, given: &[OsString]) -> std::io::Result<()> {
    let given: Vec<String> = given.iter().map(|a| os::shown(a)).collect();
    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    manifest.record(|o| o.strings("arguments", &given))
}

/// A manifest's destination refused as a file the run reads, as [`Error::ManifestIsRead`].
///
/// [`Reads::refuse`](crate::dest::Reads::refuse) and
/// [`Destination::record`](crate::dest::Destination::record) refuse a destination that is a file
/// the run reads, and for a manifest the reason is its own: a manifest is a file beside what it
/// records.
pub fn refused(error: Error) -> Error {
    match error {
        Error::DestinationIsSource(path) => Error::ManifestIsRead(path),
        other => other,
    }
}

/// The manifest at `path`, opened.
///
/// A run opens it before anything else, so a file that is no manifest, or that does not read,
/// is a run that never starts.
pub fn recorded(path: &Path) -> Result<Recorded, Error> {
    let file = File::open(path).map_err(|e| Error::io(path, e))?;
    ManifestCheck::new(BufReader::new(file)).map_err(|e| Error::io(path, e))
}

/// The verdict of `check`, which the run's manifest was written into, on the one at `path`,
/// where `what` is what the two record, as a sentence names it: a note on the standard error
/// where every line is the same, and [`Error::ManifestDiffers`] naming each line where one is
/// not. A version of this tool that is not the one that recorded it is noted either way.
pub fn hold(check: Recorded, path: &Path, what: &'static str) -> Result<(), Error> {
    let differences = check.finish().map_err(|e| Error::io(path, e))?;
    if let Some(version) = &differences.recorded_version {
        noteln!(
            "{}: recorded by ferrosys {}, and read here by {}",
            crate::render::path(path),
            crate::render::printable(version.as_bytes()),
            env!("CARGO_PKG_VERSION")
        );
    }
    if differences.is_empty() {
        noteln!("{}: {what} are what it records", crate::render::path(path));
        Ok(())
    } else {
        Err(Error::ManifestDiffers {
            path: crate::render::path(path),
            what,
            differences: Box::new(differences),
        })
    }
}
