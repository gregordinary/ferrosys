//! What a run does with a manifest beside what it does to an image: holds itself to the one
//! `--check-manifest` names, or writes one for a later run to be held to.
//!
//! `format` records the image it writes and what it was made from, and `extract` the bytes it
//! reads a filesystem from and the tree it holds. What each records is its own. Reading a
//! recorded manifest and holding a run to it is the same for both, and is here.

use std::ffi::OsString;
use std::path::Path;

use ferrosys::{DigestAlgorithm, Manifest};

use crate::Error;
use crate::args::os;

/// A manifest whose first line after its own records `given`, the arguments that asked for what
/// it records, in order: `{"arguments":[…]}`.
///
/// Each argument is written as text, with what is not printable escaped as this tool prints a
/// name. The manifest records each of `digests` beside each SHA-256.
pub fn requested(given: &[OsString], digests: &[DigestAlgorithm]) -> Manifest {
    let mut manifest = Manifest::with_digests(digests.iter().copied());
    let given: Vec<String> = given.iter().map(|a| os::shown(a)).collect();
    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    manifest.record(|o| o.strings("arguments", &given));
    manifest
}

/// A manifest's destination refused as a file the run reads, as [`Error::ManifestIsRead`].
///
/// [`Reads::refuse`](crate::dest::Reads::refuse) and
/// [`Destination::open`](crate::dest::Destination::open) refuse a destination that is a file the
/// run reads, and for a manifest the reason is its own: a manifest is a file beside what it
/// records.
pub fn refused(error: Error) -> Error {
    match error {
        Error::DestinationIsSource(path) => Error::ManifestIsRead(path),
        other => other,
    }
}

/// The manifest at `path`, as text.
///
/// A run reads it before anything else, so a manifest that does not read is a run that never
/// starts.
pub fn recorded(path: &Path) -> Result<String, Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    String::from_utf8(bytes).map_err(|_| {
        Error::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a manifest: a manifest is UTF-8 text",
            ),
        )
    })
}

/// Hold `manifest` to `recorded`, the text of the one at `path`, where `what` is what the two
/// record, as a sentence names it: a note on the standard error where every line is the same,
/// and [`Error::ManifestDiffers`] naming each line where one is not.
pub fn hold(
    manifest: &Manifest,
    path: &Path,
    recorded: &str,
    what: &'static str,
) -> Result<(), Error> {
    let differences = manifest.compare(recorded);
    if differences.is_empty() {
        noteln!("{}: {what} are what it records", crate::render::path(path));
        Ok(())
    } else {
        Err(Error::ManifestDiffers {
            path: crate::render::path(path),
            what,
            differences,
        })
    }
}
