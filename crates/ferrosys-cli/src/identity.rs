//! `ferrosys identity`: change what an existing filesystem is known by — its UUID, its
//! volume label, or the seed its metadata checksums derive from.
//!
//! This is the one command that writes to an image it did not create. It rewrites the
//! identity fields of every superblock copy and the journal's own record of the UUID, and
//! touches nothing else: a copy keeps every field the rewrite does not name, including the
//! ones this tool has no opinion about.
//!
//! Nothing is written until every copy has been read and every check has passed, so a
//! refusal leaves the image exactly as it was. What cannot be done wholly is not begun —
//! there is no `--atomic` here, because an image is rewritten in place rather than produced,
//! and a sibling temporary file would mean copying every byte of it to change sixteen. A run
//! cut short partway through the writing is finished by running the same command again, and
//! success is reported only once the writes are on the disk.

use ferrosys::ext::{IdentityChange, rewrite_identity_at};
use ferrosys::{DetectOptions, Family, Filesystem};

use crate::args::IdentityArgs;
use crate::{Error, emit};

/// Rewrite the identity of the image the arguments name.
pub fn run(args: IdentityArgs) -> Result<(), Error> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.image)
        .map_err(|e| Error::io(&args.image, e))?;

    // Which family the image holds, asked before anything is read for rewriting. This
    // command rewrites ext identity fields, and pointed at a sound volume of another
    // family the honest verdict is the one every verb gives an image it cannot act on —
    // not "a filesystem was read and it is bad", which is what classifying the ext
    // reader's refusal of foreign bytes would say. An image nothing recognizes gets the
    // verdict `detect` gives it; one that detects as ext and then does not read is a
    // damaged ext filesystem, and the rewrite's own errors say so precisely. An image
    // another family claims as well is refused before a byte of it is written, unless `-t`
    // names ext: the other family's structures may be the filesystem the image holds, and
    // a rewrite would write ext's fields over them.
    match args.family {
        Some(Family::Ext) => {}
        Some(other) => {
            return Err(Error::IdentityNotExt {
                path: args.image.display().to_string(),
                holds: other.as_str(),
            });
        }
        None => {
            let mut detect = DetectOptions::new().base(args.offset);
            detect.len = args.length;
            match ferrosys::detect_with(&mut file, &detect) {
                Ok(Filesystem::Ext(_)) => {}
                Ok(other) => {
                    let (family, variant) = crate::detect::words(&other);
                    return Err(Error::IdentityNotExt {
                        path: args.image.display().to_string(),
                        holds: variant.unwrap_or(family),
                    });
                }
                Err(source) => {
                    return Err(Error::NotDetected {
                        path: args.image.display().to_string(),
                        source,
                    });
                }
            }
        }
    }

    let mut change = IdentityChange::new();
    change.uuid = args.uuid;
    change.volume_name = args.volume_name;
    change.set_checksum_seed = args.set_checksum_seed;

    let report =
        rewrite_identity_at(&mut file, &change, args.offset, args.length).map_err(|source| {
            Error::Identity {
                path: args.image.display().to_string(),
                source,
            }
        })?;
    // On the disk before success is reported, so a report is never of writes a power loss
    // could still take back. A run cut short before this is finished by running it again.
    file.sync_all().map_err(|e| Error::io(&args.image, e))?;

    let text = if args.json {
        crate::json::document(|o| {
            o.u64("superblocks", u64::from(report.superblocks));
            o.bool("journal_superblock", report.journal_superblock);
            o.bool("checksum_seed_set", report.checksum_seed_set);
        })
    } else {
        // What was written, in the terms the operation is understood in: how many copies
        // now agree, and whether the log and the seed moved with them.
        let mut text = format!("{} superblock copies written", report.superblocks);
        if report.journal_superblock {
            text.push_str(", journal superblock updated");
        }
        if report.checksum_seed_set {
            text.push_str(", metadata_csum_seed set");
        }
        text.push('\n');
        text
    };
    emit(text.as_bytes())
}
