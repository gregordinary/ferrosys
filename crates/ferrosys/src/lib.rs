//! `ferrosys` builds and reads filesystem images.
//!
//! It works entirely in userspace, over ordinary byte streams, in safe Rust. Every on-disk type is
//! read and written through explicit byte accessors in the byte order its format defines, so the
//! code shows the byte layout of every field.
//!
//! # Structure
//!
//! The crate root has what is common to every filesystem. Each family has its own module, behind
//! its own feature.
//!
//! ## Finding and opening a filesystem
//!
//! - [`detect`](fn@detect) reads an image and returns the [`Filesystem`] family it contains.
//!   [`detect_with`] does the same at an offset within the source, for a partition or a region
//!   that a carver found. [`DetectError`] distinguishes an unreadable source from an unrecognized
//!   one. For a whole disk, it has the disk's partition table.
//! - [`OpenOptions`], [`ReadPolicy`], and [`Limits`] set where to look, how strictly to read, and
//!   how much a read can allocate.
//! - [`partition::locate`] reads a whole disk's GPT, MBR or Apple partition map and lists its
//!   partitions. Each one has the offset and length that the option types above take.
//!
//! ## Describing a tree, and reading one
//!
//! A directory tree is the same idea in every family, so its types are here and every family uses
//! them.
//!
//! - [`Source`], [`SourceEntry`], [`EntryKind`], [`Metadata`], [`FileContent`], [`Xattr`],
//!   and [`Timestamp`] describe what to write. [`TreeBuilder`] and [`LayeredSource`] build a
//!   source in code.
//! - [`FsTree`] is the trait every family's reader implements. It walks the names, returns the
//!   metadata of one, streams a file's bytes, resolves a link, finds a path, lists a directory, and
//!   reports the free space. A sink uses it to read any family.
//!
//! ## Reporting what was lost, and what was found
//!
//! - [`FidelityReport`] lists every property that a format could not store, and every value that a
//!   read had to make up. A build that would lose a property fails until that property is in the
//!   [`AcceptedLoss`].
//! - [`Synthesis`] has the values a read uses for what the format does not record. The defaults are
//!   conservative, so a tree extracted from a format with no permission bits is not world-writable
//!   unless the caller asks for that.
//! - [`Finding`] is one result of a scan. It has a [`Severity`], a byte offset, the [`Family`] that
//!   found it, and a description in that family's terms. Each family has its own typed findings and
//!   converts them to this type, so every report has the same shape and the same severity scale.
//! - [`Manifest`] records an image, and the tree it was made from or contains, as one JSON object
//!   per line. A later run can be checked against it without keeping the image. [`Digest`] computes
//!   the SHA-256, SHA-1 or MD5 it uses, over any bytes written to it.
//! - [`printable`](fn@printable) turns a name from an image into text that a terminal does not act
//!   on, and [`push_json_string`] does the same for a JSON document. Every message and every finding
//!   from this crate has been through them. They are public for a program that prints the same
//!   untrusted names itself.
//! - [`crc32c`](fn@crc32c) is the reflected CRC-32C that filesystem metadata checksums are built
//!   from.
//!
//! # Families
#![cfg_attr(
    feature = "ext",
    doc = "\n The [`ext`] module implements ext2, ext3 and ext4. It has the \
[`format`](ext::format) writer, the [`Reader`](ext::Reader), which opens any `Read + Seek` \
source, and the byte-exact on-disk structures. Its images are byte-reproducible: the UUID, hash \
seed, and timestamps are inputs, never read from the clock or a random source. The module \
re-exports the crate root's types above, so code that formats an ext image only needs `ext`."
)]
#![cfg_attr(
    feature = "fat",
    doc = "\n The [`fat`] module implements FAT12, FAT16 and FAT32. It has the \
[`format`](fat::format) writer, the [`Reader`](fat::Reader), the \
[`plan_layout`](fat::plan_layout) geometry planner, and the byte-exact on-disk structures \
under [`fat::ondisk`]. The number of clusters is the only thing that decides which of the three \
a volume is, so the type is computed from the geometry. Its images are byte-reproducible: the \
volume serial number and the times in a directory entry are inputs, and dates are converted in \
UTC, so nothing about the machine that wrote an image affects it. \
\n\n The FAT reader reads any conformant volume with one or two allocation tables, whichever tool \
wrote it. It has one input that no other family has, [`ShortNameCharset`](fat::ShortNameCharset), \
because a volume does not record which code page its short names use. It records no time zone \
either, and a [`WriterClock`] gives the reader the one its times are in. \
[`Reader::walk_deleted`](fat::Reader::walk_deleted) finds what the volume still has of its \
deleted files and directories."
)]
#![cfg_attr(
    feature = "exfat",
    doc = "\n The [`exfat`] module implements exFAT. It has the \
[`format`](exfat::format) writer, the [`Reader`](exfat::Reader), the \
[`plan_layout`](exfat::plan_layout) geometry planner, and the byte-exact on-disk structures \
under [`exfat::ondisk`]. The format has part of FAT's name and none of its bytes: it has a \
different boot region, a different directory entry format, a different name encoding, and an \
allocation bitmap, which FAT has no equivalent of. Three of its structures have a checksum and a \
fourth has a hash, and each one is recomputed rather than copied. Its images are \
byte-reproducible. An empty volume needs only one input for that, the volume serial number, \
because it does not record a time. A volume that another tool wrote may record a time with no zone, \
and a [`WriterClock`] gives the reader the one it is in. \
[`Reader::walk_deleted`](exfat::Reader::walk_deleted) finds what a volume still has of its \
deleted files and directories."
)]
#![cfg_attr(
    feature = "btrfs",
    doc = "\n The [`btrfs`] module implements btrfs, at the format's two levels. A \
[`Volume`](btrfs::Volume) opens one from any `Read + Seek` source and gives the lower level: the \
superblock and every mirror of it on the device, the chunk map that turns a logical address into \
a place on the device, and a [`Tree`](btrfs::Tree) over any of the filesystem's B-trees. A tree \
is searched by the key tuple and iterated in key order, and every block's checksum is verified \
as it is read. A [`Reader`](btrfs::Reader) is the filesystem view built on that. \
[`FormatPlan`](btrfs::FormatPlan) writes a btrfs, subvolumes included. \
\n\n Reading a compressed file needs the decoder for its algorithm. Verifying one does not, because \
the checksums cover the bytes on the volume. The byte-exact on-disk structures are under \
[`btrfs::ondisk`]."
)]
#![cfg_attr(
    feature = "apfs",
    doc = "\n The [`apfs`] module implements APFS, at the format's two levels. A \
[`Container`](apfs::Container) opens one from any `Read + Seek` source, at its newest complete \
checkpoint, and lists its volumes. A [`Reader`](apfs::Reader) reads the files of one of those \
volumes, or of one of its snapshots. Every object's checksum is verified, and every object is \
checked against the reference that led to it. A compressed file is read through its compression \
header, with its content after the header or in its resource fork. \
\n\n [`format`](apfs::format) writes a container the way `newfs_apfs` writes one into a file. Each \
volume is empty or has a source of its own. The byte-exact on-disk structures are under \
[`apfs::ondisk`]."
)]
//!
//! # Features
//!
//! A build includes the filesystem families whose features are on. The default build has four:
//! `ext`, `fat`, `exfat` and `btrfs`. It also has the three decoders they use, so it reads what a
//! Linux kernel mounts, including a compressed btrfs. To add the fifth family, turn on `apfs` along
//! with the decoders for a Mac's compressed files:
//! `features = ["apfs", "lzvn", "lzfse", "lzbitmap"]`.
//!
//! `apfs`, `lzvn` and `lzfse` depend on two crates of this project that have their own licenses,
//! the Unicode License v3 and BSD-3-Clause. In the default build, all of this project's code is
//! under MIT OR Apache-2.0.
//!
//! A feature turns on a whole *family*. `ext` is ext2, ext3, and ext4 together, and `fat` is FAT12,
//! FAT16, and FAT32 together, because the formats in each set share their on-disk structures. With
//! every family off, only the crate root is compiled, and [`detect`](fn@detect) recognizes a whole
//! disk's partition table and no filesystem.
//!
//! Cargo unifies features across a dependency graph. If anything else in the build depends on this
//! crate with a family turned on, that family is on for every user of the crate, and
//! [`detect`](fn@detect) recognizes it. Only the final application can reliably choose a subset.
//!
//! The features are independent, except that `lzfse` turns on `lzvn`, because an LZFSE stream can
//! contain LZVN blocks. Any source works with any family's writer, and any sink works with any
//! family's reader. The default build has seven features:
//!
//! - **`ext`** adds ext2, ext3 and ext4. It has no dependencies of its own.
//! - **`fat`** adds FAT12, FAT16 and FAT32. It has no dependencies of its own.
//! - **`exfat`** adds exFAT, which shares none of FAT's structures. It has no dependencies of its
//!   own.
//! - **`btrfs`** adds btrfs, a format made of B-trees and a logical address space. It has no
//!   dependencies of its own.
//! - **`zlib`**, **`lzo`** and **`zstd`** each add a decoder. With it, a file stored in that
//!   encoding can be read. Without it, reading the file is an error that gives the algorithm.
//!
//! btrfs uses all three encodings, and APFS uses `zlib` too. A decoder only has an effect along
//! with a family that uses its encoding, as in `--features btrfs,zstd`. `lzo` has no dependency,
//! because its decoder is in this crate. `zlib` depends on `miniz_oxide` and `zstd` on `ruzstd`.
//! *Verifying* a filesystem needs none of them: its checksums cover the bytes as stored, so a
//! compressed extent is checked without being decompressed.
//!
//! Four features are for APFS:
//!
//! - **`apfs`** adds the APFS family, which is a container of volumes under a checkpoint. It
//!   depends on `ferrosys-ucd`, the Unicode Character Database tables used to compare a volume's
//!   names, which are under the Unicode License v3.
//! - **`lzvn`**, **`lzfse`** and **`lzbitmap`** add the other decoders for APFS compressed files,
//!   beside `zlib`. Without the right one, reading a compressed file is an error that gives its
//!   compression type. `lzvn` and `lzfse` depend on `ferrosys-lzfse`, whose decoders are derived
//!   from Apple's lzfse project and are under its BSD-3-Clause license. `lzbitmap` has no
//!   dependency, because its decoder is in this crate.
//!
//! Three more features are off by default and work with any family. With them off, the default
//! build's dependencies are `thiserror`, `miniz_oxide` and `ruzstd`.
//!
//! - **`tar`** adds a source that reads a tar/PAX archive, and a sink that writes one. It depends
//!   on `tar`.
//! - **`dir`** adds a source that walks a directory tree on this machine, and a sink that writes
//!   one, with modes, ownership, times, hard links, special files, and extended attributes. It
//!   depends on `rustix`, for the system calls the standard library has no equivalent of. The
//!   source and the sink are available on Linux.
//! - **`serde`** adds `Serialize` to the findings types, each family's scan report and
//!   planned geometry, the fidelity report, `Usage`, and the ext feature model, so that a program can
//!   put them in its own documents. It depends on `serde`.
// The crate is safe by construction: on-disk types serialize through explicit byte accessors
// of the order their format defines.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The crate's README, compiled as a doctest so the example on its front page is the
/// example this crate's API actually accepts. The item exists only while rustdoc is
/// collecting doctests, so it is neither part of the crate nor part of its documentation.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

// ── Generic substrate: the crate root ──
//
// Present regardless of which family backends are enabled. The root exposes only what a
// detector or a scan produces independent of the family that answers it.

// The engine both CRCs below run on: the tables a reflected polynomial gives, and the loop
// that folds a message through them eight bytes at a time. Pure, with no family dependencies.
mod crc;

// The reflected CRC-32C primitive. The module is pure and has no family dependencies.
mod crc32c;
pub use crc32c::crc32c;

// CRC-32/ISO-HDLC, the CRC a GPT header and its entry array carry, here beside `crc32c` for
// the reason the digests are: a CRC is a property of a run of bytes. Compiled in every build,
// as the partition tables it checks are.
mod crc32;

// Undoing the encodings a filesystem stores a run of bytes in fewer of them. Here beside
// `crc32c` and for the same reason: an encoding is a property of a run of bytes rather than
// of the format around it, and the same algorithms appear in more than one filesystem. How a
// format frames them stays with the format. Compiled where a family that stores runs this way
// is; the decoders inside it are each a feature of their own, so a build with that family and
// none of them still names the encoding it is declining.
#[cfg(any(feature = "btrfs", feature = "apfs"))]
mod compress;

// The digests a filesystem may checksum with besides crc32c, and the ones a record names a run
// of bytes by, here beside it and for the same reason: a digest is a property of a run of
// bytes. SHA-256, SHA-1 and MD5 are compiled in every build, since a manifest records an image
// by them; the other two where btrfs, the family that checksums with them, is.
mod digest;
pub use digest::{Digest, DigestAlgorithm};

// How many threads digests are taken on, and how the work is spread over them. In every build,
// since a manifest is, and every family's reader is opened with it.
mod threads;
pub use threads::Threads;

// The little-endian byte accessors every family's on-disk layer serializes through. Two
// families compute them identically with nothing interpreted, which is what makes them a
// shared primitive rather than a shared seam. Not compiled behind a family: the POSIX ACL
// boundary form is a fixed little-endian record that the family-agnostic substrate parses,
// so a build carrying no family still reads fields out of a buffer.
mod bytes;

// The blocks a reader returns to, held so the source is asked for each once. Which blocks
// are worth holding is the family's; how many are held and which goes first is the same
// answer for every reader that holds any.
#[cfg(any(feature = "ext", feature = "btrfs", feature = "apfs"))]
mod cache;

// The names of the directories last looked in, for the two families whose directories are in no
// order. How a directory is read, and which other spellings a name answers to, stays with the
// family.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod held_names;

// Which clusters a read has been to. FAT and exFAT number a volume's storage the same way and
// both follow chains an image supplies, so one set answers for both; what a repeat means, and
// what it is reported as, stays with the family.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod cluster_set;

// How those two read what a volume keeps in clusters, and how their models give a tree some.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod cluster_model;
#[cfg(any(feature = "fat", feature = "exfat"))]
mod cluster_read;

// Names in UTF-16, which a FAT long name and every exFAT name are stored in.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod utf16;

// What a deleted entry's clusters are now. FAT and exFAT both record a deleted file as an entry
// naming a first cluster and a length, so one type answers for both; how a family finds its
// deleted entries, and what it reads the run's state from, stays with the family.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod deleted;
#[cfg(any(feature = "fat", feature = "exfat"))]
pub use deleted::{
    DeletedDirectory, DeletedEntry, DeletedRun, DeletedUnread, DeletedWalk, DeletedWalkEntry,
};

// The byte boundary, in both directions. Deciding what a byte is, and finding the structure
// that holds it, belong to the family; seeking to an offset and moving exactly that many
// bytes is the same operation for every one of them, and so is the checked arithmetic that
// names the offset. Both are here and the layout logic stays with the family. This also
// holds what an i/o failure records and the conversion every error type carrying one is
// written by, which is why the module is not compiled behind a family: `DetectError` carries
// one in every build.
mod io;

// Rendering bytes that came off an image, an archive, or a host tree as text. Every name
// every family reads is a byte string that may hold whatever a terminal acts on, and a
// message or a finding that interpolates one raw hands those bytes on — so the escaping
// happens where the name enters the text, which is the last point anything can tell it apart
// from the words around it. Both renderings are public because a caller building its own
// output faces the same problem with the same names, and a second implementation of these
// rules is a second place for them to drift.
mod escape;
pub use escape::{EscapeError, from_printable, hex, printable, push_json_string};

// Building a JSON document, as against escaping the strings that go into one. Comma
// placement and value formatting are the same rules whatever document is being written, so
// they live here and every document this crate or a consumer emits is built through them —
// the same move `escape` is, one level up from the characters.
pub mod json;

// The depth-first walk every family's reader is driven by: one frontier, one cycle check,
// one set of bounds, with each family supplying what sits on the frontier and how a name's
// children are read. Compiled where a family is, since with none there is no tree to walk.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
mod walk;

// The record a test leaves when it returns without asserting, which a runner holding a tier
// to a floor reads. Compiled for the tests of the two modules whose gates run when asked.
#[cfg(all(
    test,
    any(
        feature = "apfs",
        feature = "lzvn",
        feature = "lzfse",
        feature = "lzbitmap"
    )
))]
#[allow(dead_code)]
mod not_run;

// The path resolution every family's reader answers a lookup with: one component loop, one
// ascent on `..`, one hop budget for symbolic links, with each family supplying only how a
// name is found in a directory. Compiled where a family is, for the same reason the walk is.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
mod resolve;

// The tree of the files no path reaches, for the families whose inodes record their own names:
// how the inodes are placed by what each says of itself, and the tree every sink reads. Each
// family supplies which inodes those are, and names the tree's types for its own reader.
#[cfg(any(feature = "btrfs", feature = "apfs"))]
pub mod unreached;

// One shape for a newtype over a field of on-disk flag bits: the set operations every one of
// them needs, so no two of them have different ones. Compiled where a family is, since with
// none there is no on-disk flag word.
#[cfg(any(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
mod flags;

// The file-type bits of a POSIX mode, which three families store and the tree view reads.
mod mode;

// One table per named choice, generating the word a variant is written as, the list of
// them, and the variant a word means. Every set of choices a caller names goes through it,
// so a vocabulary cannot be spelled twice and drift. `NamedChoice` is public because the
// same three questions are what a consumer's own argument parser asks, and asking them
// generically is what keeps its list of choices from being a second copy of this one.
mod naming;
pub use naming::NamedChoice;

// Image detection and the family selector it returns. `Filesystem` and `DetectError` are
// always present; `detect` dispatches across whichever families are compiled in.
mod detect;
pub use detect::{
    DetectError, DetectOptions, Filesystem, detect, detect_all, detect_as, detect_with,
};

// Partition tables: where the regions of a whole disk are, each one the region detection and
// every reader take. Not behind a feature: a table is the layer under every family, so every
// build reads one, as every build detects.
pub mod partition;

// What a path is made of, and which of its components a directory can hold. Both questions
// are asked by every family and on both sides of each of them — a source keying entries, a
// model placing them, a reader resolving one, a sink creating one — so both are answered
// here. A second answer that drifted would not fail; it would key two entries apart that the
// model considers one path, or refuse a name where it is read and accept it where it is
// written.
mod path;

// A wall-clock instant, and one extended attribute. Both are boundary vocabulary rather
// than storage: how an instant splits across fields and how an attribute's name compresses
// are the family's business, and each family's on-disk layer carries its own conversion.
//
// The DOS date is where that rule has an exception, and it is here because FAT and exFAT
// carry one encoding rather than two — the same packed words, epoch, and granularity,
// inherited from the same ancestor. Where each format puts those words in an entry stays in
// that family's own layer, so this is compiled only where a family that stores it is.
mod time;
#[cfg(any(feature = "fat", feature = "exfat"))]
pub use time::DosTimestamp;
pub use time::{Civil, ClockDoubt, Timestamp};
// The clock that wrote a time with no zone recorded beside it, which only the DOS date is.
#[cfg(any(feature = "fat", feature = "exfat"))]
mod clock;
#[cfg(any(feature = "fat", feature = "exfat"))]
pub use clock::{ClockZone, ClockZoneError, WriterClock};
mod xattr;
pub use xattr::Xattr;

// What populates a filesystem. A directory tree is not an ext concept, so the vocabulary
// that describes one lives here and every family consumes it — what a family can
// *represent* of an entry is that family's business, not a reason to give each family a
// source vocabulary of its own.
mod source;
pub use source::{
    CompressedFile, Darwin, EntryKind, FileContent, FileRange, LayeredSource, Metadata,
    RemovalError, Source, SourceEntry, TreeBuilder,
};

// What an image is and what it was made from, recorded so another run can be held to it. Here
// rather than with a family: a source and an image's bytes are what every family's format
// takes and makes.
mod manifest;
pub use manifest::{
    MANIFEST_SCHEMA_VERSION, Manifest, ManifestCheck, ManifestDifferences, ManifestError,
};

// What a scan found, and what renders it. A family keeps its own typed taxonomy and
// projects into `Finding`, so there is one document shape and one severity scale however
// many families a build carries.
mod finding;
pub use finding::{
    Coordinate, Deviation, FINDINGS_SCHEMA_VERSION, Family, Finding, FindingReport,
    PassedDeviations, ScanReport, Severity,
};

// Which bytes of an image are not the medium's own, as whoever made the image says.
mod bad_ranges;
pub use bad_ranges::{BadRange, BadRangeRead, BadRanges, BadRangesError, RangesMet};

// Where a filesystem begins, how strictly it is read, what one read may allocate, and which
// bytes are not the medium's own — the same settings whatever family answers them.
mod policy;
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub use policy::MAX_SYMLINK_HOPS;
pub use policy::{Limits, OpenOptions, ReadPolicy};

// Opening an image without naming its family. Compiled only where a family is: `FsReader`
// is an enum of concrete readers, one per family, so a build carrying none has nothing for
// it to hold.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
mod open;
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub use open::{FsReader, OpenError, open, open_as, open_with};

// What a format could not hold and what a read had to invent, both directions in one
// report, plus the values a read fills a missing field from.
mod fidelity;
pub use fidelity::{
    AcceptedLoss, Direction, DoubtfulTime, EntryRanges, EntryTimes, FidelityRecord, FidelityReport,
    Property, Synthesis,
};

// The extraction surface: the four operations a sink needs of any family's reader, and the
// one behavioural trait the families share.
mod tree;
pub use tree::{
    Attributes, Bound, Child, CompressedForm, ContentRead, FsTree, NodeKind, Survey, TreeEntry,
    TreeError, Usage, survey, write_content,
};

// A part of a tree, for a walk to be held to. Finding the paths a person writes is a
// resolution, so that half is compiled where a family is.
mod part;
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub use part::choose;
pub use part::{Chosen, ChosenPath, Found, TreePart};

// A tree this crate reads, handed back to the write side as a source.
mod image_source;
pub use image_source::{ImageFile, ImageSource};

// Room to leave when a filesystem is sized to its contents rather than told a size. What
// every family's search shares is the input and the arithmetic over it; the search itself
// is each family's, because a probe is that family's writer. Compiled where a family is:
// with none there is nothing to size.
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
mod sizing;
#[cfg(any(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs"
))]
pub use sizing::Slack;

// A POSIX access control list, which is the value one extended attribute carries. Like
// `Xattr` itself it is boundary vocabulary: how tightly a family packs one is that family's
// business, and the value is not.
mod acl;
pub use acl::{Acl, AclEntry, AclError, AclQualifier};

// Where a tree comes from and where one goes: an archive at one end, a host directory at the
// other, each in both directions. They are concrete implementations of the root's own
// vocabulary rather than any family's — a sink drains whatever `open` returns, and a source
// feeds whichever family is being written — so they are named here and nowhere else.
#[cfg(feature = "tar")]
mod archive;
#[cfg(feature = "tar")]
pub use archive::{AccountNames, ArchiveError, ArchiveSink, ArchiveSource};
#[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
mod host;
#[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
pub use host::{DirectorySink, DirectorySource, ExtractReport, HostError};

// ── The ext family: the `ext` module, behind the `ext` feature ──
//
// The family's modules live at the crate root as private modules — so their cross-module
// paths stay `crate::` — and are presented to callers only through [`ext`]. The feature
// model, the checksum seam, and the scan taxonomy are ext concepts: they are reached
// through `ext`, not the crate root.
#[cfg(feature = "ext")]
mod alloc;
#[cfg(feature = "ext")]
mod csum;
#[cfg(feature = "ext")]
mod dir;
#[cfg(feature = "ext")]
mod extent;
#[cfg(feature = "ext")]
mod feature;
#[cfg(feature = "ext")]
mod fit;
#[cfg(feature = "ext")]
mod geometry;
#[cfg(feature = "ext")]
mod hash;
#[cfg(feature = "ext")]
mod identity;
#[cfg(feature = "ext")]
mod journal;
#[cfg(feature = "ext")]
mod materialize;
#[cfg(feature = "ext")]
mod model;
// A set of the numbers an image gives its own structures, which costs what is in it. The
// cluster set is built on it, and so is what an ext read keeps of the inodes it has met, and
// what a btrfs scan keeps of the sectors it has verified.
#[cfg(any(feature = "ext", feature = "fat", feature = "exfat", feature = "btrfs"))]
mod number_set;
#[cfg(feature = "ext")]
mod ondisk;
#[cfg(feature = "ext")]
mod read;
#[cfg(feature = "ext")]
mod replay;
#[cfg(any(feature = "ext", feature = "fat", feature = "exfat"))]
mod sealed;

#[cfg(feature = "ext")]
pub mod ext;

// ── The FAT family: the `fat` module, behind the `fat` feature ──
//
// A family of its own, sharing only the root substrate with ext. Its layers live under the
// module rather than at the crate root, so nothing about a FAT boot sector is reachable
// without naming the family it belongs to.
#[cfg(feature = "fat")]
pub mod fat;

// ── The exFAT family: the `exfat` module, behind the `exfat` feature ──
//
// A family of its own, and not a member of the one it shares a name with: the two have a
// different boot region, a different directory entry format, a different name encoding, and
// an allocation model FAT has no equivalent of. Same arrangement as `fat` — the layers live
// under the module, so nothing about an exFAT boot sector is reachable without naming the
// family it belongs to.
#[cfg(feature = "exfat")]
pub mod exfat;

// ── The btrfs family: the `btrfs` module, behind the `btrfs` feature ──
//
// Same arrangement again, over a format built differently from all three above: B-trees over
// a logical address space that a chunk tree maps onto the device, with a checksum on every
// metadata block. The layers live under the module, so nothing about a chunk map is reachable
// without naming the family it belongs to.
#[cfg(feature = "btrfs")]
pub mod btrfs;

// ── The APFS family: the `apfs` module, behind the `apfs` feature ──
//
// A container of volumes rather than one filesystem: a pool of blocks under a checkpoint and
// an object map, listing up to a hundred volumes that each have a tree of their own. The
// layers live under the module, so nothing about a checkpoint is reachable without naming
// the family it belongs to.
#[cfg(feature = "apfs")]
pub mod apfs;
