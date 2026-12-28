//! Helpers shared by every test target that shells out to a foreign implementation, and the
//! one source every target that needs a failing disk reads through.
//!
//! Each file under `tests/` compiles as its own crate, so shared code has to live in
//! a module they all include — without one, every target grows its own copy of these
//! helpers and the copies drift apart in what they report and what they pin. This
//! module is the single copy: how a host tool is probed, how it is invoked, and how
//! a checker's verdict is read.
//!
//! Eight upstreams are pinned here, one per family of gate: `e2fsprogs` for ext,
//! `dosfstools` for FAT's formatter and checker, `mtools` for reading and populating a
//! FAT image held in a plain file, `exfatprogs` for exFAT, relan/exfat's `libexfat` for
//! the one role `exfatprogs` has no tool for — filling a volume — and `btrfs-progs` for
//! btrfs. Partition tables have two: `util-linux`'s `sfdisk` for GPT and MBR, and GNU
//! `parted` for the Apple partition map. Every one of them decides whether an image this
//! crate wrote is acceptable, or what an image it must read looks like, so every one is held
//! to an exact version — an upstream that changed its mind between releases would otherwise
//! turn a distribution upgrade into a phantom regression here.
//!
//! APFS's oracle is macOS, and so is the Apple partition map's, which none of these runs, so
//! their gates read a corpus instead: the containers and partitioned disks macOS made and its
//! readings of them, one hashed release that `ci/fetch-macos-corpus.sh` fetches and
//! [`macos_corpus`] finds.
//!
//! `ferrosys-cli/tests/cli.rs` carries its own aligned versions of these helpers,
//! because a crate's packaged tests cannot include a file from a sibling crate's
//! directory. A behavioral change here belongs there too, and the reverse. What is aligned
//! is every rule and not merely the names: the version *marker*, the pinned-tool table with
//! its per-tool probe arguments, the vendored configurations, and the checkers that hand
//! back what the checker said.
//!
//! The copy there carries the subset that crate's gates consult — `e2fsprogs` and
//! `fsck.fat`, not mtools — and the rules are the ones here, so a helper it does not need is
//! absent rather than different.

// Each test target uses its own subset of these helpers; the ones it does not call
// would otherwise fail the dead-code lint in that target alone.
#![allow(dead_code)]

use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use sha2::{Digest, Sha256};

/// An image from the sparse form a committed fixture is stored in: a 16-byte magic, the
/// image's length and its block size, then each block holding a non-zero byte as its index
/// and its bytes. A fixture a kernel built is mostly zeros, and this keeps it to the blocks
/// the kernel wrote.
pub fn unsparse(sparse: &[u8]) -> Vec<u8> {
    let (len, blocks) = sparse_blocks(sparse);
    let mut image = vec![0u8; len as usize];
    for (at, bytes) in blocks {
        image[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }
    image
}

/// The same image written to `path` as a sparse file: its length set, and only the blocks the
/// fixture stores written. A fixture of a filesystem grown to gigabytes is a few hundred
/// kilobytes this way, where expanding it in memory would be the whole filesystem.
pub fn unsparse_to(sparse: &[u8], path: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    let (len, blocks) = sparse_blocks(sparse);
    let mut file = std::fs::File::create(path).expect("create the image");
    file.set_len(len).expect("size the image");
    for (at, bytes) in blocks {
        file.seek(SeekFrom::Start(at)).expect("seek");
        file.write_all(bytes).expect("write a block");
    }
}

/// A sparse fixture's length, and each block it stores as its byte offset and its bytes.
fn sparse_blocks(sparse: &[u8]) -> (u64, Vec<(u64, &[u8])>) {
    assert_eq!(&sparse[..16], b"ferrosys-sparse\n", "a sparse fixture");
    let len = u64::from_le_bytes(sparse[16..24].try_into().expect("eight bytes"));
    let block = u32::from_le_bytes(sparse[24..28].try_into().expect("four bytes")) as usize;
    let mut blocks = Vec::new();
    let mut at = 28;
    while at < sparse.len() {
        let index = u32::from_le_bytes(sparse[at..at + 4].try_into().expect("four bytes"));
        blocks.push((
            u64::from(index) * block as u64,
            &sparse[at + 4..at + 4 + block],
        ));
        at += 4 + block;
    }
    (len, blocks)
}

/// The `e2fsprogs` release the ext gates are written against: the version CI builds
/// from source, and the one whose observed behavior pinned every expected value in
/// these tests. `ci/build-e2fsprogs.sh` builds exactly this version.
pub const E2FSPROGS_VERSION: &str = "1.47.4";

/// The `dosfstools` release the FAT gates are written against, supplying `mkfs.fat`
/// as the byte-equality baseline and `fsck.fat` as the checker.
/// `ci/build-dosfstools.sh` builds exactly this version.
pub const DOSFSTOOLS_VERSION: &str = "4.2";

/// The `mtools` release the FAT gates are written against. `mkfs.fat` cannot populate
/// an image, so mtools is what puts a tree into one and what reads a tree back out of
/// one — this family's counterpart to `debugfs`. `ci/build-mtools.sh` builds exactly
/// this version.
pub const MTOOLS_VERSION: &str = "4.0.49";

/// The `exfatprogs` release the exFAT gates are written against, supplying
/// `mkfs.exfat` as the geometry baseline, `fsck.exfat` as the checker, `tune.exfat` as
/// what pins a volume serial so two formats compare byte for byte, and `dump.exfat`
/// and `exfatlabel` as second readings of what a format wrote.
/// `ci/build-exfatprogs.sh` builds exactly this version.
pub const EXFATPROGS_VERSION: &str = "1.4.3";

/// The relan/exfat release `exfat-populate` is linked against. That project is the
/// second complete implementation of the format, and its `libexfat` is what puts a tree
/// into an exFAT volume — the role `exfatprogs` has no tool for and this family has no
/// mtools for. `ci/build-exfat-populate.sh` builds exactly this version, and the binary
/// it installs reports the library release rather than one of its own.
pub const RELAN_EXFAT_VERSION: &str = "1.4.0";

/// The `btrfs-progs` release the btrfs gates are written against, supplying
/// `mkfs.btrfs` as the baseline — including the `-r` form that fills an image from a
/// directory — `btrfs check` as the hard checker, `btrfs inspect-internal` as the
/// item-level rendering of what a format wrote, `btrfstune` as the suite's own answer to
/// changing a built image's identity, `btrfs-image` as the metadata-only dump, and
/// `btrfs-corrupt-block` as what damages a structure so the checker can be watched
/// rejecting it. `ci/build-btrfs-progs.sh` builds exactly this version.
///
/// The pin decides more here than in the other families. btrfs moves its on-disk
/// *defaults* between releases — this one turned `block-group-tree` on by default and
/// announces it in `mkfs.btrfs`'s own output — so what a gate compares against is a
/// release rather than a format.
pub const BTRFS_PROGS_VERSION: &str = "7.3";

/// The `util-linux` release whose `sfdisk` the partition gates are written against: it writes
/// a GPT or an MBR, an extended partition's chain included, from a script, and reads the table
/// back as JSON. `ci/build-util-linux.sh` builds exactly this version.
pub const UTIL_LINUX_VERSION: &str = "2.42.4";

/// The GNU `parted` release the partition gates write Apple partition maps with, and read
/// them back through. `ci/build-parted.sh` builds exactly this version.
pub const PARTED_VERSION: &str = "3.8";

/// A suite whose tools are held to an exact version, and how each of them says so.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Suite {
    E2fsprogs,
    Dosfstools,
    Mtools,
    Exfatprogs,
    RelanExfat,
    BtrfsProgs,
    UtilLinux,
    Parted,
}

impl Suite {
    fn version(self) -> &'static str {
        match self {
            Suite::E2fsprogs => E2FSPROGS_VERSION,
            Suite::Dosfstools => DOSFSTOOLS_VERSION,
            Suite::Mtools => MTOOLS_VERSION,
            Suite::Exfatprogs => EXFATPROGS_VERSION,
            Suite::RelanExfat => RELAN_EXFAT_VERSION,
            Suite::BtrfsProgs => BTRFS_PROGS_VERSION,
            Suite::UtilLinux => UTIL_LINUX_VERSION,
            Suite::Parted => PARTED_VERSION,
        }
    }

    /// What `name`'s version banner must contain when it is the pinned release.
    ///
    /// A substring rather than a parse, because the four suites agree on nothing
    /// beyond printing a version somewhere: `e2fsprogs` writes
    /// `mke2fs 1.47.0 (5-Feb-2023)`, `dosfstools` writes `mkfs.fat 4.2 (2021-01-31)`,
    /// and mtools writes `mcopy (GNU mtools) 4.0.49`. The trailing character on the
    /// first two is what keeps `4.2` from also matching a hypothetical `4.2.1`.
    ///
    /// `exfatprogs` is the one that does not name the tool at all: every binary in it
    /// prints `exfatprogs version : 1.4.3 (2026-08-14)`, so `name` has nothing to
    /// contribute and a banner cannot say which tool produced it. What establishes that
    /// a tool is present is that running it worked; the banner establishes only which
    /// release it came from.
    ///
    /// `exfat-populate` is the one binary here this project compiles itself, and what it
    /// reports is the *library* release it was linked against — which is the pin that
    /// decides what a volume it fills looks like. Its own source is in this repository
    /// and has no version of its own to drift from.
    ///
    /// `btrfs-progs` names the tool ahead of the suite in every binary but the
    /// multiplexer, which *is* the suite and prints its release alone. It is also the one
    /// suite whose line ends at the version, so the terminator has to be the end of the
    /// line: upstream ships point releases — `v6.16.1` beside `v6.16` — and a bare
    /// `btrfs-progs v7.1` is a prefix of `btrfs-progs v7.1.1`.
    ///
    /// `util-linux` and `parted` end their version at the line's end too, for the same reason:
    /// `sfdisk from util-linux 2.42.4` and `parted (GNU parted) 3.8`, each followed by more.
    fn marker(self, name: &str) -> String {
        let version = self.version();
        match self {
            Suite::E2fsprogs => format!("{name} {version} "),
            Suite::Dosfstools => format!("{name} {version} ("),
            Suite::Mtools => format!("{name} (GNU mtools) {version}"),
            Suite::Exfatprogs => format!("exfatprogs version : {version} ("),
            Suite::RelanExfat => format!("{name} (relan/exfat) {version}"),
            Suite::BtrfsProgs if name == "btrfs" => format!("btrfs-progs v{version}\n"),
            Suite::BtrfsProgs => format!("{name}, part of btrfs-progs v{version}\n"),
            Suite::UtilLinux => format!("{name} from util-linux {version}\n"),
            Suite::Parted => format!("{name} (GNU parted) {version}\n"),
        }
    }
}

/// Every tool a gate consults that ships in a pinned suite, with the arguments that
/// make it print its version banner. Anything absent from this table (`tar`,
/// `python3`, `qemu-system-aarch64`, `btrfs-corrupt-block`) is probed for existence
/// alone and has no pin here.
///
/// `btrfs-corrupt-block` is the one absence that is not an unpinned tool: it ships in a
/// pinned suite and has no version flag or banner of any kind, so there is nothing for
/// this table to match. What holds it to the pin is where the binary came from, and
/// `btrfs_oracle.rs` is where that is asserted, because the answer is one family's
/// rather than a rule for every suite.
///
/// The probe arguments differ per tool because the tools do. `e2fsprogs` answers `-V`
/// throughout. In `dosfstools` only `fatlabel` has a version flag: `mkfs.fat` prints
/// its banner as the last line of `--help`, and `fsck.fat` prints one only when it
/// starts a check, so it is pointed at a device it will fail on and the banner it
/// prints first is the answer. Every mtools name is one binary reading its own
/// `argv[0]`, so they all answer `--version` identically. Every `exfatprogs` binary
/// takes `-V`, and `fsck.exfat` is the one that prints its banner and then exits
/// non-zero for want of a device — which is read here rather than its status, the same
/// way `resize2fs` and `fsck.fat` are.
const PINNED: &[(&str, Suite, &[&str])] = &[
    ("debugfs", Suite::E2fsprogs, &["-V"]),
    ("dumpe2fs", Suite::E2fsprogs, &["-V"]),
    ("e2fsck", Suite::E2fsprogs, &["-V"]),
    ("e2image", Suite::E2fsprogs, &["-V"]),
    ("mke2fs", Suite::E2fsprogs, &["-V"]),
    ("resize2fs", Suite::E2fsprogs, &["-V"]),
    ("tune2fs", Suite::E2fsprogs, &["-V"]),
    ("mkfs.fat", Suite::Dosfstools, &["--help"]),
    ("fsck.fat", Suite::Dosfstools, &["-n", "/dev/null"]),
    ("fatlabel", Suite::Dosfstools, &["--version"]),
    ("mcopy", Suite::Mtools, &["--version"]),
    ("mdir", Suite::Mtools, &["--version"]),
    ("mmd", Suite::Mtools, &["--version"]),
    ("mdel", Suite::Mtools, &["--version"]),
    ("mdeltree", Suite::Mtools, &["--version"]),
    ("mlabel", Suite::Mtools, &["--version"]),
    ("minfo", Suite::Mtools, &["--version"]),
    ("mtype", Suite::Mtools, &["--version"]),
    ("mkfs.exfat", Suite::Exfatprogs, &["-V"]),
    ("fsck.exfat", Suite::Exfatprogs, &["-V"]),
    ("tune.exfat", Suite::Exfatprogs, &["-V"]),
    ("dump.exfat", Suite::Exfatprogs, &["-V"]),
    ("exfatlabel", Suite::Exfatprogs, &["-V"]),
    ("exfat-populate", Suite::RelanExfat, &["--version"]),
    ("mkfs.btrfs", Suite::BtrfsProgs, &["--version"]),
    ("btrfs", Suite::BtrfsProgs, &["--version"]),
    ("btrfstune", Suite::BtrfsProgs, &["--version"]),
    ("btrfs-image", Suite::BtrfsProgs, &["--version"]),
    ("sfdisk", Suite::UtilLinux, &["--version"]),
    ("parted", Suite::Parted, &["--version"]),
];

fn pinned(name: &str) -> Option<(Suite, &'static [&'static str])> {
    PINNED
        .iter()
        .find(|(tool, _, _)| *tool == name)
        .map(|(_, suite, probe)| (*suite, *probe))
}

/// A host-tool invocation with its environment pinned.
///
/// `LC_ALL=C`, because the gates read tool output — `dumpe2fs` field names, `e2fsck`
/// verdict text, `mdir` listings — and a translated message would fail them for
/// reasons that have nothing to do with the image.
///
/// Two suites additionally get a vendored configuration file, so that what a gate
/// observes is what this project pins rather than what the host distribution happens
/// to be set up for: `mke2fs` gets `ci/mke2fs.conf`, and mtools gets
/// `ci/mtools.conf`. Routing every call site through here is what makes those pins
/// universal.
///
/// Two tools additionally get `TZ=UTC`, for the same reason at two levels of the
/// format. A FAT directory entry stores local time with no zone, so mtools converts on
/// the way in and on the way out; an exFAT entry stores local time *and* the offset it
/// was local to, so `exfat-populate` records the machine's zone in a byte a gate then
/// reads back. Leaving either to the host would make an image's bytes, and a listing's
/// text, depend on where the machine thinks it is.
pub fn tool(name: &str) -> Command {
    let mut cmd = Command::new(name);
    cmd.env("LC_ALL", "C");
    if name == "mke2fs" {
        cmd.env("MKE2FS_CONFIG", mke2fs_config());
    }
    if pinned(name).is_some_and(|(suite, _)| suite == Suite::Mtools) {
        cmd.env("MTOOLSRC", mtools_config());
        cmd.env("TZ", "UTC");
    }
    if pinned(name).is_some_and(|(suite, _)| suite == Suite::RelanExfat) {
        cmd.env("TZ", "UTC");
    }
    cmd
}

/// The vendored `mke2fs.conf`. Every `mke2fs` image is built under it (via [`tool`]),
/// so what the gates compare against is the feature set this project pins rather than
/// the host distribution's defaults.
pub fn mke2fs_config() -> PathBuf {
    ci_dir().join("mke2fs.conf")
}

/// The vendored `mtools.conf`. mtools reads the host's configuration before whatever
/// `MTOOLSRC` names, and the later file wins, so pointing at this one is what makes a
/// machine's own settings unable to change what a gate observes.
pub fn mtools_config() -> PathBuf {
    ci_dir().join("mtools.conf")
}

pub fn ci_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci")
}

/// Whether `name` is runnable, printing a loud skip banner when it is not.
///
/// A gate that needs a foreign implementation and does not get one has verified
/// nothing, so where the gates are expected to run (CI sets
/// `FERROSYS_REQUIRE_HOST_TOOLS`) a missing tool fails the run outright rather than
/// passing in silence.
///
/// A tool from a pinned suite is also held to that suite's version: under
/// `FERROSYS_REQUIRE_HOST_TOOLS` a different version is a hard failure — the run
/// would otherwise claim an oracle it did not consult — and elsewhere it is reported
/// once per gate, so a local divergence from CI reads as what it is.
pub fn available(name: &str) -> bool {
    // An unpinned tool is asked `-V` and judged on whether anything came back at all.
    let (suite, args) = pinned(name).unwrap_or((Suite::E2fsprogs, &["-V"]));

    // Presence, not success. An exit status says nothing useful here: `-V` is not
    // every tool's version flag, and `fsck.fat` is deliberately pointed at a device it
    // will fail on. Any output means the binary exists and ran, which is the question;
    // the arguments only have to make it exit promptly rather than block on input.
    let Ok(probe) = tool(name).args(args).output() else {
        return missing(name);
    };
    let banner = format!(
        "{}{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr)
    );
    if banner.is_empty() && !probe.status.success() {
        return missing(name);
    }
    if pinned(name).is_some() {
        check_version(name, suite, &banner);
    }
    true
}

/// Record that the test on this thread is returning without having asserted, and why.
///
/// A test that returns is counted as a test that passed. The runner that holds a tier to a
/// floor names a file in `FERROSYS_NOT_RUN_LOG`, and each such return adds a line to it: the
/// target the test is in, its name, whether the run asked for it, and the reason. The floor
/// is held against the tests that ran, and each target against the tests in it the run asked
/// for. Where no runner asked, nothing is written.
pub fn not_run(why: &str) {
    record("asked", why);
}

/// Record that the test on this thread is a gate that runs only when asked, and returns
/// without having asserted because the run did not ask for it.
pub fn not_asked(why: &str) {
    record("not asked", why);
}

fn record(asked: &str, why: &str) {
    use std::io::Write as _;
    if let Some(log) = std::env::var_os("FERROSYS_NOT_RUN_LOG")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
    {
        let target = env!("CARGO_CRATE_NAME");
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        // One write a line: tests run on threads of their own, and a line written in pieces
        // is interleaved with another test's.
        let _ = file.write_all(format!("{target}\t{test}\t{asked}\t{why}\n").as_bytes());
    }
}

/// Whether the suite runs from the repository, whose files `needs` names, and not from the
/// published package.
///
/// The package holds this crate alone: its tests and their fixtures, and neither the fuzz
/// corpus nor the scripts under `ci/`. A test that reads one of those has nothing to read
/// there, and records that it did not run. In the repository the same file missing is a file
/// that went, and the test that reads it fails.
pub fn in_repository(needs: &str) -> bool {
    if ci_dir().is_dir() {
        return true;
    }
    eprintln!("\n!!! SKIPPING: the published package does not hold {needs} !!!\n");
    not_run(&format!("the published package does not hold {needs}"));
    false
}

/// Report a tool that is not there, and decide whether that ends the run.
fn missing(name: &str) -> bool {
    assert!(
        std::env::var_os("FERROSYS_REQUIRE_HOST_TOOLS").is_none(),
        "host-tool gate requires `{name}` but it was not found on PATH"
    );
    eprintln!(
        "\n!!! SKIPPING host-tool gate: `{name}` not found on PATH — \
         correctness was NOT verified against the foreign implementation !!!\n"
    );
    not_run(&format!("`{name}` is not on PATH"));
    false
}

/// Hold a pinned tool's version banner to the release its suite is pinned at.
fn check_version(name: &str, suite: Suite, banner: &str) {
    if banner.contains(&suite.marker(name)) {
        return;
    }
    let version = suite.version();
    assert!(
        std::env::var_os("FERROSYS_REQUIRE_HOST_TOOLS").is_none(),
        "the gates pin `{name}` at {version} as their oracle, but the one on PATH \
         does not report it. It answered:\n{banner}"
    );
    eprintln!(
        "note: `{name}` is not the {version} the gates are written against — a \
         divergence may not reproduce under CI's pinned oracle"
    );
}

/// The macOS corpus `ci/fetch-macos-corpus.sh` unpacks, or `None`, with a loud banner, where it
/// is absent and absence is allowed.
///
/// The script is asked where the corpus is and which release it pins, so the pin is written
/// once. A cache unpacked from another release is not this corpus, and reads as absent. Under
/// `FERROSYS_REQUIRE_HOST_TOOLS` an absent corpus fails the run, as a missing tool does: a gate
/// that read nothing verified nothing.
pub fn macos_corpus() -> Option<PathBuf> {
    if !in_repository("the script that fetches the macOS corpus") {
        return None;
    }
    let ask = |flag: &str| {
        let out = Command::new("bash")
            .arg(ci_dir().join("fetch-macos-corpus.sh"))
            .arg(flag)
            .output()
            .expect("run ci/fetch-macos-corpus.sh");
        assert!(
            out.status.success(),
            "ci/fetch-macos-corpus.sh {flag} failed"
        );
        String::from_utf8(out.stdout)
            .expect("the script answers in text")
            .trim()
            .to_string()
    };
    let dir = PathBuf::from(ask("--print-prefix"));
    let pinned = ask("--print-sha256");
    let marker = std::fs::read_to_string(dir.join(".complete")).unwrap_or_default();
    if marker.trim() == pinned {
        return Some(dir);
    }
    assert!(
        std::env::var_os("FERROSYS_REQUIRE_HOST_TOOLS").is_none(),
        "a gate that reads the macOS corpus requires it at {}, which ci/fetch-macos-corpus.sh \
         unpacks",
        dir.display()
    );
    eprintln!(
        "\n!!! SKIPPING a gate that reads the macOS corpus: no corpus at {} — run \
         ci/fetch-macos-corpus.sh — correctness was NOT verified against macOS !!!\n",
        dir.display()
    );
    not_run("the macOS corpus is not in the cache");
    None
}

/// An image as a block dump of the macOS corpus holds it: the runs of nonzero blocks at their
/// addresses, and zeros everywhere else, served as a seekable source.
#[derive(Clone)]
pub struct Dump {
    /// The image's size in bytes.
    pub size: u64,
    /// The first byte of each run and the run's bytes, in address order.
    runs: Arc<Vec<(u64, Vec<u8>)>>,
    pos: u64,
}

impl Dump {
    /// Parse a dump as the corpus stores it, and the digest its index records for it: SHA-256
    /// over each run's header and blocks, the terminating header excluded.
    ///
    /// The layout is an 8-byte magic, the image size as a little-endian `u64` and the block
    /// size as a `u32`, then runs of a first block (`u64`) and a block count (`u32`) followed by
    /// that many blocks, ended by a run whose count is zero.
    pub fn parse(bytes: &[u8]) -> (Self, String) {
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8"));
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4"));
        assert_eq!(&bytes[..8], b"BLKDUMP1", "a block dump");
        let size = u64_at(8);
        let block = u64::from(u32_at(16));
        let mut at = 20;
        let mut runs = Vec::new();
        let mut digest = Sha256::new();
        loop {
            let first = u64_at(at);
            let count = u64::from(u32_at(at + 8));
            if count == 0 {
                break;
            }
            digest.update(&bytes[at..at + 12]);
            at += 12;
            let len = usize::try_from(count * block).expect("a run fits in memory");
            digest.update(&bytes[at..at + len]);
            runs.push((first * block, bytes[at..at + len].to_vec()));
            at += len;
        }
        let dump = Self {
            size,
            runs: Arc::new(runs),
            pos: 0,
        };
        (dump, hex(&digest.finalize()))
    }

    /// Write each run at its address in `image`, which is as long as the dump's and zeros.
    pub fn copy_to(&self, image: &mut [u8]) {
        for (at, run) in self.runs.iter() {
            let at = usize::try_from(*at).expect("an image in memory");
            image[at..at + run.len()].copy_from_slice(run);
        }
    }
}

impl Read for Dump {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let left = usize::try_from(self.size - self.pos).unwrap_or(usize::MAX);
        let want = buf.len().min(left);
        // The last run starting at or before the position: it holds the position, or a hole
        // runs from its end to the next run's start.
        let next = self.runs.partition_point(|(start, _)| *start <= self.pos);
        let held = next.checked_sub(1).map(|i| &self.runs[i]);
        let n = match held {
            Some((start, data)) if self.pos < start + data.len() as u64 => {
                let from = usize::try_from(self.pos - start).expect("inside a run");
                let n = want.min(data.len() - from);
                buf[..n].copy_from_slice(&data[from..from + n]);
                n
            }
            _ => {
                let end = self.runs.get(next).map_or(self.size, |(start, _)| *start);
                let n = want.min(usize::try_from(end - self.pos).unwrap_or(usize::MAX));
                buf[..n].fill(0);
                n
            }
        };
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Dump {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.size.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

/// Bytes as lower-case hex, two digits each, as the corpus records a digest.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Run `e2fsck -fn`: the ground truth that a filesystem is healthy, so that anything
/// the reader objects to is the reader's fault — and, run over an image this crate
/// wrote, the foreign verdict on the writer. The error carries everything the checker
/// said, both streams labeled.
///
/// The verdict is what the checker said as well as how it exited. Under `-n` the pinned
/// `e2fsck` passes over some faults, a group descriptor checksum among them, and a run that
/// met nothing else exits zero (observed). A healthy filesystem's report is the five passes
/// and the line that totals them.
pub fn e2fsck_clean(path: &Path) -> Result<(), String> {
    let out = tool("e2fsck")
        .args(["-f", "-n"])
        .arg(path)
        .output()
        .map_err(|e| format!("spawn e2fsck: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let fault = stdout.lines().find(|line| {
        !line.is_empty() && !line.starts_with("Pass ") && !line.contains(" non-contiguous), ")
    });
    if out.status.success() && fault.is_none() {
        Ok(())
    } else {
        Err(format!(
            "e2fsck exited {:?}, first complaint {fault:?}\nstdout:\n{stdout}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Run `fsck.fat -n`: the FAT family's counterpart to [`e2fsck_clean`], and the same
/// contract. `-n` answers no to every repair, so the image is never modified.
///
/// **The exit status is not the whole verdict.** The pinned `fsck.fat` reports a backup
/// boot sector that differs from the primary, declines to fix it, and exits zero
/// (observed). So a clean check here is a zero exit *and* output made of nothing but the
/// lines [`is_clean_fsck_fat_line`] admits.
///
/// The `Ok` case carries what the checker said. A FAT checker's summary line is a
/// count of files and used clusters, which is a second opinion on what an image
/// contains and is worth having where a gate wants to assert it; a caller that does
/// not can ignore it.
pub fn fsck_fat_clean(path: &Path) -> Result<String, String> {
    fsck_fat(path, is_clean_fsck_fat_line)
}

/// [`fsck_fat_clean`] for a FAT32 of fewer clusters than the type's fewest, which the pinned
/// `fsck.fat` checks in full after a warning of three lines that says so (observed). Those
/// lines are admitted here, and the warning is required: without it the volume is some other.
pub fn fsck_undersized_fat32_clean(path: &Path) -> Result<String, String> {
    let said = fsck_fat(path, |line| {
        is_clean_fsck_fat_line(line)
            || line.starts_with("Warning: Filesystem is FAT32 according to ")
            || (line.starts_with("  but has only ")
                && line.ends_with(" clusters, less than the required minimum of 65525."))
            || line == "  This may lead to problems on some systems."
    })?;
    if said.contains("less than the required minimum of 65525.") {
        Ok(said)
    } else {
        Err(format!(
            "fsck.fat found clusters enough for a FAT32\n{said}"
        ))
    }
}

/// Run `fsck.fat -n`, clean where `clean_line` admits every line it prints.
fn fsck_fat(path: &Path, clean_line: fn(&str) -> bool) -> Result<String, String> {
    let out = tool("fsck.fat")
        .arg("-n")
        .arg(path)
        .output()
        .map_err(|e| format!("spawn fsck.fat: {e}"))?;
    verdict("fsck.fat", &out, clean_line)
}

/// A checker's verdict from how it exited and from every line it printed: clean where the
/// exit is zero and `clean_line` admits each line of both streams.
fn verdict(
    name: &str,
    out: &std::process::Output,
    clean_line: fn(&str) -> bool,
) -> Result<String, String> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let said = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    if !out.status.success() {
        return Err(format!("{name} exited {:?}\n{said}", out.status.code()));
    }
    let unexpected: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|line| !clean_line(line))
        .collect();
    if unexpected.is_empty() {
        Ok(said)
    } else {
        Err(format!(
            "{name} exited 0 and reported {unexpected:?}\n{said}"
        ))
    }
}

/// Whether `line` is one `fsck.fat -n` prints for a volume it found nothing to report
/// about: its banner, or the summary that counts the files and clusters it walked, as
/// `<image>: 3 files, 12/4087 clusters`. The pinned release's clean output is those two
/// lines and nothing else (observed).
pub fn is_clean_fsck_fat_line(line: &str) -> bool {
    let summary = line
        .rsplit_once(": ")
        .and_then(|(_, counts)| counts.strip_suffix(" clusters"))
        .and_then(|counts| counts.split_once(" files, "))
        .is_some_and(|(files, clusters)| {
            let whole =
                |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            whole(files)
                && clusters
                    .split_once('/')
                    .is_some_and(|(used, total)| whole(used) && whole(total))
        });
    line.is_empty() || line.starts_with("fsck.fat ") || summary
}

/// Run `fsck.exfat -n`: the exFAT family's counterpart to [`e2fsck_clean`], and the
/// same contract. `-n` answers no to every repair, so the image is never modified.
///
/// **The exit status is not the whole verdict.** The pinned `fsck.exfat` reports a
/// directory entry of a type it does not know, is answered no, and then calls the volume
/// clean and exits zero (observed). So a clean check here is a zero exit *and* output made
/// of nothing but the lines [`is_clean_fsck_exfat_line`] admits.
///
/// The `Ok` case carries what the checker said, for the reason [`fsck_fat_clean`]'s
/// does: the summary line counts the directories and files it found, which is a second
/// opinion on what an image contains.
///
/// Every damage a gate here inflicts is answered with status 4, "errors left
/// uncorrected", because `-n` corrects nothing. The distinction that matters is
/// between zero and everything else, so the status is reported rather than matched:
/// 8 is an operation error and 16 a command line this crate got wrong, and reading
/// either as "the image is bad" would turn a broken gate into a finding.
pub fn fsck_exfat_clean(path: &Path) -> Result<String, String> {
    let out = tool("fsck.exfat")
        .arg("-n")
        .arg(path)
        .output()
        .map_err(|e| format!("spawn fsck.exfat: {e}"))?;
    verdict("fsck.exfat", &out, is_clean_fsck_exfat_line)
}

/// Whether `line` is one `fsck.exfat -n` prints for a volume it found nothing to report
/// about: the suite's banner, or the summary that calls the volume clean and counts what it
/// walked, as `<image>: clean. directories 1, files 0`. The pinned release's clean output
/// is those two lines and nothing else (observed).
pub fn is_clean_fsck_exfat_line(line: &str) -> bool {
    let summary = line
        .rsplit_once(": clean. directories ")
        .and_then(|(_, counts)| counts.split_once(", files "))
        .is_some_and(|(directories, files)| {
            let whole =
                |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            whole(directories) && whole(files)
        });
    line.is_empty() || line.starts_with("exfatprogs version : ") || summary
}

/// Run `btrfs check`: the btrfs family's counterpart to [`e2fsck_clean`], and the same
/// contract. It repairs nothing unless asked to with `--repair`, so the exit status is a
/// verdict rather than a report of what was fixed and the image is never modified.
///
/// **The exit status is not the whole verdict.** Where a mirrored block group holds a copy of a
/// tree block that fails its checksum, the checker says so on a line of its own, reads the other
/// copy, and exits zero with "no error found". So a clean check here is a zero exit *and* output
/// made of nothing but the lines [`is_clean_check_line`] admits.
///
/// `extra` is what the caller adds ahead of the image — `--check-data-csum` reads every
/// data extent back and verifies it against the checksum tree, which is a second question
/// about the same image and the one gate no other family here has an analogue for.
///
/// The `Ok` case carries what the checker said, for the reason [`fsck_fat_clean`]'s does:
/// the summary counts the bytes it found in each tree, which is a second opinion on what
/// an image contains.
pub fn btrfs_check_clean(path: &Path, extra: &[&str]) -> Result<String, String> {
    let out = tool("btrfs")
        .arg("check")
        .args(extra)
        .arg(path)
        .output()
        .map_err(|e| format!("spawn btrfs check: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let said = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    if !out.status.success() {
        return Err(format!(
            "btrfs check exited {:?}\n{said}",
            out.status.code()
        ));
    }
    let unexpected: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|line| !is_clean_check_line(line))
        .collect();
    if unexpected.is_empty() {
        Ok(said)
    } else {
        Err(format!(
            "btrfs check exited 0 and reported {unexpected:?}\n{said}"
        ))
    }
}

/// Whether `line` is one `btrfs check` prints for an image it found nothing to report about:
/// a stage heading, the opening, the filesystem's identity, or a summary count. The pinned
/// release's clean output is all of them and nothing else.
pub fn is_clean_check_line(line: &str) -> bool {
    const SUMMARY: &[&str] = &[
        "Opening filesystem to check...",
        "Checking filesystem on ",
        "UUID: ",
        "total csum bytes: ",
        "total tree bytes: ",
        "total fs tree bytes: ",
        "total extent tree bytes: ",
        "btree space waste bytes: ",
        "file data blocks allocated: ",
        " referenced ",
    ];
    let stage = line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] checking "))
        .is_some_and(|(step, _)| step.ends_with("/8"));
    line.is_empty()
        || stage
        || SUMMARY.iter().any(|start| line.starts_with(start))
        || (line.starts_with("found ") && line.ends_with(" bytes used, no error found"))
}

/// Run `exfat-populate` over `image`, driving it with `script`.
///
/// This is the exFAT family's counterpart to `mcopy`: what puts a tree into a volume
/// this crate did not write, so a reader can be asked to read an image whose every
/// layout decision belongs to another implementation. `exfatprogs` has no tool for it —
/// a `mkfs.exfat` volume holds a label, a reserved slot, a bitmap, and an up-case table,
/// and never a file — so the second implementation of the format is what fills one.
///
/// The script's grammar is documented in `ci/exfat-populate.c`. It is handed over on
/// standard input rather than through a file, so a gate's tree is written where the gate
/// reads it and there is no temporary path to clean up.
///
/// The error carries everything the program said, which is where `libexfat`'s own
/// diagnostics come out.
pub fn exfat_populate(image: &Path, script: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::process::Stdio;

    let mut child = tool("exfat-populate")
        .arg(image)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn exfat-populate: {e}"))?;
    child
        .stdin
        .take()
        .expect("the child was spawned with a piped standard input")
        .write_all(script.as_bytes())
        .map_err(|e| format!("write the script to exfat-populate: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait for exfat-populate: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "exfat-populate exited {:?}\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// A source that fails every read once its switch is thrown, the way a disk returning an
/// error does: with a kind other than `UnexpectedEof`, which is how a source says it ended
/// rather than failed. A seek still succeeds, as it does on such a disk.
///
/// The switch is shared, so a test opens a reader over a sound source, throws it, and then
/// asks the reader for something.
pub struct Failing<R> {
    inner: R,
    failing: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<R> Failing<R> {
    /// A source reading `inner` until the switch handed back with it is set.
    pub fn new(inner: R) -> (Self, std::rc::Rc<std::cell::Cell<bool>>) {
        let failing = std::rc::Rc::new(std::cell::Cell::new(false));
        let source = Self {
            inner,
            failing: std::rc::Rc::clone(&failing),
        };
        (source, failing)
    }
}

impl<R: std::io::Read> std::io::Read for Failing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.failing.get() {
            return Err(std::io::Error::other("the medium failed"));
        }
        self.inner.read(buf)
    }
}

impl<R: std::io::Seek> std::io::Seek for Failing<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// The block a [`BadBlock`] source fails, in bytes: the sector most disks report an error for.
pub const BAD_BLOCK: u64 = 4096;

/// The blocks a [`BadBlock`] source gave bytes of, by number.
pub type BlocksRead = std::rc::Rc<std::cell::RefCell<std::collections::BTreeSet<u64>>>;

/// A source with one block no read gets a byte of, the way a disk with one bad sector has: a
/// read that begins before it stops at it, and one that begins inside it fails, every time.
///
/// It also keeps which blocks were read, so a gate reads an image once with none bad and then
/// has each block it needed fail in turn.
pub struct BadBlock<R> {
    inner: R,
    bad: Option<u64>,
    read: BlocksRead,
}

impl<R> BadBlock<R> {
    /// A source reading `inner`, but for its block numbered `bad` where one is given.
    pub fn new(inner: R, bad: Option<u64>) -> (Self, BlocksRead) {
        let read = BlocksRead::default();
        let source = Self {
            inner,
            bad,
            read: std::rc::Rc::clone(&read),
        };
        (source, read)
    }
}

impl<R: std::io::Read + std::io::Seek> std::io::Read for BadBlock<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let at = self.inner.stream_position()?;
        let mut want = buf.len();
        if let Some(bad) = self.bad {
            if at / BAD_BLOCK == bad && want > 0 {
                return Err(std::io::Error::other("the medium failed"));
            }
            if let Some(before) = (bad * BAD_BLOCK).checked_sub(at) {
                want = want.min(usize::try_from(before).unwrap_or(usize::MAX));
            }
        }
        let got = self.inner.read(&mut buf[..want])?;
        if got > 0 {
            let last = (at + got as u64 - 1) / BAD_BLOCK;
            self.read.borrow_mut().extend(at / BAD_BLOCK..=last);
        }
        Ok(got)
    }
}

impl<R: std::io::Seek> std::io::Seek for BadBlock<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// The ranges read of a [`Watched`] source, in the order they were read.
pub type RangesRead = std::rc::Rc<std::cell::RefCell<Vec<std::ops::Range<u64>>>>;

/// A source that keeps the ranges read of it.
pub struct Watched<R> {
    inner: R,
    ranges: RangesRead,
}

impl<R> Watched<R> {
    /// A source reading `inner`, and where it keeps what was read.
    pub fn new(inner: R) -> (Self, RangesRead) {
        let ranges = RangesRead::default();
        let source = Self {
            inner,
            ranges: std::rc::Rc::clone(&ranges),
        };
        (source, ranges)
    }
}

impl<R: std::io::Read + std::io::Seek> std::io::Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let from = self.inner.stream_position()?;
        let got = self.inner.read(buf)?;
        self.ranges.borrow_mut().push(from..from + got as u64);
        Ok(got)
    }
}

impl<R: std::io::Seek> std::io::Seek for Watched<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Names that leave ASCII, for a FAT or exFAT tree an outside reader reads back: every name
/// a path under `/`, with the bytes the file holds.
///
/// Long-name lengths at and beside each thirteen-unit slot boundary and at the format's 255;
/// letters from Latin-1, Greek, Cyrillic and fullwidth forms; "Straße" beside "STRASSE", one
/// name under a simple up-case table and two under full case folding; a case pair of Greek
/// names, each in a directory of its own; and characters outside the Basic Multilingual Plane,
/// each a surrogate pair, among them a name of exactly 255 UTF-16 units.
pub fn names_beyond_ascii() -> Vec<(String, Vec<u8>)> {
    let mut names: Vec<String> = [
        "café.txt",
        "naïve résumé.md",
        "Ωμέγα",
        "Привет мир",
        "ＡＢＣ全角",
        "Straße",
        "STRASSE",
        "𝔉𝔯𝔞𝔨𝔱𝔲𝔯",
    ]
    .iter()
    .map(|name| (*name).to_string())
    .collect();
    for units in [12usize, 13, 14, 25, 26, 27, 38, 39, 40, 254, 255] {
        // One non-ASCII letter at the end, so each long name is held to the slot it ends in.
        names.push(format!("{}é", "n".repeat(units - 1)));
    }
    // A pair counts two units, so 253 letters after one reach 255.
    names.push(format!("\u{1F600}{}", "z".repeat(253)));
    let mut tree: Vec<(String, Vec<u8>)> = names
        .into_iter()
        .map(|name| {
            let bytes = name.as_bytes().to_vec();
            (format!("/{name}"), bytes)
        })
        .collect();
    tree.push(("/lower/ωμέγα".to_string(), b"lower".to_vec()));
    tree.push(("/upper/ΩΜΈΓΑ".to_string(), b"upper".to_vec()));
    tree
}

/// The CRC-32C a btrfs keeps at the start of `block`, of all that follows the field.
pub fn btrfs_checksum(block: &[u8]) -> [u8; 4] {
    (!ferrosys::crc32c(!0, &block[32..])).to_le_bytes()
}

/// Where `image` holds each copy of a btrfs filesystem's superblock and of its tree blocks, by
/// their checksum, which is the CRC-32C.
#[cfg(feature = "btrfs")]
pub fn btrfs_blocks(image: &[u8]) -> Vec<std::ops::Range<usize>> {
    let node = {
        let options = ferrosys::OpenOptions::new().policy(ferrosys::ReadPolicy::Lenient);
        let volume = ferrosys::btrfs::Volume::open_with(std::io::Cursor::new(image), &options);
        volume.expect("the filesystem opens").node_size() as usize
    };
    let holds = |block: &std::ops::Range<usize>| {
        image.get(block.clone()).is_some_and(|held| {
            held[..4] == btrfs_checksum(held) && held[4..32].iter().all(|&byte| byte == 0)
        })
    };
    let supers = [64 << 10, 64 << 20].map(|at| at..at + 4096);
    let nodes = (0..image.len()).step_by(4096).filter_map(|at| {
        let zeros = image[at..at + 32].iter().all(|&byte| byte == 0);
        (!zeros).then_some(at..at + node)
    });
    supers.into_iter().chain(nodes).filter(holds).collect()
}

/// Where `image` holds each object of an APFS container that takes one block, by its checksum.
#[cfg(feature = "apfs")]
pub fn apfs_blocks(image: &[u8]) -> Vec<std::ops::Range<usize>> {
    use ferrosys::apfs::{Container, ondisk::checksum};
    let options = ferrosys::OpenOptions::new().policy(ferrosys::ReadPolicy::Lenient);
    let container = Container::open_with(std::io::Cursor::new(image), &options);
    let block = container.expect("the container opens").block_size() as usize;
    let sealed = |at: &usize| {
        let held = &image[*at..at + block];
        held[..8].iter().any(|&byte| byte != 0) && held[..8] == checksum(held).to_le_bytes()
    };
    let begins = (0..image.len() - block + 1).step_by(block);
    begins.filter(sealed).map(|at| at..at + block).collect()
}
