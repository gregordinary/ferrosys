//! End-to-end gates for the `ferrosys` binary: it is run as a process, over real files,
//! and judged by what it wrote and the code it exited with.
//!
//! Where a gate needs a host tool — `e2fsck` to check an image, `dumpe2fs` to say what is
//! in it, GNU `tar` to read our archive, `python3` to parse our JSON — it declares the
//! tool and fails loudly when it is missing rather than passing in silence. The whole
//! point of these gates is that a foreign implementation agrees with us, so a gate that
//! quietly skipped the foreign half would be worse than no gate at all.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The binary under test, built by cargo before the test runs.
const FERROSYS: &str = env!("CARGO_BIN_EXE_ferrosys");

const UUID: &str = "f0e17055-0000-4000-8000-000000000000";
const TIME: &str = "1700000000";

// The host-tool helpers below — `tool`, `available`, the version pin, the checkers — mirror
// `ferrosys/tests/util/mod.rs`, function for function and rule for rule. They are a copy
// rather than an include because a crate's packaged tests cannot include a file from a
// sibling crate's directory; a behavioral change here belongs there too, and the reverse.

/// The `e2fsprogs` release the ext gates are written against: the version CI builds from
/// source, and the one whose observed behavior pinned every expected value in these tests.
const E2FSPROGS_VERSION: &str = "1.47.4";

/// The `dosfstools` release the FAT gates are written against, supplying `fsck.fat` as the
/// checker for the volumes they write.
const DOSFSTOOLS_VERSION: &str = "4.2";

/// The `exfatprogs` release the exFAT gates are written against, supplying `fsck.exfat` as
/// the checker for the volumes they write and `mkfs.exfat` as the formatter for the one
/// volume here that this tool did not write.
const EXFATPROGS_VERSION: &str = "1.4.3";

/// The relan/exfat release `exfat-populate` is linked against — the second complete
/// implementation of exFAT, and what puts a tree into a volume this tool had no hand in.
const RELAN_EXFAT_VERSION: &str = "1.4.0";

/// The `btrfs-progs` release the btrfs gates are written against. It supplies `mkfs.btrfs`,
/// which both lays out a filesystem and fills it from a directory, so this family's foreign
/// fixture needs one tool where exFAT's needs two. It also supplies `btrfs`, whose `check` is
/// the foreign judge of every btrfs this tool writes.
const BTRFS_PROGS_VERSION: &str = "7.3";

/// A suite whose tools are held to an exact version, and how each of them says so.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Suite {
    E2fsprogs,
    Dosfstools,
    Exfatprogs,
    RelanExfat,
    BtrfsProgs,
}

impl Suite {
    fn version(self) -> &'static str {
        match self {
            Suite::E2fsprogs => E2FSPROGS_VERSION,
            Suite::Dosfstools => DOSFSTOOLS_VERSION,
            Suite::Exfatprogs => EXFATPROGS_VERSION,
            Suite::RelanExfat => RELAN_EXFAT_VERSION,
            Suite::BtrfsProgs => BTRFS_PROGS_VERSION,
        }
    }

    /// What `name`'s version banner must contain when it is the pinned release.
    ///
    /// A substring rather than a parse, because the suites agree on nothing beyond printing
    /// their name and their version somewhere: `e2fsprogs` writes `mke2fs 1.47.0 (5-Feb-2023)`
    /// and `dosfstools` writes `fsck.fat 4.2 (2021-01-31)`. The trailing character is what
    /// keeps `4.2` from also matching a hypothetical `4.2.1`.
    fn marker(self, name: &str) -> String {
        let version = self.version();
        match self {
            Suite::E2fsprogs => format!("{name} {version} "),
            Suite::Dosfstools => format!("{name} {version} ("),
            // `exfatprogs` names itself and not the binary: every tool in it prints
            // `exfatprogs version : 1.4.3 (…)`, so there is no tool name to match on.
            Suite::Exfatprogs => format!("exfatprogs version : {version} ("),
            // The populator reports the library release it was linked against, since that is
            // what decides how a volume comes out. Its own source is in this tree.
            Suite::RelanExfat => format!("{name} (relan/exfat) {version}"),
            // `btrfs-progs` names the tool ahead of the suite, so the banner carries both.
            // The multiplexer is the suite, and its banner opens on the suite's name.
            Suite::BtrfsProgs if name == "btrfs" => format!("btrfs-progs v{version}\n"),
            Suite::BtrfsProgs => format!("{name}, part of btrfs-progs v{version}\n"),
        }
    }
}

/// Every tool a gate consults that ships in a pinned suite, with the arguments that make it
/// print its version banner. Anything absent from this table (`tar`, `python3`, `getfattr`)
/// is probed for existence alone and has no pin.
///
/// The probe arguments differ per tool because the tools do. `e2fsprogs` answers `-V`
/// throughout; `fsck.fat` prints a banner only when it starts a check, so it is pointed at a
/// device it will fail on and the banner it prints first is the answer.
const PINNED: &[(&str, Suite, &[&str])] = &[
    ("debugfs", Suite::E2fsprogs, &["-V"]),
    ("dumpe2fs", Suite::E2fsprogs, &["-V"]),
    ("e2fsck", Suite::E2fsprogs, &["-V"]),
    ("mke2fs", Suite::E2fsprogs, &["-V"]),
    ("resize2fs", Suite::E2fsprogs, &["-V"]),
    ("fsck.fat", Suite::Dosfstools, &["-n", "/dev/null"]),
    ("mkfs.exfat", Suite::Exfatprogs, &["-V"]),
    ("fsck.exfat", Suite::Exfatprogs, &["-V"]),
    ("exfat-populate", Suite::RelanExfat, &["--version"]),
    ("mkfs.btrfs", Suite::BtrfsProgs, &["--version"]),
    ("btrfs", Suite::BtrfsProgs, &["--version"]),
];

fn pinned(name: &str) -> Option<(Suite, &'static [&'static str])> {
    PINNED
        .iter()
        .find(|(tool, _, _)| *tool == name)
        .map(|(_, suite, probe)| (*suite, *probe))
}

/// A host-tool invocation with its environment pinned.
///
/// `LC_ALL=C`, because the gates read tool output — `dumpe2fs` field names, `tar` listings —
/// and a translated message would fail them for reasons that have nothing to do with the
/// image. `mke2fs` additionally gets the vendored configuration, so the feature set an oracle
/// image carries is the project's, not whatever the host distribution enables.
fn tool(name: &str) -> Command {
    let mut cmd = Command::new(name);
    cmd.env("LC_ALL", "C");
    if name == "mke2fs" {
        cmd.env("MKE2FS_CONFIG", mke2fs_config());
    }
    cmd
}

/// The vendored `mke2fs.conf`, applied at every `mke2fs` call site via [`tool`].
fn mke2fs_config() -> PathBuf {
    ci_dir().join("mke2fs.conf")
}

fn ci_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci")
}

/// Whether `name` is runnable, printing a loud skip banner when it is not.
///
/// A gate that needs a foreign implementation and does not get one has verified nothing, so
/// where the gates are expected to run (CI sets `FERROSYS_REQUIRE_HOST_TOOLS`) a missing tool
/// fails the run outright rather than passing in silence.
///
/// A tool from a pinned suite is also held to that suite's version: under
/// `FERROSYS_REQUIRE_HOST_TOOLS` a different version is a hard failure — the run would
/// otherwise claim an oracle it did not consult — and elsewhere it is reported once per gate,
/// so a local divergence from CI reads as what it is.
fn available(name: &str) -> bool {
    // An unpinned tool is asked `-V` and judged on whether anything came back at all.
    let (suite, args) = pinned(name).unwrap_or((Suite::E2fsprogs, &["-V"]));

    // Presence, not success. An exit status says nothing useful here: `-V` is not every
    // tool's version flag, and `fsck.fat` is deliberately pointed at a device it will fail
    // on. Any output means the binary exists and ran, which is the question; the arguments
    // only have to make it exit promptly rather than block on input.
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

/// The exit codes the tool contracts to, mirroring `e2fsck`'s.
const OK: i32 = 0;
/// Carried out, from a filesystem read past what a strict read refuses.
const DEVIATED: i32 = 1;
const IMAGE_BAD: i32 = 4;
const OPERATIONAL: i32 = 8;
const USAGE: i32 = 16;

/// Run the tool and hand back everything it produced.
fn run(args: &[&str]) -> Output {
    Command::new(FERROSYS)
        .args(args)
        .output()
        .expect("the binary runs")
}

/// Run the tool, feeding `input` to its standard input.
fn run_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(FERROSYS)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input)
        .expect("write the input");
    child.wait_with_output().expect("the binary finishes")
}

/// The exit code a run reported.
fn code(out: &Output) -> i32 {
    out.status.code().expect("the process exited normally")
}

/// A run that must succeed, with its standard output.
fn ok(args: &[&str]) -> Vec<u8> {
    let out = run(args);
    assert_eq!(
        code(&out),
        OK,
        "`ferrosys {}` failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A scratch directory that lives as long as the test.
fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("a scratch directory")
}

/// The path to a file in the scratch directory, as the tool takes it.
fn at(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    dir.path().join(name)
}

/// Format an image of `size` from `archive`, if one is given.
fn format(image: &Path, size: &str, archive: Option<&Path>) -> Output {
    let image = image.to_str().expect("a text path");
    let mut args = vec![
        "format", "--size", size, "--uuid", UUID, "--time", TIME, image,
    ];
    let archive = archive.map(|a| a.to_str().expect("a text path").to_string());
    if let Some(a) = &archive {
        args.insert(1, "--from-tar");
        args.insert(2, a);
    }
    run(&args)
}

/// A tar archive carrying the whole fidelity list: ownership and modes, times to the
/// nanosecond, a fast and a slow symlink, a hard link, device and FIFO nodes, extended
/// attributes inline and in a block, POSIX ACLs, and a directory large enough that the
/// filesystem must index it by hash rather than scan it.
fn fidelity_archive() -> Vec<u8> {
    use tar::{Builder, EntryType, Header};

    let mut b = Builder::new(Vec::new());

    // A directory, a file in it, and the modes and owners that must survive.
    let push = |b: &mut Builder<Vec<u8>>,
                records: Vec<(&str, Vec<u8>)>,
                kind: EntryType,
                path: &str,
                mode: u32,
                uid: u64,
                gid: u64,
                link: Option<&str>,
                device: Option<(u32, u32)>,
                data: &[u8]| {
        let mut recs: Vec<(String, Vec<u8>)> = records
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        recs.push(("path".to_string(), path.as_bytes().to_vec()));
        if let Some(l) = link {
            recs.push(("linkpath".to_string(), l.as_bytes().to_vec()));
        }
        let borrowed: Vec<(&str, &[u8])> = recs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        b.append_pax_extensions(borrowed).expect("pax records");

        let mut h = Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(uid);
        h.set_gid(gid);
        h.set_mtime(1_700_000_000);
        // The ustar header holds 100 bytes of path and of link target. A value longer
        // than that is left out of the header, exactly as the tool itself leaves it out:
        // the PAX record above carries it, and every reader that honours PAX — GNU tar,
        // bsdtar, and the archive source under test — reads it from there.
        let _ = h.set_path(path);
        if let Some(l) = link {
            let _ = h.set_link_name(l);
        }
        if let Some((major, minor)) = device {
            h.set_device_major(major).expect("a major number");
            h.set_device_minor(minor).expect("a minor number");
        }
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append(&h, data).expect("append");
    };

    // The archive's own root member: the filesystem root's mode and ownership.
    push(
        &mut b,
        vec![],
        EntryType::Directory,
        "./",
        0o755,
        0,
        0,
        None,
        None,
        &[],
    );
    push(
        &mut b,
        vec![],
        EntryType::Directory,
        "./etc/",
        0o755,
        0,
        0,
        None,
        None,
        &[],
    );
    // A file with a sub-second time and a non-root owner, carrying an inline attribute.
    push(
        &mut b,
        vec![
            ("mtime", b"1700000000.123456789".to_vec()),
            ("atime", b"1600000000".to_vec()),
            ("ctime", b"1650000000".to_vec()),
            ("SCHILY.xattr.user.note", b"hello".to_vec()),
        ],
        EntryType::Regular,
        "./etc/hostname",
        0o644,
        1000,
        1000,
        None,
        None,
        b"ferrosys\n",
    );
    // A value too large for the inode spills into an external attribute block.
    push(
        &mut b,
        vec![("SCHILY.xattr.user.big", vec![0xcd; 400])],
        EntryType::Regular,
        "./etc/big",
        0o600,
        0,
        0,
        None,
        None,
        &vec![b'x'; 5000],
    );
    // A directory carrying both a POSIX access ACL and a default one, in the version-2
    // form `getxattr` returns — which is what an archiver copies into an archive.
    push(
        &mut b,
        vec![
            ("SCHILY.xattr.system.posix_acl_access", acl_v2_access()),
            ("SCHILY.xattr.system.posix_acl_default", acl_v2_default()),
        ],
        EntryType::Directory,
        "./home/",
        0o750,
        1000,
        1000,
        None,
        None,
        &[],
    );
    // A fast symlink (inline in the inode) and a slow one (in a block).
    push(
        &mut b,
        vec![],
        EntryType::Symlink,
        "./etc/mtab",
        0o777,
        0,
        0,
        Some("/proc/self/mounts"),
        None,
        &[],
    );
    let long_target = "/".to_string() + &"p".repeat(120);
    push(
        &mut b,
        vec![],
        EntryType::Symlink,
        "./etc/long",
        0o777,
        0,
        0,
        Some(&long_target),
        None,
        &[],
    );
    // A hard link: a second name for a file already in the archive.
    push(
        &mut b,
        vec![],
        EntryType::Link,
        "./etc/hostname.link",
        0o644,
        1000,
        1000,
        Some("./etc/hostname"),
        None,
        &[],
    );
    // Device and FIFO nodes.
    push(
        &mut b,
        vec![],
        EntryType::Directory,
        "./dev/",
        0o755,
        0,
        0,
        None,
        None,
        &[],
    );
    push(
        &mut b,
        vec![],
        EntryType::Char,
        "./dev/null",
        0o666,
        0,
        0,
        None,
        Some((1, 3)),
        &[],
    );
    push(
        &mut b,
        vec![],
        EntryType::Block,
        "./dev/sda",
        0o660,
        0,
        6,
        None,
        Some((8, 0)),
        &[],
    );
    push(
        &mut b,
        vec![],
        EntryType::Fifo,
        "./dev/initctl",
        0o600,
        0,
        0,
        None,
        None,
        &[],
    );
    // A directory of more than a thousand names, which no linear directory holds: the
    // filesystem must index it by hash, and reading it back must walk that index.
    push(
        &mut b,
        vec![],
        EntryType::Directory,
        "./many/",
        0o755,
        0,
        0,
        None,
        None,
        &[],
    );
    for i in 0..1200 {
        push(
            &mut b,
            vec![],
            EntryType::Regular,
            &format!("./many/file-{i:05}"),
            0o644,
            0,
            0,
            None,
            None,
            format!("{i}").as_bytes(),
        );
    }

    b.into_inner().expect("finish the archive")
}

/// The version-2 `posix_acl_xattr` bytes for an access ACL naming a user: owner rwx, user
/// 1000 rw-, owning group r-x, mask rwx, other r--.
fn acl_v2_access() -> Vec<u8> {
    vec![
        0x02, 0x00, 0x00, 0x00, // a_version = 2
        0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // USER_OBJ rwx
        0x02, 0x00, 0x06, 0x00, 0xe8, 0x03, 0x00, 0x00, // USER 1000 rw-
        0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff, // GROUP_OBJ r-x
        0x10, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // MASK rwx
        0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // OTHER r--
    ]
}

/// The version-2 bytes for a minimal default ACL, which only a directory may carry.
fn acl_v2_default() -> Vec<u8> {
    vec![
        0x02, 0x00, 0x00, 0x00, // a_version = 2
        0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // USER_OBJ rwx
        0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff, // GROUP_OBJ r-x
        0x20, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff, // OTHER r-x
    ]
}

/// Write the fidelity archive into the scratch directory.
fn write_archive(dir: &tempfile::TempDir) -> PathBuf {
    let path = at(dir, "source.tar");
    std::fs::write(&path, fidelity_archive()).expect("write the archive");
    path
}

// ---------------------------------------------------------------------------
// format
// ---------------------------------------------------------------------------

#[test]
fn a_formatted_image_checks_clean_and_is_reproducible() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let out = format(&image, "64M", None);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    // The summary is a diagnostic, so it goes to the standard error: the artifact of a
    // format is the image, and the standard output stays clear for one the caller asked
    // for.
    assert!(out.stdout.is_empty(), "nothing goes to the standard output");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Filesystem UUID:"));

    // The same inputs write the same bytes. Nothing in the tool reads the clock or a
    // random source, so this holds without a flag asking for it.
    let again = at(&dir, "again.img");
    assert_eq!(code(&format(&again, "64M", None)), OK);
    assert_eq!(
        std::fs::read(&image).expect("read"),
        std::fs::read(&again).expect("read"),
        "two formats from the same inputs wrote different bytes"
    );

    if !available("e2fsck") {
        return;
    }
    e2fsck_clean(&image);
}

#[test]
fn an_image_built_from_an_archive_checks_clean() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    let out = format(&image, "128M", Some(&archive));
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    if !available("e2fsck") {
        return;
    }
    e2fsck_clean(&image);
}

// The three options that decide how a hash-indexed directory orders its names. Each is a
// word in the superblock that the writer builds an index under and every reader then
// descends by, so each is followed from the command line to the superblock, through this
// tool's own lookup, and to the foreign checker, which recomputes every hash in the index.
#[test]
fn every_directory_hash_option_reaches_the_superblock_and_the_index_built_under_it() {
    const SEED: &str = "000102030405060708090a0b0c0d0e0f";
    let dir = scratch();
    let archive = write_archive(&dir);
    let archive = archive.to_str().expect("a text path");
    for (hash, signedness) in [
        ("half_md4", "unsigned"),
        ("half_md4", "signed"),
        ("tea", "unsigned"),
        ("tea", "signed"),
        ("legacy", "unsigned"),
        ("legacy", "signed"),
    ] {
        let image = at(&dir, &format!("{hash}-{signedness}.img"));
        let path = image.to_str().expect("a text path");
        ok(&[
            "format",
            "--from-tar",
            archive,
            "--size",
            "128M",
            "--uuid",
            UUID,
            "--time",
            TIME,
            "--hash",
            hash,
            "--hash-signedness",
            signedness,
            "--hash-seed",
            SEED,
            path,
        ]);

        let report = String::from_utf8(ok(&["inspect", path])).expect("text");
        let field = |name: &str| {
            report
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap_or_else(|| panic!("no `{name}` line in:\n{report}"))
                .trim()
                .to_string()
        };
        assert_eq!(field("Default directory hash:"), hash);
        assert_eq!(field("Directory hash signedness:"), signedness);
        assert_eq!(
            field("Directory Hash Seed:"),
            "00010203-0405-0607-0809-0a0b0c0d0e0f"
        );

        // A name in the indexed directory, found through the index this option built.
        for name in ["/many/file-00000", "/many/file-00617", "/many/file-01199"] {
            ok(&["extract", path, "--stat", name]);
        }

        if available("e2fsck") {
            e2fsck_clean(&image);
        }
    }

    // And with none of the three named: the default algorithm, and the UUID as the seed.
    let image = at(&dir, "default.img");
    let out = format(&image, "128M", Some(Path::new(archive)));
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let report =
        String::from_utf8(ok(&["inspect", image.to_str().expect("a text path")])).expect("text");
    assert!(
        report.contains("Default directory hash:") && report.contains("half_md4"),
        "{report}"
    );
    assert!(
        report
            .lines()
            .any(|line| line.starts_with("Directory Hash Seed:") && line.trim().ends_with(UUID)),
        "the seed defaults to the UUID's bytes:\n{report}"
    );
}

/// Assert `e2fsck -fn` finds nothing to fault, reporting both streams labeled.
///
/// The verdict is what the checker said as well as how it exited: under `-n` it passes over
/// some faults, a group descriptor checksum among them, and a run that met nothing else exits
/// zero (observed). A healthy filesystem's report is the passes and the line that totals them.
fn e2fsck_clean(image: &Path) {
    let report = match checked(tool("e2fsck").args(["-f", "-n"]).arg(image), "e2fsck") {
        Ok(report) => report,
        Err(report) => panic!("e2fsck faulted the image\n{report}"),
    };
    let fault = report.lines().find(|line| {
        !line.is_empty() && !line.starts_with("Pass ") && !line.contains(" non-contiguous), ")
    });
    assert!(fault.is_none(), "e2fsck passed over a fault\n{report}");
}

/// Run a checker and hand back what it said, or the whole of its complaint when it refused.
///
/// The `Ok` case carries the checker's own summary, which is a second opinion on what an
/// image contains and is worth asserting on where a gate wants it. This is the shape
/// `ferrosys/tests/util/mod.rs` uses, so a gate written against one harness reads the same
/// against the other.
fn checked(cmd: &mut Command, name: &str) -> Result<String, String> {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    Err(format!(
        "{name} exited {:?}\nstdout:\n{stdout}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    ))
}

// A host's times carry fractions of a second, which a 128-byte ext inode has no words for: the
// refusal names the fraction rather than a range, and the hint the two ways through.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_tree_with_fractional_times_names_what_a_small_inode_does_not_hold() {
    let dir = scratch();
    let tree = at(&dir, "staging");
    std::fs::create_dir(&tree).expect("staging");
    let file = tree.join("f");
    std::fs::write(&file, b"x").expect("a file");
    let fraction = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 5);
    for path in [&file, &tree] {
        std::fs::File::open(path)
            .and_then(|f| {
                f.set_times(
                    std::fs::FileTimes::new()
                        .set_accessed(fraction)
                        .set_modified(fraction),
                )
            })
            .expect("set the times");
    }
    let image = at(&dir, "fs.img");
    let base = [
        "format",
        "--size",
        "8M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--inode-size",
        "128",
        "--owner",
        "0:0",
        "--from-dir",
        tree.to_str().expect("a text path"),
    ];
    let mut args = base.to_vec();
    args.push(image.to_str().expect("a text path"));
    let out = run(&args);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OPERATIONAL, "{said}");
    assert!(said.contains("holds whole seconds alone"), "{said}");
    assert!(
        said.contains("hint:") && said.contains("--fixed-time"),
        "{said}"
    );
    let mut args = base.to_vec();
    args.extend_from_slice(&["--fixed-time", TIME, image.to_str().expect("a text path")]);
    let out = run(&args);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
}

// Walking a tree records Linux inode metadata and Linux extended attributes, so the
// library builds its directory source on Linux alone and `--from-dir` is carried out
// there. The gate below this one is the other half of that contract.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn an_image_built_from_a_directory_holds_what_the_tree_held() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch();
    let tree = at(&dir, "staging");
    std::fs::create_dir(&tree).expect("staging");
    std::fs::create_dir(tree.join("etc")).expect("etc");
    std::fs::write(tree.join("etc/hostname"), b"ferrosys\n").expect("hostname");
    let init = tree.join("etc/init");
    std::fs::write(&init, b"#!/bin/sh\n").expect("init");
    std::fs::set_permissions(&init, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::os::unix::fs::symlink("/proc/self/mounts", tree.join("etc/mtab")).expect("mtab");

    let image = at(&dir, "fs.img");
    let out = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--from-dir",
        tree.to_str().expect("a text path"),
        // A test run does not run as root, so without this the image would be owned by
        // whoever ran it.
        "--owner",
        "0:0",
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    let image = image.to_str().expect("a text path");
    // The contents are the tree's.
    assert_eq!(
        ok(&["extract", image, "--cat", "/etc/hostname"]),
        b"ferrosys\n"
    );
    // The mode survived, and the ownership override reached the inode.
    let stat = String::from_utf8(ok(&["extract", image, "--stat", "/etc/init", "--json"]))
        .expect("the report is text");
    assert!(stat.contains("\"mode_octal\":\"0755\""), "{stat}");
    assert!(stat.contains("\"uid\":0"), "{stat}");
    assert!(stat.contains("\"gid\":0"), "{stat}");
    // A symlink is the link it is, not what it points at.
    let stat = String::from_utf8(ok(&["extract", image, "--stat", "/etc/mtab", "--json"]))
        .expect("the report is text");
    assert!(stat.contains("\"target\":\"/proc/self/mounts\""), "{stat}");

    if available("e2fsck") {
        e2fsck_clean(Path::new(image));
    }
}

// The round trip in the tool's own terms: a tree in, an image, and the tree back out.
// Both halves are Linux's, since walking and writing a tree both touch Linux inode
// metadata and Linux extended attributes.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_tree_survives_a_round_trip_through_an_image() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = scratch();
    let tree = at(&dir, "staging");
    std::fs::create_dir_all(tree.join("etc")).expect("etc");
    std::fs::create_dir_all(tree.join("var/empty")).expect("var/empty");
    std::fs::write(tree.join("etc/hostname"), b"ferrosys\n").expect("hostname");
    let init = tree.join("etc/init");
    std::fs::write(&init, b"#!/bin/sh\nexec /sbin/init\n").expect("init");
    std::fs::set_permissions(&init, std::fs::Permissions::from_mode(0o750)).expect("chmod");
    std::fs::hard_link(&init, tree.join("etc/init-alias")).expect("hard link");
    std::os::unix::fs::symlink("/proc/self/mounts", tree.join("etc/mtab")).expect("mtab");

    // No --owner: the tree is this process's, so writing it back needs no privilege, and
    // what is being checked is fidelity rather than ownership.
    let image = at(&dir, "fs.img");
    let out = run(&[
        "format",
        "--size",
        "auto",
        "--slack",
        "10%",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--from-dir",
        tree.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // The destination is made by the tool, so a caller names where the tree goes rather
    // than preparing the place first.
    let unpacked = at(&dir, "unpacked");
    let out = run(&[
        "extract",
        image.to_str().expect("a text path"),
        "--to-dir",
        unpacked.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(summary.contains("Names written:"), "{summary}");

    // The tree that came back is the tree that went in: names, contents, modes, and the
    // sharing a hard link expresses.
    let names = |root: &Path| {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("read") {
                let path = entry.expect("entry").path();
                if std::fs::symlink_metadata(&path).expect("stat").is_dir() {
                    pending.push(path.clone());
                }
                found.push(
                    path.strip_prefix(root)
                        .expect("under the root")
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        found.sort();
        found
    };
    assert_eq!(names(&tree), names(&unpacked));
    assert_eq!(
        std::fs::read(unpacked.join("etc/init")).expect("read"),
        b"#!/bin/sh\nexec /sbin/init\n"
    );
    let mode = std::fs::symlink_metadata(unpacked.join("etc/init"))
        .expect("stat")
        .mode();
    assert_eq!(mode & 0o7777, 0o750);
    assert_eq!(
        std::fs::read_link(unpacked.join("etc/mtab")).expect("read the link"),
        Path::new("/proc/self/mounts")
    );
    assert_eq!(
        std::fs::symlink_metadata(unpacked.join("etc/init"))
            .expect("stat")
            .ino(),
        std::fs::symlink_metadata(unpacked.join("etc/init-alias"))
            .expect("stat")
            .ino(),
        "the two names did not come back as one file"
    );
    // Nothing the filesystem makes for itself is written into the tree.
    assert!(!unpacked.join("lost+found").exists());

    // And the tree that came back builds the same image the first one did, which is the
    // round trip closing: --from-dir over the extraction, byte for byte.
    let again = at(&dir, "again.img");
    let out = run(&[
        "format",
        "--size",
        "auto",
        "--slack",
        "10%",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--from-dir",
        unpacked.to_str().expect("a text path"),
        again.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // A destination that already holds something is refused, and the tree that is there
    // is left alone.
    let out = run(&[
        "extract",
        image.to_str().expect("a text path"),
        "--to-dir",
        unpacked.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is not empty"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    if available("e2fsck") {
        e2fsck_clean(&image);
        e2fsck_clean(&again);
    }
}

// The other half: where there is no directory source, `--from-dir` says so and the
// destination is left alone, the same as every other planning failure.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[test]
fn from_dir_is_refused_where_there_is_no_directory_source() {
    let dir = scratch();
    let tree = at(&dir, "staging");
    std::fs::create_dir(&tree).expect("staging");

    let image = at(&dir, "fs.img");
    let out = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--from-dir",
        tree.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ]);
    // Not a usage error: the command line is understood, and the tool cannot carry it out.
    assert_eq!(
        code(&out),
        OPERATIONAL,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--from-dir"), "{said}");
    assert!(said.contains("--from-tar"), "{said}");
    // The refusal happens while planning, so nothing was created at the destination.
    assert!(!image.exists(), "the destination was created anyway");
}

#[test]
fn format_writes_the_selected_base_profile() {
    // `-t` makes ext2 and ext3 first-class on the command line: one flag seeds the base
    // feature set, the image checks clean, and `inspect` reads the profile back as the one
    // that was asked for. The whole ext lineage the writer emits is reachable this way.
    let dir = scratch();
    for profile in ["ext2", "ext3", "ext4"] {
        let image = at(&dir, &format!("{profile}.img"));
        let path = image.to_str().expect("a text path");
        let out = run(&[
            "format", "-t", profile, "--size", "64M", "--uuid", UUID, "--time", TIME, path,
        ]);
        assert_eq!(
            code(&out),
            OK,
            "format -t {profile} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The realized profile is in the format summary and read back by inspect alike.
        let summary = fields(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            summary["Filesystem profile"], profile,
            "the format summary names the profile it wrote"
        );
        let report = fields(&String::from_utf8_lossy(&ok(&["inspect", path])));
        assert_eq!(
            report["Filesystem family"], "ext",
            "inspect names the family in the report's head"
        );
        assert_eq!(
            report["Filesystem variant"], profile,
            "inspect labels the {profile} image as {profile}"
        );

        if available("e2fsck") {
            e2fsck_clean(&image);
        }
    }
}

#[test]
fn format_refuses_a_destination_that_is_not_a_regular_file() {
    // A format writes only the blocks the filesystem uses, so every byte it does not
    // write must already read as zero. A directory is not a regular file, and neither is
    // a device; the tool refuses both rather than writing a filesystem into whatever was
    // already there.
    let dir = scratch();
    let out = format(dir.path(), "64M", None);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not a regular file"),
        "the refusal says why: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_failed_format_leaves_the_destination_exactly_as_it_was() {
    // Re-running a format line with one option edited, over the image you already have, is
    // what `--force` is for, and a run that fails must not cost that image: it is replaced
    // only by a whole one.
    let dir = scratch();
    let image = at(&dir, "keep.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let sound = std::fs::read(&image).expect("read the image that must survive");

    // Every failure mode that is not the destination's own I/O, one per line of defence:
    // a source that does not parse, a geometry too small to hold its own metadata, a
    // feature set that contradicts itself, and a size below the journal's minimum.
    let bad_archive = at(&dir, "bad.tar");
    std::fs::write(&bad_archive, b"not a tar, just bytes").expect("write");
    let failures: [Vec<&str>; 4] = [
        vec!["--from-tar", bad_archive.to_str().unwrap()],
        vec!["--size", "4M", "--grow", "8T"],
        vec!["-O", "metadata_csum_seed,^metadata_csum"],
        vec!["--size", "4M"],
    ];
    for extra in failures {
        let mut args = vec!["format", "--force", "--size", "16M", "--uuid", UUID];
        args.extend_from_slice(&["--time", TIME]);
        args.extend_from_slice(&extra);
        let path = image.to_str().unwrap().to_string();
        args.push(&path);
        let out = run(&args);
        assert_ne!(code(&out), OK, "{extra:?} must fail");
        assert_eq!(
            std::fs::read(&image).expect("the destination still exists"),
            sound,
            "{extra:?} changed the destination of a format that wrote no filesystem"
        );
        assert!(
            temp_siblings(dir.path()).is_empty(),
            "{extra:?} left a file"
        );
    }
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_source_file_that_cannot_be_read_leaves_the_destination_as_it_was() {
    // A walked tree's files are read as they are placed, which is while the image is being
    // written. A file this run may not read stops it there, and the image already at the
    // destination is whole, with nothing left beside it.
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch();
    let tree = at(&dir, "tree");
    std::fs::create_dir(&tree).expect("mkdir");
    std::fs::write(tree.join("readable"), b"yes").expect("write");
    let closed = tree.join("closed");
    std::fs::write(&closed, b"no").expect("write");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    // A process that may read it anyway, as the superuser may, has nothing to refuse.
    if std::fs::File::open(&closed).is_ok() {
        return;
    }

    let image = at(&dir, "keep.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let sound = std::fs::read(&image).expect("read the image that must survive");
    let out = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--force",
        "--from-dir",
        tree.to_str().unwrap(),
        image.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), OK);
    assert!(
        temp_siblings(dir.path()).is_empty(),
        "nothing is left beside it"
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("closed"), "the file is named: {said}");
    assert_eq!(
        std::fs::read(&image).expect("the destination still exists"),
        sound,
        "a run that could not read its source changed the destination"
    );
}

#[test]
#[cfg(unix)]
fn an_archive_named_as_a_pipe_is_read_as_a_stream() {
    // What a shell's `<(command)` names: a file with nothing to seek back over. It is read
    // whole, as the standard input is, and the image is the one the same archive makes as a
    // regular file.
    let dir = scratch();
    let archive = write_archive(&dir);
    let from_file = at(&dir, "file.img");
    assert_eq!(code(&format(&from_file, "16M", Some(&archive))), OK);

    let pipe = at(&dir, "archive.pipe");
    let made = Command::new("mkfifo").arg(&pipe).status();
    if !made.is_ok_and(|status| status.success()) {
        return;
    }
    let bytes = std::fs::read(&archive).expect("read the archive");
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .open(pipe)
                .expect("open the pipe");
            out.write_all(&bytes).expect("write the archive");
        })
    };
    let from_pipe = at(&dir, "pipe.img");
    let out = format(&from_pipe, "16M", Some(&pipe));
    writer.join().expect("the writer");
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        std::fs::read(&from_pipe).expect("read"),
        std::fs::read(&from_file).expect("read"),
        "the archive read as a stream made another image"
    );
}

#[test]
fn a_fat_label_outside_ascii_is_refused_and_names_the_character() {
    // The label's field holds bytes of an OEM code page the volume does not record, and the
    // argument's UTF-8 bytes are other characters in every one: `fsck.fat` removes a label
    // written from them.
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let out = run(&[
        "format",
        "-t",
        "fat16",
        "--size",
        "16M",
        "--volume-id",
        "1A2B3C4D",
        "--time",
        TIME,
        "--label",
        "\u{c4}\u{d6}",
        image.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), OK);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("outside ASCII"), "{said}");
    assert!(!image.exists(), "a refused label wrote an image");
}

#[test]
fn detect_says_a_source_could_not_be_read_and_gives_no_verdict_on_it() {
    // A directory opens and does not read. That is no answer about what it holds, so the
    // standard output carries none.
    let dir = scratch();
    let out = run(&["detect", dir.path().to_str().unwrap()]);
    assert_ne!(code(&out), OK);
    assert!(
        out.stdout.is_empty(),
        "a source that could not be read was given a verdict: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Bytes that are no filesystem are an answer, and still one.
    let blob = at(&dir, "blob");
    std::fs::write(&blob, vec![0u8; 1 << 20]).expect("write");
    let out = run(&["detect", blob.to_str().unwrap()]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "unrecognized\n");
}

#[test]
fn help_for_a_subcommand_is_that_subcommands_help() {
    for command in ["format", "inspect", "extract", "detect", "identity"] {
        assert_eq!(
            ok(&["help", command]),
            ok(&[command, "--help"]),
            "help {command}"
        );
    }
    assert_ne!(ok(&["help", "extract"]), ok(&["help"]));
}

#[test]
fn a_file_already_at_the_destination_is_replaced_only_where_the_run_is_told_to() {
    // A mistyped path names an image worth keeping as readily as a name nothing holds. So a
    // format takes a new name, refuses one something holds, in every family and whatever it
    // is, and `--force` is what replaces it, with a whole image and nothing left beside it.
    let dir = scratch();
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        let line = |extra: &[&str]| {
            let mut argv = vec!["format", "-t", family];
            argv.extend_from_slice(&options);
            argv.extend_from_slice(extra);
            argv.push(path);
            run(&argv)
        };
        let said = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
        let out = line(&[]);
        assert_eq!(code(&out), OK, "{family}: {}", said(&out));
        let fresh = std::fs::read(&image).expect("read");

        std::fs::write(&image, b"not to be lost").expect("write");
        let out = line(&[]);
        assert_eq!(code(&out), OPERATIONAL, "{family}");
        assert!(
            said(&out).contains("already exists") && said(&out).contains("--force"),
            "{family}: {}",
            said(&out)
        );
        assert_eq!(std::fs::read(&image).expect("read"), b"not to be lost");
        // A dry run writes nothing, so what is at the path is nothing to it.
        assert_eq!(code(&line(&["--dry-run"])), OK, "{family}");
        assert_eq!(std::fs::read(&image).expect("read"), b"not to be lost");

        let out = line(&["--force"]);
        assert_eq!(code(&out), OK, "{family}: {}", said(&out));
        assert!(
            std::fs::read(&image).expect("read") == fresh,
            "{family}: the image is the one written to a new name"
        );
        assert!(temp_siblings(dir.path()).is_empty(), "{family}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_at_the_destination_is_something_there_and_is_replaced_itself() {
    // A link is refused as a file is, whether or not what it leads to is there. Replaced, it
    // is the link that goes, and the file it led to is as it was.
    let dir = scratch();
    let target = at(&dir, "kept");
    std::fs::write(&target, b"kept").expect("write");
    let image = at(&dir, "link.img");
    for leads_to in [&target, &at(&dir, "nowhere")] {
        std::os::unix::fs::symlink(leads_to, &image).expect("link");
        let out = format(&image, "16M", None);
        assert_eq!(code(&out), OPERATIONAL);
        assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
        let path = image.to_str().expect("a text path");
        ok(&[
            "format", "--force", "--size", "16M", "--uuid", UUID, "--time", TIME, path,
        ]);
        let meta = std::fs::symlink_metadata(&image).expect("the image");
        assert!(meta.file_type().is_file());
        assert_eq!(meta.len(), 16 << 20);
        std::fs::remove_file(&image).expect("remove");
    }
    assert_eq!(std::fs::read(&target).expect("read"), b"kept");
    assert!(!at(&dir, "nowhere").exists());
}

/// A USTAR archive holding `/payload`, six bytes, and nothing else.
fn payload_archive() -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_path("payload").expect("path");
    h.set_size(6);
    h.set_mode(0o644);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(1_700_000_000);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_cksum();
    b.append(&h, &b"ORIGIN"[..]).expect("append");
    b.into_inner().expect("finish the archive")
}

/// A run of `args` written to `dest`, which must be refused as a file the run reads and
/// left exactly as it was.
fn refused_as_its_own_source(args: &[&str], dest: &Path) {
    let before = std::fs::read(dest).expect("read the destination");
    let mut argv = args.to_vec();
    argv.push(dest.to_str().expect("a text path"));
    let out = run(&argv);
    assert_eq!(
        code(&out),
        OPERATIONAL,
        "{argv:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("is a file this run reads"),
        "the refusal says why: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dest).expect("the destination still exists"),
        before,
        "{argv:?} changed a destination it refused"
    );
}

#[test]
fn a_format_that_replaces_its_own_source_reads_it_first() {
    // An archive's members and a tree's files are read as each is placed, while the image is
    // written beside the destination. So a destination that is one of them, by its own name or
    // another, is replaced once it has been read, and the image holds what it held.
    let dir = scratch();
    let archive = at(&dir, "aliased-input.tar");
    let bytes = payload_archive();
    let tar = archive.to_str().expect("a text path").to_string();
    let hard = at(&dir, "hard-link.tar");
    for dest in [&archive, &hard] {
        std::fs::write(&archive, &bytes).expect("write the archive");
        if dest == &hard {
            std::fs::hard_link(&archive, &hard).expect("hard link");
        }
        let dest = dest.to_str().expect("a text path");
        let line = |extra: &[&str]| {
            let mut argv = vec!["format", "-t", "ext2", "--size", "16M", "--uuid", UUID];
            argv.extend_from_slice(&["--time", TIME, "--from-tar", &tar]);
            argv.extend_from_slice(extra);
            argv.push(dest);
            run(&argv)
        };
        assert_eq!(code(&line(&[])), OPERATIONAL);
        assert_eq!(std::fs::read(&archive).expect("read"), bytes);
        let out = line(&["--force"]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(ok(&["extract", "--cat", "/payload", dest]), b"ORIGIN");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let tree = at(&dir, "staging");
        std::fs::create_dir(&tree).expect("staging");
        let inside = tree.join("previous.img");
        std::fs::write(&inside, b"an image already in the tree").expect("write");
        let dest = inside.to_str().expect("a text path");
        let staged = tree.to_str().expect("a text path");
        ok(&[
            "format",
            "--force",
            "-t",
            "ext2",
            "--size",
            "16M",
            "--uuid",
            UUID,
            "--time",
            TIME,
            "--from-dir",
            staged,
            dest,
        ]);
        assert_eq!(
            ok(&["extract", "--cat", "/previous.img", dest]),
            b"an image already in the tree"
        );
    }
}

#[test]
fn an_archive_extracted_over_its_own_image_is_refused() {
    // The image is read while the archive is written, so an archive written in place over
    // the image would truncate what is left to read.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let path = image.to_str().expect("a text path");
    refused_as_its_own_source(&["extract", path, "--to-tar"], &image);
    let hard = at(&dir, "hard-link.img");
    std::fs::hard_link(&image, &hard).expect("hard link");
    refused_as_its_own_source(&["extract", path, "--to-tar"], &hard);
}

/// The temporary files a run writes beside its destination, by name, so a gate can assert there are
/// none.
fn temp_siblings(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("read the scratch directory")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".ferrosys-") && n.ends_with(".tmp"))
        .collect()
}

#[test]
fn a_dry_run_reports_the_geometry_and_writes_nothing() {
    // The safe way to discover what a format would cost: the layout reported is the same
    // value the write would use, so it is exact — and the destination is never opened, so
    // a dry run over an image you already have cannot touch it.
    let dir = scratch();
    let image = at(&dir, "never-written.img");
    let out = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--dry-run",
        image.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!image.exists(), "a dry run created the destination");
    let report = fields(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(report["Block count"], "4096");
    // The reservation is what a dry run is worth reading for: it is the one cost nothing
    // else in the summary would show.
    assert_eq!(report["Reserved GDT blocks"], "64");

    // And the geometry it reported is the geometry a real format then realizes.
    let real = at(&dir, "real.img");
    let written = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        real.to_str().unwrap(),
    ]);
    assert_eq!(code(&written), OK);
    let after = fields(&String::from_utf8_lossy(&written.stderr));
    for key in [
        "Block count",
        "Inode count",
        "Reserved GDT blocks",
        "Grows online to",
    ] {
        assert_eq!(
            report[key], after[key],
            "{key} differs between the dry run and the write"
        );
    }
    // What only a written filesystem can report: what it has left.
    assert!(
        !report.contains_key("Free blocks"),
        "a dry run has no free count to report"
    );
    assert_eq!(after["Free blocks"], "2710");
}

#[test]
fn an_auto_size_fits_the_contents_and_slack_leaves_room_in_it() {
    let dir = scratch();
    let archive = write_archive(&dir);

    // Sized to the archive rather than to a number the caller guessed.
    let fitted = at(&dir, "fitted.img");
    let out = run(&[
        "format",
        "--size",
        "auto",
        "--from-tar",
        archive.to_str().unwrap(),
        "--uuid",
        UUID,
        "--time",
        TIME,
        fitted.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let tight = fields(&String::from_utf8_lossy(&out.stderr));
    let blocks: u64 = tight["Block count"].parse().expect("a block count");
    let free: u64 = tight["Free blocks"].parse().expect("a free count");
    // The image on disk is the size the search settled on, and nothing was rounded into
    // it afterwards.
    let block_size: u64 = tight["Block size"].parse().expect("a block size");
    assert_eq!(
        std::fs::metadata(&fitted).expect("the image exists").len(),
        blocks * block_size
    );

    // The same contents with a fifth of the filesystem left free: a larger filesystem, and
    // one whose own free count says so.
    let roomy = at(&dir, "roomy.img");
    let out = run(&[
        "format",
        "--size",
        "auto",
        "--slack",
        "20%",
        "--from-tar",
        archive.to_str().unwrap(),
        "--uuid",
        UUID,
        "--time",
        TIME,
        roomy.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let loose = fields(&String::from_utf8_lossy(&out.stderr));
    let roomy_blocks: u64 = loose["Block count"].parse().expect("a block count");
    let roomy_free: u64 = loose["Free blocks"].parse().expect("a free count");
    assert!(
        roomy_blocks > blocks,
        "{roomy_blocks} blocks with slack is not larger than {blocks} without"
    );
    // A fifth of the filesystem, as the share is measured: whole blocks, rounded down.
    assert!(
        roomy_free >= roomy_blocks / 5,
        "{roomy_free} of {roomy_blocks} blocks free is under the fifth that was asked for"
    );
    assert!(free < roomy_free);

    // A named size and --slack together is a usage error, not a silently ignored option.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--slack",
        "20%",
        "--uuid",
        UUID,
        "--time",
        TIME,
        at(&dir, "never.img").to_str().unwrap(),
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(!at(&dir, "never.img").exists());

    if !available("e2fsck") {
        return;
    }
    // The tightest filesystem this tool writes, judged by something that is not this tool.
    e2fsck_clean(&fitted);
    e2fsck_clean(&roomy);
}

#[test]
fn a_small_filesystem_formats_at_the_defaults() {
    // The growth reservation is bounded by the filesystem it is reserved from, so `Max` —
    // the default — cannot be the reason a small image fails to format. Filling the resize
    // inode's whole map costs more blocks than any of these sizes has to spare, so each of
    // them is a size the share bound is what makes formattable.
    let dir = scratch();
    for (size, profile, reserved) in [
        ("1M", "ext2", "4"),
        ("4M", "ext2", "16"),
        ("8M", "ext4", "32"),
        ("16M", "ext4", "64"),
    ] {
        let image = at(&dir, &format!("small-{size}.img"));
        let out = run(&[
            "format",
            "--size",
            size,
            "-t",
            profile,
            "--uuid",
            UUID,
            "--time",
            TIME,
            image.to_str().unwrap(),
        ]);
        assert_eq!(
            code(&out),
            OK,
            "{size} {profile} must format at the defaults: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = fields(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            report["Reserved GDT blocks"], reserved,
            "{size} reservation"
        );
        if available("e2fsck") {
            e2fsck_clean(&image);
        }
    }

    // Below the journal's own minimum an ext4 filesystem still cannot be built — that is a
    // journal's 1024 blocks, not the reservation — and the failure says so and names the
    // way out. This is the message a first-time user gets, so it is worth pinning.
    let image = at(&dir, "too-small.img");
    let out = run(&[
        "format",
        "--size",
        "4M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        image.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no room for a journal"), "{stderr}");
    assert!(
        stderr.contains("hint:"),
        "the failure names the option to change: {stderr}"
    );
    assert!(stderr.contains("-t ext2"), "{stderr}");
    assert!(stderr.contains("-O ^has_journal,^orphan_file"), "{stderr}");

    // Both spellings the hint offers are run, because a hint that names a flag
    // combination the tool then refuses sends the caller from one error to another.
    // `-O ^has_journal` alone is such a combination — the default profile carries
    // `orphan_file`, which requires a journal — so the hint names the pair.
    // `-O ^has_journal` alone is refused with the same two spellings as its hint.
    let image = at(&dir, "no-journal.img");
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "-O",
        "^has_journal",
        image.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("orphan_file requires has_journal"),
        "{stderr}"
    );
    assert!(
        stderr.contains("hint:")
            && stderr.contains("-t ext2")
            && stderr.contains("-O ^has_journal,^orphan_file"),
        "{stderr}"
    );
    for way_out in [vec!["-t", "ext2"], vec!["-O", "^has_journal,^orphan_file"]] {
        let image = at(&dir, "way-out.img");
        let mut args = vec!["format", "--force", "--size", "4M", "--uuid", UUID];
        args.extend_from_slice(&["--time", TIME]);
        args.extend_from_slice(&way_out);
        args.push(image.to_str().unwrap());
        let out = run(&args);
        assert_eq!(
            code(&out),
            OK,
            "the hint's `{}` builds a filesystem: {}",
            way_out.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn format_takes_its_time_from_the_environment_when_the_option_is_absent() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let out = Command::new(FERROSYS)
        .args(["format", "--size", "64M", "--uuid", UUID])
        .arg(&image)
        .env("SOURCE_DATE_EPOCH", TIME)
        .output()
        .expect("the binary runs");
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    // And it is the same image the option would have written: one input, two ways in.
    let explicit = at(&dir, "explicit.img");
    assert_eq!(code(&format(&explicit, "64M", None)), OK);
    assert_eq!(
        std::fs::read(&image).expect("read"),
        std::fs::read(&explicit).expect("read")
    );

    // With neither, the tool has no clock to fall back on, and says so.
    let neither = at(&dir, "neither.img");
    let out = Command::new(FERROSYS)
        .args(["format", "--size", "64M", "--uuid", UUID])
        .arg(&neither)
        .env_remove("SOURCE_DATE_EPOCH")
        .output()
        .expect("the binary runs");
    assert_eq!(code(&out), USAGE);
}

// ---------------------------------------------------------------------------
// inspect
// ---------------------------------------------------------------------------

/// The `KEY: value` pairs a `dumpe2fs -h`-shaped report prints, by key.
fn fields(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[test]
fn inspect_agrees_with_dumpe2fs_field_by_field() {
    // This is what earns the claim that the tool reimplements `dumpe2fs`'s inspection
    // natively: not that it prints something, but that what it prints is what e2fsprogs
    // prints, field by field, about the same image.
    if !available("dumpe2fs") {
        return;
    }
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);

    let ours = fields(&String::from_utf8_lossy(&ok(&[
        "inspect",
        image.to_str().expect("a text path"),
    ])));
    let theirs = tool("dumpe2fs")
        .arg("-h")
        .arg(&image)
        .output()
        .expect("spawn dumpe2fs");
    let theirs = fields(&String::from_utf8_lossy(&theirs.stdout));

    // Every field both tools name must agree. A field one of them does not print (their
    // "Fragment size", our "Block groups") is not a disagreement.
    let shared = [
        "Filesystem volume name",
        "Filesystem UUID",
        "Filesystem magic number",
        "Filesystem state",
        "Errors behavior",
        "Filesystem OS type",
        "Inode count",
        "Block count",
        "Reserved block count",
        "Free blocks",
        "Free inodes",
        "First block",
        "Block size",
        "Group descriptor size",
        "Reserved GDT blocks",
        "Blocks per group",
        "Inodes per group",
        "Inode blocks per group",
        "Flex block group size",
        "First inode",
        "Inode size",
        "Journal inode",
        "Orphan file inode",
        "Default directory hash",
        "Directory Hash Seed",
        "Checksum type",
        "Checksum seed",
    ];
    for key in shared {
        let ours = ours
            .get(key)
            .unwrap_or_else(|| panic!("inspect prints {key}"));
        let theirs = theirs
            .get(key)
            .unwrap_or_else(|| panic!("dumpe2fs prints {key}"));
        assert_eq!(ours, theirs, "the two tools disagree about {key}");
    }

    // The feature line is compared as a set: both print the same names, and the order
    // they print them in says nothing about whether the same features are present.
    let sorted = |s: &str| {
        let mut v: Vec<&str> = s.split_whitespace().collect();
        v.sort_unstable();
        v.join(" ")
    };
    let f = "Filesystem features";
    assert_eq!(
        sorted(&ours[f]),
        sorted(&theirs[f]),
        "the two tools disagree about which features the image carries"
    );
}

#[test]
fn format_applies_the_label_inode_and_reserved_options() {
    let dir = scratch();
    let image = at(&dir, "labelled.img");
    let path = image.to_str().expect("a text path");
    // 256 MiB is two whole groups, so `--inodes 5000` and `--reserved-percent 1.5` have
    // exact, checkable outcomes.
    let out = run(&[
        "format",
        "--size",
        "256M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--label",
        "rootfs",
        "--inodes",
        "5000",
        "--reserved-percent",
        "1.5",
        path,
    ]);
    assert_eq!(
        code(&out),
        OK,
        "format failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report = fields(&String::from_utf8_lossy(&ok(&["inspect", path])));
    assert_eq!(report["Filesystem volume name"], "rootfs");
    // The writer emits ext4, and inspect labels it as the variant its feature words
    // classify to, in the report's family-neutral head.
    assert_eq!(report["Filesystem family"], "ext");
    assert_eq!(report["Filesystem variant"], "ext4");
    // 5000 spread across two groups, each rounded up to fill its inode-table blocks.
    assert_eq!(report["Inode count"], "5024");
    // floor(65536 blocks * 1.5%), computed exactly, no floating point.
    assert_eq!(report["Reserved block count"], "983");
}

#[test]
fn format_refuses_an_over_long_label_and_an_out_of_range_percent() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let path = image.to_str().expect("a text path");

    // Seventeen bytes of label is one too many: a usage error, caught before any file is
    // opened, so nothing is written.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--label",
        "0123456789abcdefX",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(!image.exists(), "a refused format writes nothing");

    // A reserved percentage past the 50% ceiling is refused the same way.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--reserved-percent",
        "60",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
}

#[test]
fn inspect_reports_every_group_and_scans_by_default() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    // Large enough to have several groups, so the group table has something to say.
    assert_eq!(code(&format(&image, "512M", None)), OK);

    let text = String::from_utf8(ok(&[
        "inspect",
        "--groups",
        image.to_str().expect("a text path"),
    ]))
    .expect("the report is text");
    assert!(text.contains("GROUP"), "the group table has a header");
    // Four groups at 32768 blocks each, and each one named.
    for group in 0..4 {
        assert!(
            text.lines().any(|l| l.starts_with(&format!("{group} "))),
            "group {group} is in the table"
        );
    }
    // The scan ran, and found nothing.
    assert!(text.contains("no findings"));
}

/// Make an ext superblock claim about four billion block groups of one block and one inode
/// each, with its block and inode totals agreeing with that many — a superblock that opens,
/// and whose group count no image holds.
///
/// The primary superblock sits at byte 1024: `s_inodes_count` at 0x00, `s_blocks_count_lo` at
/// 0x04, `s_first_data_block` at 0x14, `s_blocks_per_group` at 0x20 and `s_inodes_per_group`
/// at 0x28, each a little-endian u32.
fn claim_four_billion_groups(bytes: &mut [u8]) {
    let first = u32::from_le_bytes(bytes[1024 + 0x14..1024 + 0x18].try_into().expect("a word"));
    let groups = u32::MAX - first;
    bytes[1024..1024 + 0x04].copy_from_slice(&groups.to_le_bytes());
    bytes[1024 + 0x04..1024 + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[1024 + 0x20..1024 + 0x24].copy_from_slice(&1u32.to_le_bytes());
    bytes[1024 + 0x28..1024 + 0x2c].copy_from_slice(&1u32.to_le_bytes());
}

#[test]
fn inspect_groups_survives_a_hostile_group_count() {
    // A crafted superblock can claim ~4 billion block groups (`blocks_count` maxed,
    // `blocks_per_group` of one). The group listing must not pre-size a vector from that
    // count: reserving capacity for it would ask for hundreds of gigabytes and abort the
    // process before a single descriptor was read. The descriptor loop grows as real
    // descriptors are found, is bounded above whatever the count claims, and stops where the
    // image runs out — a clean image-bad exit, not a crash.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    // Small on purpose: the loop reads descriptors until it runs off the end of the
    // image, so the image's size, not the claimed group count, bounds the work.
    assert_eq!(code(&format(&image, "16M", None)), OK);

    let mut bytes = std::fs::read(&image).expect("read the image");
    claim_four_billion_groups(&mut bytes);
    std::fs::write(&image, &bytes).expect("write the image");

    let out = run(&["inspect", "--groups", image.to_str().expect("a text path")]);
    // An aborted (signal-killed) process has no exit code, so reading one at all is half
    // the assertion: the preallocation crash would fail here.
    let exit = out
        .status
        .code()
        .expect("the process exited rather than aborting");
    assert_eq!(
        exit,
        IMAGE_BAD,
        "a hostile group count is a bad image, not a crash:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn one_bad_image_extracts_to_the_same_exit_code_whichever_destination_it_is_given() {
    // The exit code says what kind of failure it was, and the kind cannot depend on where
    // the output was going: one image that cannot be read is a bad filesystem through
    // `--to-tar` and must be a bad filesystem through `--to-dir` too. A caller reading 8
    // from one and 4 from the other would conclude the run was the tool's fault in one case
    // and the image's in the other, about the same bytes.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);

    // The root inode's type, rewritten to a regular file: the superblock still parses, and
    // the tree cannot be walked because its root is not a directory. `i_mode` opens the
    // inode, little-endian, so the high byte carries the type bits.
    let bad = at(&dir, "bad.img");
    let mut bytes = std::fs::read(&image).expect("read");
    let root_inode = inode_table_offset(&bytes) + 256;
    bytes[root_inode + 1] = 0x81;
    std::fs::write(&bad, &bytes).expect("write");
    let path = bad.to_str().expect("a text path");

    let tar = at(&dir, "out.tar");
    let to_tar = run(&[
        "extract",
        path,
        "--to-tar",
        tar.to_str().expect("a text path"),
    ]);
    let out = at(&dir, "unpacked");
    let to_dir = run(&[
        "extract",
        path,
        "--to-dir",
        out.to_str().expect("a text path"),
    ]);

    assert_eq!(
        code(&to_tar),
        IMAGE_BAD,
        "--to-tar:\n{}",
        String::from_utf8_lossy(&to_tar.stderr)
    );
    assert_eq!(
        code(&to_dir),
        code(&to_tar),
        "--to-dir reports a different kind of failure about the same image:\n{}",
        String::from_utf8_lossy(&to_dir.stderr)
    );
}

#[test]
fn inspect_groups_is_bounded_by_more_than_the_length_the_image_claims() {
    // The other half of the same hostile count, and the one a bound on the *image* does not
    // catch: a file that claims 32 GiB and occupies nothing. Every descriptor offset lands
    // inside the claimed length, so every read succeeds, and a loop bounded only by that
    // gathers tens of gigabytes of tuples and renders a string of the same order — from a
    // file taking up no disk blocks at all.
    //
    // So the listing has a ceiling of its own, and a run that reaches it says the listing is
    // short rather than passing it off as the whole table.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);

    let mut bytes = std::fs::read(&image).expect("read the image");
    claim_four_billion_groups(&mut bytes);
    std::fs::write(&image, &bytes).expect("write the image");
    // Sparse: the length is a claim, and the file still occupies what it did.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&image)
        .expect("open the image")
        .set_len(32 << 30)
        .expect("claim 32 GiB");

    // `--quick` so the scan is not what this measures: the group listing is.
    let out = run(&[
        "inspect",
        "--groups",
        "--quick",
        image.to_str().expect("a text path"),
    ]);
    assert!(
        out.status.code().is_some(),
        "the process exited rather than aborting"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("groups listed; the rest were not read"),
        "a listing that stopped short says so:\n{stdout}"
    );
}

#[test]
fn inspect_json_parses_as_json() {
    // Validated by a real parser, not by one we wrote: our own JSON writer agreeing with
    // our own JSON reader would prove nothing.
    if !available("python3") {
        return;
    }
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);
    let json = ok(&[
        "inspect",
        "--json",
        "--groups",
        image.to_str().expect("a text path"),
    ]);

    // The judge parses with a foreign implementation and then checks *values*, not key
    // presence: the fields a consumer reads must equal what the format was given (the
    // UUID, the time, the 64 MiB of 4 KiB blocks) or what the profile pins (the
    // feature lists, a clean scan, and the unknown-feature words, which must be
    // reported as zero rather than omitted — an absent field would read as though an
    // image carrying a foreign feature carried none).
    let judge = r#"
import json, sys
doc = json.load(sys.stdin)
# Every document this tool emits names its shape with the same field, so a consumer
# reads one key wherever it looks.
assert doc["schema"] == 4, doc["schema"]
assert "version" not in doc, "the envelope field is `schema` in every document"
# The head means the same thing whatever family answered, so a consumer that reads only
# these five fields and the findings never learns what a group descriptor is.
assert doc["family"] == "ext", doc["family"]
assert doc["variant"] == "ext4", doc["variant"]
assert doc["size"] == 64 * 1024 * 1024, doc["size"]
assert doc["allocation_unit"] == 4096, doc["allocation_unit"]
assert doc["identifier"] == "f0e17055-0000-4000-8000-000000000000", doc["identifier"]
assert doc["findings"]["clean"] is True, doc["findings"]
assert doc["findings"]["findings"] == [], doc["findings"]
assert doc["findings"]["source_failures"] == [], doc["findings"]
assert doc["findings"]["schema"] == 4, doc["findings"]
assert doc["findings"]["bad_ranges_unasked"] is False, doc["findings"]
# The body is entirely ext's own, and a later family adds one beside it.
ext = doc["ext"]
sb = ext["superblock"]
assert sb["uuid"] == doc["identifier"], sb["uuid"]
assert sb["block_size"] == 4096, sb["block_size"]
assert sb["blocks"] * sb["block_size"] == doc["size"], sb["blocks"]
assert sb["created"] == 1700000000, sb["created"]
feats = ext["features"]
assert "has_journal" in feats["compat"], feats["compat"]
assert "extent" in feats["incompat"], feats["incompat"]
# The family's own label lives in the head as `variant`, not twice.
assert "profile" not in feats, feats
assert feats["unknown"] == {"compat": 0, "incompat": 0, "ro_compat": 0}, feats["unknown"]
groups = ext["groups"]
assert len(groups) == 1 and groups[0]["group"] == 0, groups
assert groups[0]["free_inodes"] == sb["free_inodes"], groups
"#;
    let mut child = tool("python3")
        .args(["-c", judge])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(&json)
        .expect("write the document");
    let out = child.wait_with_output().expect("python3 finishes");
    assert!(
        out.status.success(),
        "python3 rejected the document or its values:\n{}\n{}",
        String::from_utf8_lossy(&json),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// exit codes
// ---------------------------------------------------------------------------

#[test]
fn the_four_exit_codes_are_reachable_and_distinct() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);
    let path = image.to_str().expect("a text path");

    // 0: a filesystem was read, and it is sound.
    assert_eq!(code(&run(&["inspect", path])), OK);

    // 4: a filesystem was read, and it is bad. Flip a bit in the root inode's mode so the
    // image parses — a superblock is still a superblock — but is self-inconsistent.
    let bad = at(&dir, "bad.img");
    let mut bytes = std::fs::read(&image).expect("read");
    let root_inode = inode_table_offset(&bytes) + 256; // inode 2 is the second entry
    bytes[root_inode] ^= 0xff;
    std::fs::write(&bad, &bytes).expect("write");
    let out = run(&["inspect", bad.to_str().expect("a text path")]);
    assert_eq!(
        code(&out),
        IMAGE_BAD,
        "a corrupted image is bad, not merely described:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The report still came out — a bad filesystem is described *and* faulted.
    assert!(!out.stdout.is_empty());

    // 8: the bytes are not a filesystem at all, so there is no opinion to form.
    let blob = at(&dir, "blob.img");
    std::fs::write(&blob, vec![0x5a; 64 * 1024]).expect("write");
    assert_eq!(
        code(&run(&["inspect", blob.to_str().expect("a text path")])),
        OPERATIONAL
    );

    // 16: the command line could not be understood.
    assert_eq!(code(&run(&["inspect", "--nonesuch", path])), USAGE);
    assert_eq!(code(&run(&["frobnicate"])), USAGE);
    assert_eq!(code(&run(&[])), USAGE);
}

#[test]
fn a_filesystem_another_formatter_wrote_is_not_thereby_bad() {
    // `inspect` answers "is this filesystem sound", not "did I write this". A filesystem
    // `mke2fs` made is not ours, and it is not broken — so it must inspect clean and exit
    // 0. This is the gate that keeps the default verdict threshold honest: `conformance`,
    // the threshold below the default, means *valid ext4 but not the form this tool
    // writes*, and defaulting to it would fault every healthy filesystem from every other
    // formatter.
    if !available("mke2fs") {
        return;
    }
    let dir = scratch();
    for kind in ["ext4", "ext3", "ext2"] {
        let image = at(&dir, &format!("{kind}.img"));
        std::fs::write(&image, vec![0u8; 32 << 20]).expect("make the file");
        let made = tool("mke2fs")
            .args(["-q", "-t", kind])
            .arg(&image)
            .output()
            .expect("spawn mke2fs");
        assert!(
            made.status.success(),
            "mke2fs could not make an {kind} filesystem: {}",
            String::from_utf8_lossy(&made.stderr)
        );

        let out = run(&["inspect", image.to_str().expect("a text path")]);
        assert_eq!(
            code(&out),
            OK,
            "a healthy {kind} filesystem from mke2fs was reported bad:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // And it was really read, not merely opened: the report describes it.
        let report = String::from_utf8_lossy(&out.stdout);
        assert!(
            report.contains("Block count:") && report.contains("no findings"),
            "the {kind} filesystem was scanned:\n{report}"
        );
    }
}

#[test]
fn a_bad_image_is_only_bad_at_the_severity_asked_for() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);
    let bad = at(&dir, "bad.img");
    let mut bytes = std::fs::read(&image).expect("read");
    let root_inode = inode_table_offset(&bytes) + 256;
    bytes[root_inode] ^= 0xff;
    std::fs::write(&bad, &bytes).expect("write");
    let path = bad.to_str().expect("a text path");

    // The default threshold faults it...
    assert_eq!(code(&run(&["inspect", path])), IMAGE_BAD);
    // ...and `never` reports the same findings without reaching a verdict, which is what
    // a caller who wants the report and not the judgement asks for.
    let out = run(&["inspect", "--fail-on", "never", path]);
    assert_eq!(code(&out), OK);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("integrity")
            || String::from_utf8_lossy(&out.stdout).contains("structural"),
        "the findings are still reported"
    );
    // A scan that never ran reaches no verdict either.
    assert_eq!(code(&run(&["inspect", "--quick", path])), OK);
}

/// The byte offset of group 0's inode table, read out of the image's own superblock and
/// first group descriptor.
///
/// The test corrupts an inode, so it has to find one; doing that by hand rather than
/// through the reader keeps the gate honest about what it broke.
fn inode_table_offset(bytes: &[u8]) -> usize {
    let u32_at = |off: usize| {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize
    };
    // The primary superblock is 1024 bytes in; the descriptor table follows the block it
    // sits in. At a 4096-byte block size that is block 1.
    let block_size = 1024usize << u32_at(1024 + 0x18);
    let gdt = block_size; // first_data_block is 0 at 4096 bytes, so the table is block 1
    // bg_inode_table_lo is at offset 8 of the descriptor.
    u32_at(gdt + 8) * block_size
}

// ---------------------------------------------------------------------------
// extract
// ---------------------------------------------------------------------------

#[test]
fn a_tar_survives_a_round_trip_through_a_filesystem() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(
        code(&format(&image, "128M", Some(&archive))),
        OK,
        "the archive formats"
    );

    // Out again, and back in: the second image must be the first one, byte for byte. That
    // is the round trip closing — every name, mode, owner, time, link, device, attribute,
    // and ACL survived, because a single lost bit would move a byte.
    let out_tar = at(&dir, "out.tar");
    assert_eq!(
        code(&run(&[
            "extract",
            image.to_str().expect("a text path"),
            "--to-tar",
            out_tar.to_str().expect("a text path"),
        ])),
        OK
    );

    // Before comparing the two images, prove the hard things are actually in the archive.
    // A byte-identical round trip is symmetric: a field dropped on the way out and never
    // looked for on the way back in would leave both images equal and the gate green,
    // having verified nothing about it. These are the positive controls that keep it
    // honest.
    let tar_bytes = std::fs::read(&out_tar).expect("read the archive");
    let contains = |needle: &[u8]| tar_bytes.windows(needle.len()).any(|w| w == needle);
    assert!(
        contains(b"SCHILY.xattr.system.posix_acl_access"),
        "the archive carries the access ACL"
    );
    assert!(
        contains(b"SCHILY.xattr.system.posix_acl_default"),
        "the archive carries the default ACL"
    );
    // And it carries it in the version-2 form the syscall boundary speaks — the bytes
    // `getxattr` would have returned — not ext4's compact on-disk form, which GNU tar and
    // our own archive source both reject.
    assert!(
        contains(&acl_v2_access()),
        "the ACL travels in the version-2 form, not ext4's on-disk form"
    );
    assert!(
        contains(b"SCHILY.xattr.user.big"),
        "the archive carries the attribute that spilled into a block"
    );
    assert!(
        contains(b"./etc/hostname.link"),
        "the archive carries the hard link"
    );
    assert!(
        contains(b"1700000000.123456789"),
        "the archive carries the sub-second time the header cannot hold"
    );

    // The hash-indexed directory came back whole. Reading it means walking the hash tree,
    // which no linear scan would have found the way through.
    let listing = String::from_utf8(ok(&[
        "extract",
        image.to_str().expect("a text path"),
        "--list",
    ]))
    .expect("text");
    let many = listing
        .lines()
        .filter(|l| l.contains("/many/file-"))
        .count();
    assert_eq!(
        many, 1200,
        "every name in the hash-indexed directory is read back"
    );

    let again = at(&dir, "again.img");
    let out = format(&again, "128M", Some(&out_tar));
    assert_eq!(
        code(&out),
        OK,
        "the archive we wrote is one we can read back:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(&image).expect("read"),
        std::fs::read(&again).expect("read"),
        "the filesystem did not survive the round trip through our own archive"
    );

    if !available("e2fsck") {
        return;
    }
    e2fsck_clean(&again);
}

#[test]
fn gnu_tar_reads_the_archive_we_write() {
    // Round-tripping through our own reader proves nothing about interoperability: it
    // would pass just as well if we had invented a private archive format. A foreign tar
    // reading it is what makes it a tar.
    if !available("tar") {
        return;
    }
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);
    let out_tar = at(&dir, "out.tar");
    assert_eq!(
        code(&run(&[
            "extract",
            image.to_str().expect("a text path"),
            "--to-tar",
            out_tar.to_str().expect("a text path"),
        ])),
        OK
    );

    // GNU tar lists it without complaint. The `x` header our PAX records travel in carries
    // an empty name field, and this is where a foreign tool gets to object to that.
    let out = tool("tar")
        .args(["--xattrs", "-tvf"])
        .arg(&out_tar)
        .output()
        .expect("spawn tar");
    let listing = String::from_utf8_lossy(&out.stdout);
    let complaints = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && complaints.is_empty(),
        "GNU tar objected to our archive:\n{complaints}"
    );
    for name in ["./etc/hostname", "./dev/null", "./etc/mtab"] {
        assert!(listing.contains(name), "GNU tar lists {name}:\n{listing}");
    }
    // It sees the kinds, not just the names: a device is a device, a link is a link.
    // The mode is required *and* one of the two spellings tar uses for the numbers — the
    // parentheses matter, since `&&` binding tighter than `||` would let any listing
    // containing "1, 3" pass without the mode ever being checked.
    assert!(
        listing.contains("crw-rw-rw-") && (listing.contains("1,3") || listing.contains("1, 3")),
        "GNU tar sees the device node:\n{listing}"
    );

    // And it unpacks: the mode and the extended attribute survive into a real directory.
    let unpacked = at(&dir, "unpacked");
    std::fs::create_dir(&unpacked).expect("make the directory");
    let out = tool("tar")
        .args(["--xattrs", "--xattrs-include=*", "-xf"])
        .arg(&out_tar)
        .arg("-C")
        .arg(&unpacked)
        .arg("./etc/hostname")
        .output()
        .expect("spawn tar");
    assert!(
        out.status.success(),
        "GNU tar could not unpack our archive:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hostname = unpacked.join("etc/hostname");
    assert_eq!(
        std::fs::read(&hostname).expect("read the unpacked file"),
        b"ferrosys\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&hostname)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "the mode survived into a real file");
    }
    // The user attribute survived, as GNU tar itself reports it. `getfattr`'s absence is
    // loud under the require-env, not a silent skip: an unrun check must never read as a
    // pass it did not earn.
    if available("getfattr") {
        let out = tool("getfattr")
            .args(["-n", "user.note", "--only-values"])
            .arg(&hostname)
            .output()
            .expect("spawn getfattr");
        assert!(
            out.status.success(),
            "getfattr could not read the attribute:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"hello");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_standard_output_that_will_not_take_the_bytes_is_named_rather_than_the_image() {
    use tar::{Builder, EntryType, Header};

    // A file larger than the output's buffer, so the failure meets the read of the file rather
    // than the flush after it. Every write to `/dev/full` fails as a full device would.
    let dir = scratch();
    let body = vec![b'x'; 3 << 20];
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(1_700_000_000);
    header.set_size(body.len() as u64);
    header.set_path("big").expect("a path");
    header.set_cksum();
    let mut builder = Builder::new(Vec::new());
    builder.append(&header, &body[..]).expect("a member");
    let archive = at(&dir, "big.tar");
    std::fs::write(&archive, builder.into_inner().expect("an archive")).expect("write");
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "64M", Some(&archive))), OK);

    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let out = Command::new(FERROSYS)
        .args([
            "extract",
            image.to_str().expect("a text path"),
            "--cat",
            "/big",
        ])
        .stdout(full)
        .output()
        .expect("the binary runs");
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("standard output"), "{said}");
    assert!(!said.contains("reading the image"), "{said}");
}

#[test]
fn extract_writes_one_artifact_and_nothing_else() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");

    // `--cat` is the file's bytes, and nothing else at all.
    let out = run(&["extract", path, "--cat", "/etc/hostname"]);
    assert_eq!(code(&out), OK);
    assert_eq!(out.stdout, b"ferrosys\n");
    assert!(out.stderr.is_empty());

    // A `..` component is an ascent, which is what reaches a file through the relative links
    // that ascend on a real root filesystem. At the root there is nothing to ascend to, so a
    // run of them stays there rather than naming anything on the machine reading the image.
    for path_in_image in [
        "/etc/../etc/hostname",
        "/../etc/hostname",
        "/etc/../../../etc/hostname",
    ] {
        assert_eq!(
            ok(&["extract", path, "--cat", path_in_image]),
            b"ferrosys\n",
            "{path_in_image}"
        );
    }

    // A path the filesystem does not have is an operational failure, not a bad image: the
    // filesystem is fine, the request was not.
    let out = run(&["extract", path, "--cat", "/nowhere"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(out.stdout.is_empty(), "no bytes are written for no file");

    // The listing names every file, with its mode, owner, and target.
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    assert!(listing.contains("/etc/hostname"));
    assert!(listing.contains("lrwxrwxrwx"), "a symlink reads as one");
    assert!(
        listing.contains("/etc/mtab -> /proc/self/mounts"),
        "a link says where it points"
    );
    assert!(listing.contains("crw-rw-rw-"), "a device reads as one");
    assert!(
        listing.contains("/lost+found"),
        "a listing describes the filesystem, and /lost+found is in it"
    );
}

#[test]
fn stat_reports_one_path_with_its_attributes_and_acls() {
    // The forensic question — what is this file's mode, and what is in its attributes — is
    // one `--stat` answers for a single path, without writing a whole archive and unpacking
    // it. The attributes and the decoded ACLs are the part no other output carries.
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");

    let report =
        String::from_utf8(ok(&["extract", path, "--stat", "/etc/hostname"])).expect("text");
    let stat = fields(&report);
    assert_eq!(stat["Type"], "file");
    // The mode in both spellings: octal, which is how a mode is written, and symbolic.
    assert_eq!(stat["Mode"], "0644 (-rw-r--r--)");
    assert_eq!(stat["Owner"], "1000:1000");
    assert_eq!(stat["Size"], "9");
    // The attribute is the point of the command.
    assert_eq!(stat["Xattr user.note"], "hello");
    // And the sub-second time the archive carried survives into the report.
    assert!(
        stat["Modified"].contains("123456789 ns"),
        "{}",
        stat["Modified"]
    );

    // An ACL comes back as bytes no person reads: it is decoded to the text `getfacl`
    // prints, or it is not really reported at all.
    let report = String::from_utf8(ok(&["extract", path, "--stat", "/home"])).expect("text");
    let stat = fields(&report);
    assert_eq!(stat["Type"], "directory");
    let acl = &stat["Xattr system.posix_acl_access"];
    assert!(acl.contains("user:1000:rw-"), "{acl}");
    assert!(acl.contains("mask::rwx"), "{acl}");
    assert!(
        stat.contains_key("Xattr system.posix_acl_default"),
        "a directory's default ACL is reported too"
    );

    // A path naming a symlink describes the link, not what it points at: a question about a
    // path is a question about that path.
    let report = String::from_utf8(ok(&["extract", path, "--stat", "/etc/mtab"])).expect("text");
    let stat = fields(&report);
    assert_eq!(stat["Type"], "symlink");
    assert_eq!(stat["Symlink target"], "/proc/self/mounts");

    // A path the filesystem does not have is an operational failure, as `--cat`'s is.
    let out = run(&["extract", path, "--stat", "/nowhere"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(out.stdout.is_empty());
}

#[test]
fn the_json_documents_carry_attributes_and_both_spellings_of_a_mode() {
    // A machine reading the listing needs the attributes, which for the forensic use are
    // the headline field. And a mode in JSON has to be decimal, since JSON
    // has no octal literal — so the octal spelling is carried beside it rather than left for
    // the reader to convert and get wrong.
    if !available("python3") {
        return;
    }
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");

    let judge = r#"
import json, sys
doc = json.load(sys.stdin)
assert doc["schema"] == 4, doc["schema"]
by_path = {e["path"]: e for e in doc["entries"]}
h = by_path["/etc/hostname"]
assert h["mode"] == 0o644 and h["mode_octal"] == "0644", h
assert h["uid"] == 1000 and h["type"] == "file", h
# The attribute a listing never carried.
names = {x["name"]: x for x in h["xattrs"]}
assert names["user.note"]["value"] == "hello", names
# An ACL comes with the decoded text beside its stored bytes: the bytes are ext's compact
# form, which no consumer of this document would otherwise be able to read.
home = by_path["/home"]
acls = {x["name"]: x for x in home["xattrs"]}
acl = acls["system.posix_acl_access"]
assert "user:1000:rw-" in acl["acl"], acl
assert acl["value_hex"], acl
# An entry with no attributes says so: the family records them, so the key is there, empty.
assert by_path["/etc"]["xattrs"] == [], by_path["/etc"]
"#;
    let listing = ok(&["extract", path, "--list", "--json"]);
    assert_json(judge, &listing);

    // The same fields, for one path, out of --stat --json.
    let stat_judge = r#"
import json, sys
doc = json.load(sys.stdin)
assert doc["schema"] == 4, doc["schema"]
e = doc["entry"]
assert e["path"] == "/etc/hostname" and e["mode_octal"] == "0644", e
assert e["crtime"] == e["mtime"], e
assert {x["name"] for x in e["xattrs"]} == {"user.note"}, e
"#;
    let stat = ok(&["extract", path, "--stat", "/etc/hostname", "--json"]);
    assert_json(stat_judge, &stat);
}

/// Judge a JSON document with a `python3` program, which fails the gate by assertion.
fn assert_json(program: &str, document: &[u8]) {
    let mut child = tool("python3")
        .args(["-c", program])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(document)
        .expect("write the document");
    let out = child.wait_with_output().expect("python3 finishes");
    assert!(
        out.status.success(),
        "python3 rejected the document or its values:\n{}\n{}",
        String::from_utf8_lossy(document),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_read_is_bounded_by_the_cap_it_is_given() {
    // `--cat` on a hostile image would allocate whatever `i_size` claims, so the library's
    // bound is reachable from the command line. Over the cap the read is refused,
    // because a truncated file returned as a success is the failure that matters: a caller
    // would write an incomplete file and see nothing wrong.
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");

    // /etc/big is 5000 bytes in the fidelity archive.
    let out = run(&[
        "extract",
        path,
        "--max-file-bytes",
        "1K",
        "--cat",
        "/etc/big",
    ]);
    // The cap is the caller's and the file is sound, so the run is one it could not carry
    // out, not a verdict about the filesystem.
    assert_eq!(
        code(&out),
        OPERATIONAL,
        "a file over the cap must not be written"
    );
    assert!(
        out.stdout.is_empty(),
        "no bytes are written before the refusal"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("5000"),
        "the message names the size: {stderr}"
    );
    assert!(stderr.contains("1024"), "and the cap: {stderr}");
    assert!(
        !stderr.contains("malformed"),
        "and calls nothing malformed: {stderr}"
    );
    for how in [&["--to-tar", "-"][..], &["--to-dir", "unpacked"][..]] {
        let mut args = vec!["extract", path, "--max-file-bytes", "1K"];
        let target = dir.path().join("unpacked");
        let target = target.to_str().expect("a text path");
        args.extend(
            how.iter()
                .map(|a| if *a == "unpacked" { target } else { a }),
        );
        let out = run(&args);
        assert_eq!(code(&out), OPERATIONAL, "{how:?}");
    }

    // Under the cap the same file reads whole, so the bound is a bound and not a break.
    let out = run(&[
        "extract",
        path,
        "--max-file-bytes",
        "8K",
        "--cat",
        "/etc/big",
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout.len(), 5000);
}

#[test]
fn a_read_is_bounded_even_when_no_cap_is_given() {
    // The scenario the cap exists for was the out-of-the-box behavior: an inode declaring a
    // size nothing structural bounds, and an extraction writing that many bytes because a
    // hole reads back as zeros. The library's default is no cap, which is right for a caller
    // that knows what it opened; this tool is most often pointed at an image someone else
    // produced, so it derives one from the image's own length.
    if !available("debugfs") || !available("e2fsck") {
        return;
    }
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");

    // A terabyte declared by a sixteen-mebibyte image: legal on its face, since a sparse
    // file's holes cost no storage, and past sixteen times what the image holds. `debugfs`
    // recomputes the inode's checksum as the kernel would, so the image is still sound —
    // which is the point, since a refusal that only fires on a damaged image would prove
    // nothing about this one.
    let out = tool("debugfs")
        .args(["-w", "-R", "sif /etc/big size 1099511627776"])
        .arg(&image)
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");

    let out = run(&["extract", path, "--cat", "/etc/big"]);
    assert_eq!(
        code(&out),
        OPERATIONAL,
        "a file whose declared size dwarfs the image must not be written out by default"
    );
    assert!(
        out.stdout.is_empty(),
        "no bytes are written before the refusal"
    );
    // And the message says where the cap came from, so a run stopped by a default the
    // invocation did not name has somewhere to go.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--max-file-bytes"),
        "the refusal names what raises the cap: {stderr}"
    );
}

#[test]
fn detect_says_what_an_image_is_and_where() {
    // The question a carving pipeline asks. It is deliberately not `inspect`: the answer is
    // one word, and an image that is recognizably ext still classifies even where a strict
    // read would refuse it.
    let dir = scratch();
    for profile in ["ext2", "ext3", "ext4"] {
        let image = at(&dir, &format!("{profile}.img"));
        let out = run(&[
            "format",
            "--size",
            "64M",
            "-t",
            profile,
            "--uuid",
            UUID,
            "--time",
            TIME,
            image.to_str().unwrap(),
        ]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        let answer = ok(&["detect", image.to_str().unwrap()]);
        assert_eq!(
            String::from_utf8_lossy(&answer).trim(),
            profile,
            "detect names the family the feature words classify to"
        );
    }

    // A filesystem inside a larger image is found where it is, and not where it is not.
    let ext4 = at(&dir, "ext4.img");
    let disk = at(&dir, "disk.img");
    let mut bytes = vec![0u8; 1 << 20];
    bytes.extend_from_slice(&std::fs::read(&ext4).expect("read"));
    std::fs::write(&disk, &bytes).expect("write the disk image");
    let answer = ok(&["detect", "--offset", "1M", disk.to_str().unwrap()]);
    assert_eq!(String::from_utf8_lossy(&answer).trim(), "ext4");

    let out = run(&["detect", disk.to_str().unwrap()]);
    assert_eq!(code(&out), OPERATIONAL, "nothing is at offset zero");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "unrecognized",
        "the negative answer is still the run's artifact"
    );
}

#[test]
fn a_pipe_carries_the_filesystem_from_one_run_to_the_next() {
    // The tar goes out on the standard output and back in on the standard input, with no
    // file in between — and it is still the same filesystem.
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);

    let tar = ok(&[
        "extract",
        image.to_str().expect("a text path"),
        "--to-tar",
        "-",
    ]);
    let piped = at(&dir, "piped.img");
    let out = run_with_stdin(
        &[
            "format",
            "--size",
            "128M",
            "--uuid",
            UUID,
            "--time",
            TIME,
            "--from-tar",
            "-",
            piped.to_str().expect("a text path"),
        ],
        &tar,
    );
    assert_eq!(
        code(&out),
        OK,
        "the piped archive formats:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(&image).expect("read"),
        std::fs::read(&piped).expect("read"),
        "the filesystem did not survive the pipe"
    );
}

#[test]
fn a_socket_is_a_typed_error_rather_than_a_missing_file() {
    // tar has no entry type for a socket. Extracting one would have to drop it, and a
    // filesystem that comes back missing a file is worse than one that will not come back
    // at all — so the tool refuses, by name.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    build_image_with_socket(&image);
    let out = run(&[
        "extract",
        image.to_str().expect("a text path"),
        "--to-tar",
        "-",
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    let complaint = String::from_utf8_lossy(&out.stderr);
    assert!(
        complaint.contains("/run/sock") && complaint.contains("socket"),
        "the refusal names the file and why: {complaint}"
    );
}

#[test]
fn atomic_leaves_the_destination_alone_when_the_walk_fails() {
    // A walk fails part-way, and a named destination is created and truncated before it
    // starts — so without `--atomic` the archive that was already there is gone, replaced
    // by the fragment written up to the refusal. A changed byte of file data is met where the
    // file's content is read, and a strict read stops there; what is being pinned is the
    // destination's contents, not the refusal.
    let dir = scratch();
    let image = btrfs_written(&dir, "altered.img");
    let path = image.to_str().expect("a text path");
    change_a_byte_of_the_large_file(&image);

    let out_tar = at(&dir, "existing.tar");
    let previous = b"the archive that was already there";
    std::fs::write(&out_tar, previous).expect("seed the destination");
    let dest = out_tar.to_str().expect("a text path");

    let out = run(&["extract", "--strict", path, "--to-tar", dest, "--atomic"]);
    assert_eq!(code(&out), IMAGE_BAD);
    assert_eq!(
        std::fs::read(&out_tar).expect("the destination still exists"),
        previous,
        "an atomic extract that failed left the destination untouched"
    );
    // And no temporary file survives the failure.
    let strays: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read the scratch directory")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.contains(".ferrosys-"))
        .collect();
    assert!(
        strays.is_empty(),
        "a temporary file was left behind: {strays:?}"
    );

    // The same walk without `--atomic` writes in place, which is what the option exists
    // to opt out of: the destination is truncated before the file that does not read is met.
    let out = run(&["extract", "--strict", path, "--to-tar", dest]);
    assert_eq!(code(&out), IMAGE_BAD);
    assert_ne!(
        std::fs::read(&out_tar).expect("the destination still exists"),
        previous,
        "written in place, a failed walk does replace what was there"
    );
}

/// Content the filesystem cannot give at all is zeros at the file's own length, and the files
/// beside it are written as they are.
#[test]
fn a_file_whose_content_does_not_read_is_written_as_zeros_and_named() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let path = image.to_str().expect("a text path");
    build_unchecked_files(&dir, path, &["a", "b"]);
    let mut bytes = std::fs::read(&image).expect("read");
    // The first extent's block, after the header's twelve bytes and eight of its own: one past
    // the end of the image.
    let extent = inode_offset(path, &bytes, "/b") + 0x28 + 12 + 8;
    bytes[extent..extent + 4].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    std::fs::write(&image, &bytes).expect("write");
    let out = run(&["extract", "--strict", path, "--to-tar", "-"]);
    assert_eq!(code(&out), IMAGE_BAD);

    // Without `--strict` the image is written whole, and the run names the file and says so in
    // its status.
    let out = run(&["extract", path, "--to-tar", "-"]);
    assert_eq!(code(&out), DEVIATED);
    let mut members = std::collections::BTreeMap::new();
    for member in tar::Archive::new(out.stdout.as_slice())
        .entries()
        .expect("entries")
    {
        let mut member = member.expect("a whole member");
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut member, &mut body).expect("its body");
        members.insert(member.path_bytes().into_owned(), body);
    }
    assert_eq!(members[&b"./a"[..]], b"x");
    assert_eq!(members[&b"./b"[..]], [0]);
    for mode in [&["--to-tar", "-"][..], &["--cat", "/b"]] {
        let mut args = vec!["extract", path];
        args.extend_from_slice(mode);
        let out = run(&args);
        assert_eq!(code(&out), DEVIATED, "{mode:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("/b: read on past what --strict refuses"),
            "{mode:?}: {said}"
        );
    }
    assert_eq!(run(&["extract", path, "--cat", "/b"]).stdout, [0]);
}

/// A directory whose block is lost costs the names in it and no others: the rest of the tree is
/// written, and the run names the directory and says so in its status.
#[test]
fn a_directory_whose_block_is_lost_is_named_and_the_rest_is_written() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    for name in [
        "lost/",
        "lost/named-in-the-block",
        "whole/",
        "whole/kept",
        "z",
    ] {
        let folder = name.ends_with('/');
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(if folder {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        h.set_size(u64::from(!folder));
        h.set_mode(0o755);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        let body = if folder { &b""[..] } else { b"x" };
        b.append_data(&mut h, name, body).expect("a member");
    }
    std::fs::write(&archive, b.into_inner().expect("an archive")).expect("write");
    for family in ["ext4", "ext3"] {
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        let out = run(&[
            "format",
            "-t",
            family,
            "--size",
            "16M",
            "--uuid",
            UUID,
            "--time",
            TIME,
            "--from-tar",
            archive.to_str().expect("a text path"),
            path,
        ]);
        assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
        let mut bytes = std::fs::read(&image).expect("read");
        let name = b"named-in-the-block";
        let at = bytes
            .windows(name.len())
            .position(|w| w == name)
            .expect("the name is in the directory's block");
        bytes[at / 4096 * 4096..][..4096].fill(0);
        std::fs::write(&image, &bytes).expect("write");

        assert_eq!(
            code(&run(&["extract", "--strict", path, "--list"])),
            IMAGE_BAD
        );
        let out = run(&["extract", path, "--to-tar", "-"]);
        assert_eq!(code(&out), DEVIATED, "{family}");
        let members: Vec<String> = tar::Archive::new(out.stdout.as_slice())
            .entries()
            .expect("entries")
            .map(|m| String::from_utf8_lossy(&m.expect("a member").path_bytes()).into_owned())
            .collect();
        for kept in ["./lost/", "./whole/", "./whole/kept", "./z"] {
            assert!(members.iter().any(|m| m == kept), "{family}: {members:?}");
        }
        assert!(!members.iter().any(|m| m.contains("named-in")), "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.lines().any(|line| line.contains("/lost: ")
                && line.ends_with("files may be missing from this directory")),
            "{family}: {said}"
        );
        assert_eq!(run(&["extract", path, "--cat", "/whole/kept"]).stdout, b"x");
    }
}

#[test]
fn a_file_reached_past_a_deviation_is_named_whatever_its_content_holds() {
    // A short name beside the file's carries a byte above ASCII, and the volume names no code
    // page: the root is listed past a deviation. The file's own bytes read whole, and it is the
    // one file the run hands out, so it is named.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    for name in ["ROOTA.TXT", "ROOTB.TXT"] {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(5);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, &b"hello"[..]).expect("append");
    }
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");
    let image = at(&dir, "fat.img");
    let (_, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("FAT");
    let mut argv = vec!["format", "-t", "fat32"];
    argv.extend_from_slice(&options);
    argv.extend_from_slice(&[
        "--from-tar",
        archive.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ]);
    ok(&argv);
    let mut bytes = std::fs::read(&image).expect("read");
    let at = bytes
        .windows(11)
        .position(|w| w == b"ROOTA   TXT")
        .expect("the entry");
    bytes[at + 4] = 0xc9;
    std::fs::write(&image, &bytes).expect("write");

    let path = image.to_str().expect("a text path");
    let out = run(&["extract", path, "--cat", "/ROOTB.TXT"]);
    assert_eq!(code(&out), DEVIATED);
    assert_eq!(out.stdout, b"hello");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("/ROOTB.TXT: read on past what --strict refuses"),
        "{said}"
    );
}

#[test]
fn an_ext_listing_passes_over_what_an_extraction_does_and_names_it() {
    // One file whose inode records no type, and one link whose target, kept in a block of its
    // own, is all zeros: nothing a tree can be written out as. Strictly every read of either
    // refuses. Leniently the listing and the extraction take the same walk: both pass over the
    // two, write or list every other name, name the two on the standard error, and exit 1.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    for name in ["a", "b", "c"] {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(1);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, &b"x"[..]).expect("append");
    }
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_mode(0o777);
    h.set_uid(0);
    h.set_gid(0);
    h.set_size(0);
    h.set_mtime(1_700_000_000);
    h.set_path("link").expect("a name");
    h.set_link_name("a".repeat(80)).expect("a target");
    h.set_cksum();
    b.append(&h, std::io::empty()).expect("append");
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");
    let image = at(&dir, "fs.img");
    let path = image.to_str().expect("a text path");
    ok(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "-O",
        "^metadata_csum,^metadata_csum_seed",
        "--from-tar",
        archive.to_str().expect("a text path"),
        path,
    ]);
    let mut bytes = std::fs::read(&image).expect("read");
    let typeless = inode_offset(path, &bytes, "/b");
    // The link's one block, which its extent root's only leaf starts at.
    let link = inode_offset(path, &bytes, "/link") + 0x28 + 12 + 8;
    let target = u32::from_le_bytes(bytes[link..link + 4].try_into().expect("four bytes"));
    bytes[typeless..typeless + 2].fill(0);
    let at_target = target as usize * 4096;
    bytes[at_target..at_target + 4096].fill(0);
    std::fs::write(&image, &bytes).expect("write");

    for args in [
        &["extract", path, "--strict", "--list"][..],
        &["extract", path, "--strict", "--to-tar", "-"],
        &["extract", path, "--strict", "--stat", "/b"],
        &["extract", path, "--strict", "--stat", "/link"],
    ] {
        assert_eq!(code(&run(args)), IMAGE_BAD, "{args:?}");
    }

    let listed = run(&["extract", path, "--list"]);
    assert_eq!(code(&listed), DEVIATED);
    let names: Vec<String> = String::from_utf8(listed.stdout)
        .expect("text")
        .lines()
        .filter_map(|line| line.rsplit(' ').next().map(str::to_string))
        .collect();
    assert_eq!(names, ["/a", "/c", "/lost+found"]);
    let archived = run(&["extract", path, "--to-tar", "-"]);
    assert_eq!(code(&archived), DEVIATED);
    let members: Vec<String> = tar::Archive::new(archived.stdout.as_slice())
        .entries()
        .expect("entries")
        .map(|member| {
            let member = member.expect("a member");
            String::from_utf8_lossy(&member.path_bytes()).into_owned()
        })
        .collect();
    // An empty `/lost+found` is the format's own, and an archive leaves it out.
    assert_eq!(members, ["./", "./a", "./c"]);
    for said in [&listed.stderr, &archived.stderr] {
        let said = String::from_utf8_lossy(said);
        assert!(said.contains("/b: inode"), "{said}");
        assert!(said.contains("/link: inode"), "{said}");
    }
    // A path names what a listing would: the inode that records no type is described as
    // that, and the run says what it went past.
    let stat = run(&["extract", path, "--stat", "/b"]);
    assert_eq!(code(&stat), DEVIATED);
    assert!(String::from_utf8_lossy(&stat.stdout).contains("unknown"));
}

#[test]
fn an_inode_flagged_encrypted_without_the_feature_is_met_before_anything_is_written() {
    // The flag has no meaning on a filesystem without `encrypt`, so the inode carrying it is
    // at fault, which the walk meets as it reaches the inode: a strict extraction refuses it
    // with nothing written, and a lenient one writes the file's bytes as they are and names it.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let path = image.to_str().expect("a text path");
    build_unchecked_files(&dir, path, &["a", "b"]);
    let mut bytes = std::fs::read(&image).expect("read");
    let flags = inode_offset(path, &bytes, "/b") + 0x20;
    let word = u32::from_le_bytes(bytes[flags..flags + 4].try_into().expect("four bytes"));
    bytes[flags..flags + 4].copy_from_slice(&(word | 0x800).to_le_bytes());
    std::fs::write(&image, &bytes).expect("write");

    assert_eq!(code(&run(&["inspect", path])), IMAGE_BAD);
    let strict = run(&["extract", "--strict", path, "--to-tar", "-"]);
    assert_eq!(code(&strict), IMAGE_BAD);
    assert!(strict.stdout.is_empty(), "nothing is written");
    let lenient = run(&["extract", path, "--to-tar", "-"]);
    assert_eq!(code(&lenient), DEVIATED);
    let mut bodies = std::collections::BTreeMap::new();
    for member in tar::Archive::new(lenient.stdout.as_slice())
        .entries()
        .expect("entries")
    {
        let mut member = member.expect("a member");
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut member, &mut body).expect("its body");
        bodies.insert(member.path_bytes().into_owned(), body);
    }
    assert_eq!(bodies[&b"./b"[..]], b"x");
    assert!(String::from_utf8_lossy(&lenient.stderr).contains("/b"));
}

/// What an archive cannot hold is met before the destination is touched, atomic or not: a
/// socket is refused with nothing written.
#[test]
fn an_entry_no_archive_holds_is_refused_before_anything_is_written() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    build_image_with_socket(&image);
    let path = image.to_str().expect("a text path");

    let out = run(&["extract", path, "--to-tar", "-"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(out.stdout.is_empty(), "nothing was written");

    let out_tar = at(&dir, "existing.tar");
    std::fs::write(&out_tar, b"what was there").expect("seed the destination");
    let out = run(&[
        "extract",
        path,
        "--to-tar",
        out_tar.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(std::fs::read(&out_tar).expect("read"), b"what was there");
}

/// Where the inode of `name` begins in the one-group ext image at `path`, whose bytes are
/// `bytes`.
fn inode_offset(path: &str, bytes: &[u8], name: &str) -> usize {
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
    let block = 1024usize << word(1024 + 0x18);
    let inode_size = usize::from(u16::from_le_bytes([bytes[1024 + 0x58], bytes[1024 + 0x59]]));
    // One group, so one descriptor, in the block after the superblock's.
    let table = word(block + 8) as usize * block;
    let stat = String::from_utf8(ok(&["extract", path, "--stat", name, "--json"])).expect("text");
    let number: usize = stat
        .split("\"inode\":")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|n| n.parse().ok())
        .expect("an inode number");
    table + (number - 1) * inode_size
}

/// A 16 MiB ext4 at `path`, without metadata checksums, holding a one-byte file of each of
/// `names`, so a test changes a field of an inode and nothing else is wrong with the image.
fn build_unchecked_files(dir: &tempfile::TempDir, path: &str, names: &[&str]) {
    let archive = at(dir, "files.tar");
    let mut b = tar::Builder::new(Vec::new());
    for name in names {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(1);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, &b"x"[..]).expect("append");
    }
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");
    ok(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "-O",
        "^metadata_csum,^metadata_csum_seed",
        "--from-tar",
        archive.to_str().expect("a text path"),
        path,
    ]);
}

/// A filesystem holding a socket, which no archive can express — built through the
/// library, since no archive could describe it to `format --from-tar` either.
fn build_image_with_socket(path: &Path) {
    use ferrosys::ext::Timestamp;
    use ferrosys::ext::{FormatOptions, GrowReservation, Metadata, TreeBuilder, format_to};

    let time = Timestamp::from_secs(1_700_000_000);
    let source = TreeBuilder::new()
        .directory(b"/run".to_vec(), Metadata::new(0o755, time))
        .socket(b"/run/sock".to_vec(), Metadata::new(0o666, time));
    let mut options = FormatOptions::new([0x11; 16], time, [0u8; 16]);
    options.grow = GrowReservation::UpTo(1 << 30);
    let file = std::fs::File::create(path).expect("create the image");
    format_to(&file, source, 64 << 20, options).expect("format");
}

// ---------------------------------------------------------------------------
// offset
// ---------------------------------------------------------------------------

#[test]
fn a_filesystem_inside_a_larger_image_is_read_at_its_offset() {
    // A partition inside a whole-disk image: the filesystem does not begin at byte zero,
    // and every read has to be relative to where it does begin.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = write_archive(&dir);
    assert_eq!(code(&format(&image, "128M", Some(&archive))), OK);

    const OFFSET: usize = 1 << 20; // a megabyte in, where a partition table would leave it
    let disk = at(&dir, "disk.img");
    let mut bytes = vec![0x00; OFFSET];
    bytes.extend_from_slice(&std::fs::read(&image).expect("read"));
    std::fs::write(&disk, &bytes).expect("write");
    let path = disk.to_str().expect("a text path");

    // Without the offset the bytes at the front are not a filesystem, and the tool says so
    // rather than guessing.
    assert_eq!(code(&run(&["inspect", path])), OPERATIONAL);

    // With it, the filesystem is there, sound, and readable.
    let report = String::from_utf8(ok(&["inspect", "--offset", "1M", path])).expect("text");
    assert!(report.contains(UUID));
    assert!(report.contains("no findings"));
    assert_eq!(
        ok(&["extract", "--offset", "1M", path, "--cat", "/etc/hostname"]),
        b"ferrosys\n"
    );
}

#[test]
fn a_filesystem_longer_than_the_length_it_is_given_is_reported_and_left_alone() {
    // A disk whose first partition begins a mebibyte in and holds 64 MiB, carrying a 128 MiB
    // filesystem, and whose second partition's bytes come after. The filesystem runs on into
    // the second partition, which only `--length` can say. Its blocks are 1 KiB, so its
    // groups begin every 8 MiB and half of them, with their copies of the superblock, begin
    // past the partition.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let image_path = image.to_str().expect("a text path");
    #[rustfmt::skip]
    let formatted = run(&[
        "format", "--size", "128M", "--block-size", "1024", "--uuid", UUID, "--time", TIME,
        image_path,
    ]);
    assert_eq!(code(&formatted), OK);
    let mut bytes = vec![0x00; 1 << 20];
    bytes.extend_from_slice(&std::fs::read(&image).expect("read"));
    bytes.extend(vec![0xee; 1 << 20]);
    let disk = at(&dir, "disk.img");
    std::fs::write(&disk, &bytes).expect("write");
    let path = disk.to_str().expect("a text path");

    // Inside the partition, the filesystem records more blocks than it has: a finding the
    // default verdict fails on.
    let out = run(&["inspect", "--offset", "1M", "--length", "64M", path]);
    assert_eq!(code(&out), IMAGE_BAD);
    let report = String::from_utf8(out.stdout).expect("text");
    assert!(report.contains("its source holds 65536"), "{report}");

    // Detection reads the same region, and classifies the superblock it holds.
    assert_eq!(
        ok(&["detect", "--offset", "1M", "--length", "64M", path]),
        b"ext4\n"
    );

    // The rewrite refuses a filesystem whose groups lie past the partition, and writes
    // nothing: not into the filesystem, and not into the partition after it.
    let out = run(&[
        "identity",
        "--offset",
        "1M",
        "--length",
        "64M",
        "--uuid",
        "5a5a5a5a-5a5a-4a5a-8a5a-5a5a5a5a5a5a",
        path,
    ]);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("the filesystem is longer than the image"),
        "{said}"
    );
    assert_eq!(std::fs::read(&disk).expect("read"), bytes);

    // A length that holds the filesystem whole reads it as one with nothing wrong.
    let report = String::from_utf8(ok(&["inspect", "--offset", "1M", "--length", "128M", path]))
        .expect("text");
    assert!(report.contains("no findings"), "{report}");
}

// ---------------------------------------------------------------------------
// help
// ---------------------------------------------------------------------------

#[test]
fn help_is_an_artifact_and_a_usage_error_is_not() {
    // Asking for help is a run that succeeded, and the help is what it produced.
    let out = run(&["--help"]);
    assert_eq!(code(&out), OK);
    assert!(String::from_utf8_lossy(&out.stdout).contains("usage:"));
    assert!(out.stderr.is_empty());

    for topic in ["format", "inspect", "extract"] {
        let out = run(&[topic, "--help"]);
        assert_eq!(code(&out), OK);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(topic), "the {topic} help names {topic}");
    }

    // The `--from-tar` memory cost is documented where a user meets it, not left to be
    // discovered on a large archive.
    let out = run(&["format", "--help"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("memory"),
        "format's help says what --from-tar costs in memory"
    );

    // A usage error is a failure: it goes to the standard error, and the standard output
    // stays empty, so a pipe never receives half a usage message where an artifact should
    // have been.
    let out = run(&["inspect", "--nonesuch", "x.img"]);
    assert_eq!(code(&out), USAGE);
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

#[test]
fn inspect_sarif_is_valid_sarif_a_foreign_parser_accepts() {
    // The SARIF projection exists so a CI system can ingest a scan. That claim is only
    // worth anything if a real JSON parser accepts the document *and* the document is
    // internally consistent: every result's `ruleId` has to name a rule the run
    // declares, or an ingesting tool drops the finding. Both are checked here by
    // python3, not by a reader of our own.
    if !available("python3") {
        return;
    }
    let dir = scratch();
    // The image is deliberately at an awkward path: SARIF locates an artifact by a URI
    // reference, and a path is not one. This name carries every character the URI grammar
    // treats specially — a space (not allowed in a URI at all), `#` (a fragment), `?` (a
    // query), `%` (the escape itself), a backslash, and a multi-byte character — so the
    // judge's decode-compare has something to catch.
    let image = at(&dir, "a b#c?d%e\\f\u{e9}.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);

    // A clean image projects an empty findings list — exercised first, since an empty
    // `results` array is the shape most likely to be malformed.
    let clean = ok(&["inspect", "--sarif", image.to_str().expect("a text path")]);
    check_sarif(&clean, image.to_str().expect("a text path"), 0);

    // Corrupting a superblock field the checksum covers gives the scan something to
    // report, so the result objects themselves are projected and validated. `s_wtime`
    // at offset 0x30 is covered by the superblock checksum and read by nothing that
    // would fail earlier.
    {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&image)
            .expect("reopen the image");
        f.seek(SeekFrom::Start(1024 + 0x30))
            .expect("seek to s_wtime");
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).expect("read s_wtime");
        byte[0] ^= 0xff;
        f.seek(SeekFrom::Start(1024 + 0x30)).expect("seek back");
        f.write_all(&byte).expect("corrupt s_wtime");
    }

    // A faulted image exits `IMAGE_BAD`, so the document comes off a failing run.
    let out = run(&["inspect", "--sarif", image.to_str().expect("a text path")]);
    assert_eq!(
        code(&out),
        IMAGE_BAD,
        "a corrupted superblock is a bad image:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    check_sarif(&out.stdout, image.to_str().expect("a text path"), 1);
}

/// Judge a SARIF document with `python3`: it must parse, carry the 2.1.0 envelope this
/// tool writes, name at least `min_results` findings, and — the part a substring check
/// cannot see — every result must reference a declared rule, carry a SARIF-legal level,
/// and locate itself in the image `artifact` names.
///
/// The location is judged as a URI, which is what SARIF asks for and what a path is not:
/// the string has to be spelled in the characters RFC 3986 allows, and it has to
/// percent-decode back to the exact path the run was given. Checking the decode rather
/// than the encoding keeps the judge from restating our own escaping rule back at us — any
/// correct encoding passes, and a path passed through raw fails on the first space.
fn check_sarif(document: &[u8], artifact: &str, min_results: usize) {
    let script = r#"
import json, os, re, sys, urllib.parse
doc = json.load(sys.stdin)
artifact, min_results = sys.argv[1], int(sys.argv[2])
# A rooted path names a file on this host, so it is located by an absolute `file://` URI;
# anything else stays the relative reference the invocation named.
expected = os.fsencode(("file://" + artifact) if artifact.startswith("/") else artifact)
# RFC 3986 3.2: a URI reference is spelled in unreserved and reserved characters and
# percent-escapes, and nothing else. A space, a backslash, or a raw non-ASCII byte is
# outside the grammar however permissive the reader.
uri_grammar = re.compile(r"(?:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]|%[0-9A-Fa-f]{2})*")
assert doc["version"] == "2.1.0", doc["version"]
assert doc["$schema"].endswith("sarif-2.1.0.json"), doc["$schema"]
runs = doc["runs"]
assert len(runs) == 1, len(runs)
driver = runs[0]["tool"]["driver"]
assert driver["name"] == "ferrosys", driver["name"]
declared = {r["id"] for r in driver["rules"]}
for r in driver["rules"]:
    assert r["name"] and r["shortDescription"]["text"], r
results = runs[0]["results"]
assert len(results) >= min_results, f"{len(results)} results, wanted >= {min_results}"
for r in results:
    # A result naming an undeclared rule is silently dropped by an ingesting tool.
    assert r["ruleId"] in declared, f'{r["ruleId"]} not in {declared}'
    assert r["level"] in ("error", "warning", "note", "none"), r["level"]
    assert isinstance(r["message"]["text"], str) and r["message"]["text"], r
    uris = [
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for loc in r.get("locations", [])
        if "physicalLocation" in loc
    ]
    assert len(uris) == 1, f"one artifact location per result, got {uris}"
    assert uri_grammar.fullmatch(uris[0]), f"not a URI reference: {uris[0]!r}"
    decoded = urllib.parse.unquote_to_bytes(uris[0])
    assert decoded == expected, f"{decoded!r} != {expected!r}"
print("ok")
"#;
    let mut child = tool("python3")
        .args(["-c", script, artifact, &min_results.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(document)
        .expect("write the document");
    let out = child.wait_with_output().expect("python3 finishes");
    assert!(
        out.status.success(),
        "python3 rejected the SARIF document:\n{}\n{}",
        String::from_utf8_lossy(document),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn identity_rewrites_what_an_image_is_known_by() {
    let dir = scratch();
    let image = at(&dir, "id.img");
    // 512 MiB puts backups in groups 1 and 3, so the run covers the copies, not the
    // primary alone.
    assert_eq!(code(&format(&image, "512M", None)), OK);
    let path = image.to_str().expect("a text path");

    let out = ok(&[
        "identity",
        "--uuid",
        "5a5a1122-3344-4566-8788-99aabbccddee",
        "--label",
        "relabelled",
        path,
    ]);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("3 superblock copies written"), "{text}");
    assert!(text.contains("journal superblock updated"), "{text}");

    // Read back through the tool's own reader, so the assertion is about the image rather
    // than about what the rewrite reported.
    let report = String::from_utf8_lossy(&ok(&["inspect", "--json", path])).into_owned();
    assert!(
        report.contains("5a5a1122-3344-4566-8788-99aabbccddee"),
        "the new UUID is not in the report:\n{report}"
    );
    assert!(report.contains("relabelled"), "the new label:\n{report}");

    if available("e2fsck") {
        e2fsck_clean(&image);
    }
}

#[test]
fn identity_calls_a_sound_foreign_volume_what_it_is_not_a_bad_filesystem() {
    // `identity` rewrites ext fields, and pointed at a sound volume of another family the
    // verdict must be the one every verb gives a request it cannot carry out — exit 8 —
    // not "a filesystem was read and it is bad", which would send a CI step hunting for
    // damage in a volume that has none. The refusal names what the image holds, in the
    // word `detect` prints for it.
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let path = image.to_str().expect("a text path");

    let out = run(&["identity", "--label", "x", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("fat32"), "{said}");
    assert!(said.contains("ext"), "{said}");

    // And the volume is untouched: a refusal writes nothing.
    let word = ok(&["detect", path]);
    assert_eq!(String::from_utf8_lossy(&word), "fat32\n");
}

#[test]
fn identity_classes_a_reader_refusal_as_every_other_verb_does() {
    // A sound filesystem carrying a feature this reader does not follow: an incompatible
    // feature bit no ext feature defines, set in `s_feature_incompat`, the word 0x60 into
    // the superblock. A strict extraction calls that a command the tool cannot carry out,
    // exit 8, and it is the same thing under `identity`. A gate keyed on 4 hears of damage,
    // and there is none.
    let dir = scratch();
    let image = at(&dir, "unknown.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);
    let mut bytes = std::fs::read(&image).expect("read");
    bytes[1024 + 0x63] |= 0x80;
    std::fs::write(&image, &bytes).expect("write");
    let path = image.to_str().expect("a text path");

    for line in [
        &["extract", "--strict", "--list", path][..],
        &["identity", "--label", "renamed", path],
    ] {
        let out = run(line);
        assert_eq!(code(&out), OPERATIONAL, "{line:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("incompat"),
            "{line:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        std::fs::read(&image).expect("read"),
        bytes,
        "nothing written"
    );

    // A filesystem longer than the region it is given is refused untouched, a filesystem
    // of one group included, which has no backup past the region's end.
    let small = at(&dir, "one-group.img");
    assert_eq!(code(&format(&small, "16M", None)), OK);
    let before = std::fs::read(&small).expect("read");
    let small_path = small.to_str().expect("a text path");
    let out = run(&[
        "identity", "--label", "short", "--length", "100000", small_path,
    ]);
    assert_eq!(code(&out), IMAGE_BAD);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("the filesystem is longer than the image"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(&small).expect("read"),
        before,
        "nothing written"
    );
}

#[test]
fn identity_reports_json_and_refuses_a_run_that_would_write_nothing() {
    let dir = scratch();
    let image = at(&dir, "id.img");
    assert_eq!(code(&format(&image, "64M", None)), OK);
    let path = image.to_str().expect("a text path");

    let out = ok(&["identity", "--label", "tagged", "--json", path]);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\"superblocks\":1"), "{text}");
    assert!(text.contains("\"checksum_seed_set\":false"), "{text}");
    // A label change moves no UUID, so the log has nothing to record.
    assert!(text.contains("\"journal_superblock\":false"), "{text}");

    // Naming no change is a command line that meant to say something.
    let out = run(&["identity", path]);
    assert_eq!(code(&out), USAGE);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--uuid, --label, or --set-checksum-seed"),
        "{err}"
    );

    // A label past the field is refused before the image is opened.
    let out = run(&[
        "identity",
        "--label",
        "far too long to be a volume label",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("the maximum is 16"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn identity_refuses_a_uuid_that_seeds_the_checksums_and_leaves_the_image_alone() {
    let dir = scratch();
    let image = at(&dir, "seeded.img");
    // metadata_csum without metadata_csum_seed: the checksums are seeded from the UUID.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "-O",
        "^metadata_csum_seed",
        image.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let path = image.to_str().expect("a text path");
    let before = std::fs::read(&image).expect("read the image");

    let out = run(&[
        "identity",
        "--uuid",
        "11111111-2222-3333-4444-555555555555",
        path,
    ]);
    assert_eq!(code(&out), OPERATIONAL, "the request cannot be carried out");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalidate every metadata checksum"), "{err}");
    assert_eq!(
        std::fs::read(&image).expect("read the image"),
        before,
        "a refused rewrite wrote nothing"
    );

    // The way through, which the message names.
    let out = ok(&[
        "identity",
        "--uuid",
        "11111111-2222-3333-4444-555555555555",
        "--set-checksum-seed",
        path,
    ]);
    assert!(
        String::from_utf8_lossy(&out).contains("metadata_csum_seed set"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    if available("e2fsck") {
        e2fsck_clean(&image);
    }
}

// -- the FAT family -------------------------------------------------------------------
//
// The binary compiles in every family the library has, so an image of any of them is one
// this tool identifies, describes, and reads back. These gates are the second family's
// half of that claim, and `fsck.fat` is the foreign judge for the images they write —
// the same contract `e2fsck_clean` carries above.

/// Whether `fsck.fat` is runnable and is the pinned version.
///
/// It is in [`PINNED`] like every other checker, so this is [`available`] under its own name
/// rather than a second probe with its own rules.
fn fsck_fat_available() -> bool {
    available("fsck.fat")
}

/// Check a FAT image with `fsck.fat -n`, which answers no to every repair, so the image is
/// never modified.
///
/// The verdict is what the checker said as well as how it exited: the pinned `fsck.fat`
/// reports a backup boot sector that differs from the primary and exits zero (observed). A
/// clean volume's report is the banner and the line that counts its files and clusters.
fn fsck_fat_clean(image: &Path) {
    let report = match checked(tool("fsck.fat").arg("-n").arg(image), "fsck.fat") {
        Ok(report) => report,
        Err(report) => panic!("fsck.fat faulted the image\n{report}"),
    };
    let fault = report.lines().find(|line| {
        !line.is_empty()
            && !line.starts_with("fsck.fat ")
            && !(line.contains(" files, ") && line.ends_with(" clusters"))
    });
    assert!(fault.is_none(), "fsck.fat passed over a fault\n{report}");
}

/// A serial number in the form the tool prints and reads.
const SERIAL: &str = "1A2B-3C4D";

/// Build the ESP-shaped tree the FAT gates format: a boot payload under `/EFI/BOOT`, and
/// a file at the root.
///
/// Every mode is what a read of a FAT image fills in — `0755` for a directory and `0644`
/// for a file — so nothing about them is lost. The times are the host's, and those are
/// what the gates accept the loss of.
fn esp_tree(dir: &tempfile::TempDir) -> PathBuf {
    let root = dir.path().join("tree");
    std::fs::create_dir_all(root.join("EFI/BOOT")).expect("make the tree");
    std::fs::write(root.join("EFI/BOOT/BOOTX64.EFI"), b"MZ payload").expect("write the payload");
    std::fs::write(root.join("readme.txt"), b"hello\n").expect("write the file");
    let paths = [
        root.clone(),
        root.join("EFI"),
        root.join("EFI/BOOT"),
        root.join("EFI/BOOT/BOOTX64.EFI"),
        root.join("readme.txt"),
    ];
    for path in &paths {
        let mode = if path.is_dir() { 0o755 } else { 0o644 };
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .expect("set the mode");
    }
    // The two losses this tree exists to exercise are stated here rather than left to the
    // host to supply.
    //
    // A change time is lost only where it differs from the modification time, and the
    // difference `set_permissions` leaves behind is however much of it the kernel's
    // timestamp granularity records. On a kernel with fine-grained change times that is
    // tens of microseconds and the loss is reported; on one without, the chmod lands in the
    // same tick as the write, the two times are equal to the nanosecond, and this tree
    // loses nothing at all -- so a build that must refuse succeeds and a report that must
    // name the change time does not. Naming the modification time outright puts it years
    // before the change time on any kernel.
    //
    // The second it names is odd, which FAT's two-second field cannot hold, so the
    // precision is lost as deliberately as the change time is. It sits one second past
    // `TIME`, the instant the volume itself is stamped with.
    for path in &paths {
        let status = std::process::Command::new("touch")
            .args(["-d", "@1700000001"])
            .arg(path)
            .status()
            .expect("run touch");
        assert!(
            status.success(),
            "set the modification time on {}",
            path.display()
        );
    }
    root
}

/// Format the ESP tree as a FAT32 volume, accepting the two losses a host tree always
/// takes: the change time, which the format has no field for, and the precision of the
/// times it does record.
fn format_esp(image: &Path, tree: &Path) -> Output {
    run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "fat32",
        "--volume-id",
        SERIAL,
        "--time",
        TIME,
        "--label",
        "ESP",
        "--owner",
        "0:0",
        "--accept-loss",
        "change-time,time-precision",
        "--from-dir",
        tree.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ])
}

#[test]
fn an_auto_size_fits_a_fat_volume_and_slack_leaves_room_in_it() {
    let dir = scratch();
    let tree = esp_tree(&dir);

    let fit = |image: &Path, slack: Option<&str>| {
        let mut argv = vec![
            "format",
            "--size",
            "auto",
            "-t",
            "fat32",
            "--volume-id",
            SERIAL,
            "--time",
            TIME,
            "--owner",
            "0:0",
            "--accept-loss",
            "change-time,time-precision",
            "--from-dir",
            tree.to_str().expect("a text path"),
        ];
        if let Some(pct) = slack {
            argv.extend(["--slack", pct]);
        }
        argv.push(image.to_str().expect("a text path"));
        let out = run(&argv);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        fields(&String::from_utf8_lossy(&out.stderr))
    };

    // Sized to the tree rather than to a number the caller guessed.
    let tight_img = at(&dir, "tight.img");
    let tight = fit(&tight_img, None);
    let sectors: u64 = tight["Total sectors"].parse().expect("a sector count");
    let sector: u64 = tight["Bytes per sector"].parse().expect("a sector size");
    let clusters: u64 = tight["Clusters"].parse().expect("a cluster count");
    let free: u64 = tight["Free clusters"].parse().expect("a free count");

    // The image on disk is the size the search settled on, and a fitted volume is exactly
    // its own filesystem: nothing was rounded into it afterwards and nothing left over.
    assert_eq!(
        std::fs::metadata(&tight_img)
            .expect("the image exists")
            .len(),
        sectors * sector
    );

    // A small tree lands on FAT32's own floor — the type needs 65525 clusters whatever it
    // holds — so it is already almost entirely free, and a share cannot make it grow.
    assert_eq!(clusters, 65_525, "the smallest FAT32 there is");
    assert!(free > clusters - 1_000, "and nearly all of it is free");

    // Room named in bytes is what does make it grow, because it is a claim the floor does
    // not already satisfy.
    let roomy_img = at(&dir, "roomy.img");
    let roomy = fit(&roomy_img, Some("200M"));
    let roomy_clusters: u64 = roomy["Clusters"].parse().expect("a cluster count");
    let roomy_free: u64 = roomy["Free clusters"].parse().expect("a free count");
    assert!(
        roomy_clusters > clusters,
        "asking for room produces a larger volume: {roomy_clusters} against {clusters}"
    );
    let roomy_cluster_bytes: u64 = roomy["Bytes per cluster"].parse().expect("a cluster size");
    assert!(
        roomy_free * roomy_cluster_bytes >= 200 << 20,
        "200 MiB is free: {roomy_free} clusters of {roomy_cluster_bytes}"
    );
    assert!(free < roomy_free, "and the tight one leaves less");

    // Both are volumes a foreign checker accepts. A fitted volume is the tightest one this
    // tool writes, which is where an off-by-one in the search would show.
    if fsck_fat_available() {
        fsck_fat_clean(&tight_img);
        fsck_fat_clean(&roomy_img);
    }
}

#[test]
fn a_fat_volume_the_tool_wrote_is_one_a_foreign_checker_accepts() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    let out = format_esp(&image, &tree);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // The summary names what the volume could not carry, in the words `--accept-loss`
    // reads — so a property the report shows is one that can be typed back in.
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("change-time"), "{said}");
    assert!(said.contains("Volume serial number:   1A2B-3C4D"), "{said}");
    // The label as it was given, not as the eleven-byte field pads it.
    assert!(said.contains("Volume label:           ESP\n"), "{said}");

    if fsck_fat_available() {
        fsck_fat_clean(&image);
    }
}

#[test]
fn a_fat_volume_is_detected_described_and_read_back_by_the_binary() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let path = image.to_str().expect("a text path");

    // `detect` names the type, not just the family: the word a caller acts on, and the
    // same word `-t` takes. Answering `unrecognized` here is the failure this whole
    // command exists to end.
    assert_eq!(ok(&["detect", path]), b"fat32\n");

    // `inspect` describes it through the same envelope an ext image gets: a head that
    // means the same thing for both, then this family's own body.
    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Filesystem family:          fat"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem variant:         fat32"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem identifier:      1A2B-3C4D"),
        "{report}"
    );
    // The body is FAT's own vocabulary, and none of ext's.
    assert!(report.contains("Bytes per cluster:"), "{report}");
    assert!(report.contains("Allocation tables:"), "{report}");
    assert!(!report.contains("Block groups:"), "{report}");

    // ...and the whole image was scanned, so this is a verdict rather than a description.
    assert!(report.contains("no findings"), "{report}");

    // `extract` reads the tree back out through the shared extraction surface.
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    for name in ["/EFI", "/EFI/BOOT", "/EFI/BOOT/BOOTX64.EFI", "/readme.txt"] {
        assert!(listing.contains(name), "{name} is missing from\n{listing}");
    }
    assert_eq!(ok(&["extract", path, "--cat", "/readme.txt"]), b"hello\n");
}

#[test]
fn a_fat_report_omits_what_the_format_has_no_answer_for() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let path = image.to_str().expect("a text path");

    let json =
        String::from_utf8(ok(&["extract", path, "--stat", "/readme.txt", "--json"])).expect("text");
    // FAT has no inode numbers, no second name for a node and no extended attributes. The
    // fields are absent rather than null, zero or empty: a zero would be this tool answering a
    // question the format never asked.
    assert!(!json.contains("\"inode\""), "{json}");
    assert!(!json.contains("\"links\""), "{json}");
    assert!(!json.contains("\"xattrs\""), "{json}");
    // What the report *did* fill in is named, in the spelling `--accept-loss` reads.
    assert!(json.contains("\"synthesized\":["), "{json}");
    assert!(json.contains("\"ownership\""), "{json}");
    assert!(json.contains("\"change-time\""), "{json}");

    // The same two fields are present on an ext image, and its synthesized list is empty:
    // an ext inode records every property a report names.
    let ext_image = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext_image, "64M", None)), OK);
    let json = String::from_utf8(ok(&[
        "extract",
        ext_image.to_str().unwrap(),
        "--stat",
        "/",
        "--json",
    ]))
    .expect("text");
    assert!(json.contains("\"inode\":2"), "{json}");
    assert!(json.contains("\"links\":"), "{json}");
    assert!(json.contains("\"synthesized\":[]"), "{json}");
}

#[test]
fn an_option_of_one_family_is_refused_for_another_rather_than_ignored() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let path = image.to_str().expect("a text path");

    // A journal is ext's, and a FAT volume has none. Refused by name: a run that was
    // handed a volume built differently from the one it asked for would never know.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "fat32",
        "--volume-id",
        SERIAL,
        "--time",
        TIME,
        "--journal",
        "4096",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--journal"), "{said}");
    assert!(said.contains("ext family"), "{said}");
    assert!(!image.exists(), "a refused line wrote nothing");

    // ...and the reporting side of the same rule: a block group is how an ext filesystem
    // divides itself, so `--groups` on a FAT volume is a question with no answer.
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let out = run(&["inspect", "--groups", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--groups does not apply"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_fat_build_refuses_what_it_would_lose_until_it_is_told_it_may() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    let path = image.to_str().expect("a text path");
    let tree_path = tree.to_str().expect("a text path");

    // The same line without `--accept-loss`: the host tree's change times have nowhere to
    // go, and the build says so rather than dropping them.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "fat32",
        "--volume-id",
        SERIAL,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        tree_path,
        path,
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("change time"), "{said}");
    assert!(!image.exists(), "a refused build wrote nothing");

    // A symbolic link is a loss of a different kind, and accepting the times does not
    // accept it: the acknowledgement names properties for exactly this reason.
    std::os::unix::fs::symlink("readme.txt", tree.join("link")).expect("make a symlink");
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "fat32",
        "--volume-id",
        SERIAL,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--accept-loss",
        "change-time,time-precision",
        "--from-dir",
        tree_path,
        path,
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("/link"), "{said}");

    // Naming that one too is what lets it through, and the link is simply not there.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "fat32",
        "--volume-id",
        SERIAL,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--accept-loss",
        "change-time,time-precision,kind",
        "--from-dir",
        tree_path,
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    assert!(!listing.contains("/link"), "{listing}");
}

// -- the exFAT family -----------------------------------------------------------------
//
// The third family's half of the same claim, and the one place these gates go further than
// the two above: one of them runs the shipping binary over a volume *no part of this
// workspace wrote*. The FAT family's gap here is what makes that worth a gate of its own —
// the library could read a volume the binary answered `unrecognized` for, and every test
// used images the tool could also write, so nothing noticed. A foreign image through the
// command is the check that would have.

/// The volume serial the exFAT gates write, in the form the tool prints and reads.
const EXFAT_SERIAL: &str = "5E71-A10C";

/// Check an exFAT volume with `fsck.exfat -n`, which answers no to every repair, so the
/// image is never modified.
///
/// The verdict is what the checker said as well as how it exited: the pinned `fsck.exfat`
/// reports a directory entry of a type it does not know, then calls the volume clean and
/// exits zero (observed). A clean volume's report is the banner and the line that calls it
/// clean and counts its directories and files.
fn fsck_exfat_clean(image: &Path) {
    let report = match checked(tool("fsck.exfat").arg("-n").arg(image), "fsck.exfat") {
        Ok(report) => report,
        Err(report) => panic!("fsck.exfat faulted the image\n{report}"),
    };
    let fault = report.lines().find(|line| {
        !line.is_empty()
            && !line.starts_with("exfatprogs version : ")
            && !line.contains(": clean. directories ")
    });
    assert!(fault.is_none(), "fsck.exfat passed over a fault\n{report}");
}

/// Format the ESP tree as an exFAT volume, accepting the two losses a host tree always takes.
///
/// The same two the FAT gates accept, which is worth stating because the reason has narrowed
/// and not gone: exFAT keeps a creation and a modification time to ten milliseconds, so the
/// odd second `esp_tree` sets survives in both of those exactly — and its *access* time is
/// two-second granular like FAT's, with no hundredths field beside it, so the precision is
/// still lost on that one. The change time has nowhere to go in either format.
fn format_exfat(image: &Path, tree: &Path) -> Output {
    run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "exfat",
        "--volume-serial",
        EXFAT_SERIAL,
        "--label",
        "ESP",
        "--owner",
        "0:0",
        "--accept-loss",
        "change-time,time-precision",
        "--from-dir",
        tree.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ])
}

#[test]
fn an_exfat_volume_the_tool_wrote_is_one_a_foreign_checker_accepts() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    let out = format_exfat(&image, &tree);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // The summary names what the volume could not carry, in the words `--accept-loss` reads —
    // so a property the report shows is one that can be typed back in.
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("change-time"), "{said}");
    assert!(said.contains("time-precision"), "{said}");
    assert!(said.contains("Volume serial number:   5E71-A10C"), "{said}");
    assert!(said.contains("Volume label:           ESP\n"), "{said}");
    // The three the format allocates before a caller's first file, which no other family's
    // summary has a line for.
    assert!(said.contains("Up-case table at cluster:"), "{said}");

    if available("fsck.exfat") {
        fsck_exfat_clean(&image);
    }
}

#[test]
fn exfat_refuses_the_time_flag_it_has_no_field_for() {
    // An exFAT volume records no instant of its own anywhere, so `--time` here would be
    // an accepted flag that changes nothing — which reads as one that worked. It is
    // refused by name, exactly as any other option of a family that was not named is,
    // and the command line without it is complete.
    let dir = scratch();
    let image = at(&dir, "timed.img");
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "exfat",
        "--volume-serial",
        EXFAT_SERIAL,
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--time") && said.contains("exfat"), "{said}");
    assert!(!image.exists(), "a refused line wrote nothing");
}

#[test]
fn an_exfat_volume_is_detected_described_and_read_back_by_the_binary() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_exfat(&image, &tree)), OK);
    let path = image.to_str().expect("a text path");

    // One word, and it is the family's: this format has one revision and every volume records
    // it, so there is no finer answer to give. It is the same word `-t` takes.
    assert_eq!(ok(&["detect", path]), b"exfat\n");

    // `inspect` describes it through the same envelope the other two get: a head that means
    // the same thing for all three, then this family's own body.
    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Filesystem family:          exfat"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem variant:         exfat"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem identifier:      5E71-A10C"),
        "{report}"
    );
    // The body is exFAT's own vocabulary, and none of either neighbour's: no block groups,
    // and no second allocation table to count.
    assert!(report.contains("Up-case table at cluster:"), "{report}");
    assert!(report.contains("Volume state:"), "{report}");
    assert!(!report.contains("Block groups:"), "{report}");
    assert!(!report.contains("Allocation tables:"), "{report}");
    // ...and the whole image was scanned, so this is a verdict rather than a description.
    assert!(report.contains("no findings"), "{report}");

    // `extract` reads the tree back out through the shared extraction surface. The names come
    // back in the case they went in — this format stores one name and stores it whole.
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    for name in ["/EFI", "/EFI/BOOT", "/EFI/BOOT/BOOTX64.EFI", "/readme.txt"] {
        assert!(listing.contains(name), "{name} is missing from\n{listing}");
    }
    assert_eq!(ok(&["extract", path, "--cat", "/readme.txt"]), b"hello\n");
}

#[test]
fn a_volume_nothing_here_wrote_is_read_by_the_shipping_binary() {
    // The measurement this family's CLI half exists for, and the one the FAT family had no
    // gate for. Every byte of this volume was decided by `mkfs.exfat` and by relan/exfat's
    // `libexfat`; the binary has to identify it, describe it, and read what is in it.
    if !available("mkfs.exfat") || !available("exfat-populate") {
        return;
    }
    let dir = scratch();
    let image = at(&dir, "foreign.img");
    std::fs::File::create(&image)
        .expect("create the image")
        .set_len(64 << 20)
        .expect("size the image");
    let out = tool("mkfs.exfat")
        .args(["-L", "FOREIGN"])
        .arg(&image)
        .output()
        .expect("spawn mkfs.exfat");
    assert!(
        out.status.success(),
        "the baseline could not build the volume: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A tree with a name longer than one entry spells and a file large enough to span several
    // clusters, so what the binary reads back is a reassembled name and a followed run rather
    // than one entry and one cluster.
    let script = "mkdir /DCIM\nwrite /DCIM/A_Long_Name_For_The_Reader.bin 200000 1\n";
    let mut child = tool("exfat-populate")
        .arg(&image)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn exfat-populate");
    child
        .stdin
        .as_mut()
        .expect("the populator's standard input")
        .write_all(script.as_bytes())
        .expect("write the script");
    let filled = child.wait_with_output().expect("wait for exfat-populate");
    assert!(
        filled.status.success(),
        "the foreign populator could not fill the volume: {}",
        String::from_utf8_lossy(&filled.stderr)
    );

    let path = image.to_str().expect("a text path");
    assert_eq!(ok(&["detect", path]), b"exfat\n");

    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Filesystem family:          exfat"),
        "{report}"
    );
    // A volume a conformant foreign implementation wrote is one this tool finds nothing wrong
    // with. A finding here is either a real difference between two writers or a rule this
    // crate has stated too narrowly, and both are worth a red gate.
    assert!(report.contains("no findings"), "{report}");

    // And the contents, which is the half a clean scan does not cover: a reader that read
    // nothing would report no anomalies either.
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    assert!(
        listing.contains("/DCIM/A_Long_Name_For_The_Reader.bin"),
        "{listing}"
    );
    let bytes = ok(&[
        "extract",
        path,
        "--cat",
        "/DCIM/A_Long_Name_For_The_Reader.bin",
    ]);
    assert_eq!(bytes.len(), 200_000, "the whole file came back");
    // The populator's fill is a little-endian counter naming the offset each word belongs at,
    // so a read that landed four bytes out reads back a number that says where it really is.
    let word = u32::from_le_bytes(bytes[4000..4004].try_into().expect("four bytes"));
    assert_eq!(word, 1000 + 1, "the bytes came from the right offset");
}

#[test]
fn an_auto_size_fits_an_exfat_volume_and_a_btrfs_and_each_passes_its_checker() {
    if !available("fsck.exfat") || !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let tree = btrfs_source(&dir);
    let tree = tree.to_str().expect("a text path");
    let size_of = |image: &Path| std::fs::metadata(image).expect("the image exists").len();

    // exFAT: the smallest volume, then one with room, both clean to the pinned checker.
    let exfat = |image: &Path, slack: Option<&str>| {
        let mut argv = vec![
            "format",
            "--size",
            "auto",
            "-t",
            "exfat",
            "--volume-serial",
            EXFAT_SERIAL,
            "--owner",
            "0:0",
            "--accept-loss",
            "all",
            "--from-dir",
            tree,
        ];
        if let Some(room) = slack {
            argv.extend(["--slack", room]);
        }
        argv.push(image.to_str().expect("a text path"));
        let out = run(&argv);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        fsck_exfat_clean(image);
    };
    let tight = at(&dir, "tight.exfat");
    exfat(&tight, None);
    let roomy = at(&dir, "roomy.exfat");
    exfat(&roomy, Some("64M"));
    assert!(size_of(&roomy) >= size_of(&tight) + (64 << 20));

    // btrfs: the same, against `btrfs check`.
    let btrfs = |image: &Path, slack: Option<&str>| {
        let mut argv = vec![
            "format",
            "--size",
            "auto",
            "-t",
            "btrfs",
            "--fsid",
            FSID,
            "--time",
            TIME,
            "--owner",
            "0:0",
            "--from-dir",
            tree,
        ];
        if let Some(room) = slack {
            argv.extend(["--slack", room]);
        }
        argv.push(image.to_str().expect("a text path"));
        let out = run(&argv);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        btrfs_check_clean(image);
    };
    let tight = at(&dir, "tight.btrfs");
    btrfs(&tight, None);
    let roomy = at(&dir, "roomy.btrfs");
    btrfs(&roomy, Some("256M"));
    assert!(size_of(&roomy) > size_of(&tight));
}

#[test]
fn an_option_belongs_to_a_family_or_to_the_class_that_shares_it() {
    let dir = scratch();
    let image = at(&dir, "out.img");
    let path = image.to_str().expect("a text path");

    // Each family names its own identity, and neither of the other two flags reaches this one.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "exfat",
        "--volume-id",
        SERIAL,
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--volume-id"), "{said}");
    assert!(said.contains("fat family"), "{said}");

    // ...and the reverse, so neither direction is the one that happens to work.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--volume-serial",
        EXFAT_SERIAL,
        "--time",
        TIME,
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--volume-serial"), "{said}");
    assert!(said.contains("exfat family"), "{said}");

    // But `--assume-owner` belongs to a *class* rather than to a family: the two formats that
    // record a name, a few attribute bits and some times leave a read to fill in the same
    // properties, so the option reaches both and is refused for a format that records them.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--assume-owner",
        "0:0",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--assume-owner"), "{said}");
    assert!(said.contains("the fat and exfat families"), "{said}");

    // And `--accept-loss` belongs to a wider one: every family with a property of a source
    // to lose, which is those two and ext.
    let out = run(&[
        "format",
        "--size",
        "128M",
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--time",
        TIME,
        "--accept-loss",
        "all",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--accept-loss"), "{said}");
    assert!(said.contains("the ext, fat and exfat families"), "{said}");
    assert!(!image.exists(), "a refused line wrote nothing");
}

/// A tar whose one file carries `attributes`, each a name and a value, as PAX records.
fn tar_with_attributes(attributes: &[(&str, &str)]) -> Vec<u8> {
    let named: Vec<(String, &str)> = attributes
        .iter()
        .map(|(name, value)| (format!("SCHILY.xattr.{name}"), *value))
        .collect();
    let stated: Vec<(&str, &str)> = named.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    tar_with_records(&stated)
}

/// A tar whose one file carries `stated`, each a PAX record's key and its value.
fn tar_with_records(stated: &[(&str, &str)]) -> Vec<u8> {
    let mut records = Vec::new();
    for (key, value) in stated {
        // A PAX record is its own length, a space, `key=value`, and a newline, the length
        // counting every byte of the record.
        let body = format!(" {key}={value}\n");
        let mut len = body.len() + 1;
        while (len.to_string().len() + body.len()) != len {
            len = len.to_string().len() + body.len();
        }
        records.extend_from_slice(format!("{len}{body}").as_bytes());
    }
    let header = |name: &str, size: usize, kind: u8| {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    };
    let mut tar = Vec::new();
    tar.extend_from_slice(&header("pax", records.len(), b'x'));
    tar.extend_from_slice(&records);
    tar.resize(tar.len().next_multiple_of(512), 0);
    tar.extend_from_slice(&header("f", 3, b'0'));
    tar.extend_from_slice(b"abc");
    tar.resize(tar.len().next_multiple_of(512) + 1024, 0);
    tar
}

#[test]
fn an_ext_format_refuses_an_attribute_outside_its_namespaces_until_the_loss_is_accepted() {
    let dir = scratch();
    let archive = at(&dir, "in.tar");
    std::fs::write(
        &archive,
        tar_with_attributes(&[("com.apple.quarantine", "0081;x"), ("user.kept", "v")]),
    )
    .expect("write the archive");
    let image = at(&dir, "out.img");
    let line = |extra: &[&'static str]| -> Vec<String> {
        let mut v: Vec<String> = ["format", "--size", "16M", "--uuid", UUID, "--time", TIME]
            .iter()
            .map(ToString::to_string)
            .collect();
        v.extend(extra.iter().map(ToString::to_string));
        v.push("--from-tar".to_string());
        v.push(archive.to_str().expect("a text path").to_string());
        v.push(image.to_str().expect("a text path").to_string());
        v
    };
    let run_line = |extra: &[&'static str]| {
        let v = line(extra);
        run(&v.iter().map(String::as_str).collect::<Vec<_>>())
    };

    // Refused by default, naming the entry and the attribute, with the destination untouched.
    let out = run_line(&[]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("/f") && said.contains("com.apple.quarantine"),
        "{said}"
    );
    assert!(!image.exists(), "a refused build wrote nothing");

    // Accepting another property is not accepting this one.
    let out = run_line(&["--accept-loss", "ownership"]);
    assert_eq!(code(&out), OPERATIONAL);

    // Accepted, the build drops that attribute, keeps the other, and counts the entry.
    let out = run_line(&["--accept-loss", "extended-attributes", "--json"]);
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let receipt = String::from_utf8_lossy(&out.stdout);
    assert!(receipt.contains(r#""faithful":false"#), "{receipt}");
    assert!(
        receipt.contains(r#"{"direction":"dropped","property":"extended-attributes","entries":1}"#),
        "{receipt}"
    );
    let path = image.to_str().expect("a text path");
    let out = run(&["extract", "--stat", "/f", path]);
    assert_eq!(code(&out), 0);
    let stat = String::from_utf8_lossy(&out.stdout);
    assert!(stat.contains("user.kept"), "{stat}");
    assert!(!stat.contains("quarantine"), "{stat}");
    let out = run(&["inspect", path]);
    assert_eq!(code(&out), 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("no findings"));
}

#[test]
fn an_ext_format_loses_the_part_of_a_time_a_small_inode_has_no_field_for_where_it_is_accepted() {
    // A 128-byte inode ends before the fraction of a second. The refusal names the option that
    // keeps the second and lets the rest go, and the build that takes it says what went.
    let dir = scratch();
    let archive = at(&dir, "in.tar");
    std::fs::write(&archive, tar_with_records(&[("mtime", "1700000000.5")]))
        .expect("write the archive");
    let image = at(&dir, "out.img");
    let (archive, path) = (archive.to_str().unwrap(), image.to_str().unwrap());
    let run_line = |extra: &[&str]| {
        let mut line = vec!["format", "--force", "--size", "16M", "--uuid", UUID];
        line.extend(["--time", TIME, "--inode-size", "128", "--from-tar", archive]);
        line.extend(extra);
        line.push(path);
        run(&line)
    };
    let out = run_line(&[]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--accept-loss time-precision"), "{said}");
    let out = run_line(&["--accept-loss", "extended-attributes,birth-time"]);
    assert_eq!(code(&out), OPERATIONAL, "neither is the one it loses");

    for accepted in ["time-precision", "all"] {
        let out = run_line(&["--accept-loss", accepted, "--json"]);
        assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
        let receipt = String::from_utf8_lossy(&out.stdout);
        assert!(
            receipt.contains(r#"{"direction":"dropped","property":"time-precision","entries":1}"#),
            "{receipt}"
        );
        let out = run(&["extract", "--stat", "/f", path]);
        let stat = String::from_utf8_lossy(&out.stdout);
        assert!(stat.contains("2023-11-14T22:13:20Z (0 ns)"), "{stat}");
    }
}

#[test]
fn a_reservation_no_group_has_room_for_is_answered_with_a_smaller_one() {
    // One inode of a block's length for nearly every block: the table is most of its group, and
    // what is named to grow into is more than the rest. The filesystem formats without it, so
    // the refusal says which option took the room, and the default takes what there is.
    let dir = scratch();
    let image = at(&dir, "out.img");
    let path = image.to_str().unwrap();
    let run_line = |grow: &[&str]| {
        let mut line = vec!["format", "--force", "-t", "ext2", "--size", "96M"];
        line.extend([
            "--uuid",
            UUID,
            "--time",
            TIME,
            "--block-size",
            "1024",
            "--inode-size",
            "1024",
        ]);
        line.extend(["--bytes-per-inode", "1030"]);
        line.extend(grow);
        line.push(path);
        run(&line)
    };
    let out = run_line(&["--grow", "32G"]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("growth headroom: `--grow none`"), "{said}");
    for grow in [&["--grow", "none"][..], &["--grow", "max"], &[]] {
        let out = run_line(grow);
        assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn a_tree_the_growth_headroom_leaves_no_room_for_names_the_option_that_keeps_it() {
    // A file that fits a 16 MiB ext4 beside no reservation and not beside the default one. The
    // refusal is the allocator's, met placing the tree, and it names `--grow` as the planner's
    // refusals do.
    let dir = scratch();
    let archive = at(&dir, "big.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_size(2_740 * 4_096 - 100);
    h.set_mode(0o644);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(1_700_000_000);
    h.set_cksum();
    b.append_data(&mut h, "big", &vec![0x5a; 2_740 * 4_096 - 100][..])
        .expect("append");
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");
    let image = at(&dir, "out.img");
    let formatted = |grow: &[&str]| {
        let mut line = vec!["format", "--size", "16M", "--uuid", UUID, "--time", TIME];
        line.extend(grow);
        line.extend([
            "--from-tar",
            archive.to_str().expect("a text path"),
            image.to_str().expect("a text path"),
        ]);
        run(&line)
    };
    let out = formatted(&[]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("free"), "{said}");
    assert!(
        said.contains("of the filesystem's blocks are growth headroom: `--grow none`"),
        "{said}"
    );
    let out = formatted(&["--grow", "none"]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
}

/// Every family the tool formats, each with what it takes to format a tree losing nothing a
/// test here is not about: its identity, its time where its format records one, and its size.
fn every_family() -> [(&'static str, Vec<&'static str>); 5] {
    [
        (
            "ext4",
            vec!["--uuid", UUID, "--time", TIME, "--size", "64M"],
        ),
        (
            "fat32",
            vec![
                "--volume-id",
                SERIAL,
                "--time",
                TIME,
                "--accept-loss",
                "change-time,time-precision",
                "--size",
                "64M",
            ],
        ),
        (
            "exfat",
            vec![
                "--volume-serial",
                EXFAT_SERIAL,
                "--accept-loss",
                "change-time,time-precision",
                "--size",
                "64M",
            ],
        ),
        // The one family whose smallest default-profile volume is past sixty-four mebibytes.
        (
            "btrfs",
            vec!["--fsid", FSID, "--time", TIME, "--size", "128M"],
        ),
        (
            "apfs",
            vec![
                "--container-uuid",
                CONTAINER_UUID,
                "--volume",
                APFS_VOLUME,
                "--time",
                TIME,
                "--size",
                "64M",
            ],
        ),
    ]
}

/// An archive of a tree nested past the longest path a walk builds, 4,096 bytes: a hundred
/// and twenty directories of 37-byte names, each inside the one before, and a file at the
/// bottom.
fn deep_archive() -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |path: &str, kind: tar::EntryType, mode: u32, data: &[u8]| {
        // A ustar header holds 100 bytes of path, so the path is a PAX record.
        b.append_pax_extensions([("path", path.as_bytes())])
            .expect("pax records");
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append(&h, data).expect("append");
    };
    let mut path = String::new();
    for level in 0..120 {
        path.push_str(&format!("{level:03}-a-component-of-substantial-length/"));
        add(&path, tar::EntryType::Directory, 0o755, &[]);
    }
    path.push_str("bottom");
    add(&path, tar::EntryType::Regular, 0o644, b"deep\n");
    drop(add);
    b.into_inner().expect("finish the archive")
}

/// A tree nested past the longest path a walk builds is well-formed in every format, so it
/// scans clean, and a listing stops at the bound as a limit: exit 8, naming the limit, with
/// no word of `--max-file-bytes`, which raises a different bound.
#[test]
fn a_tree_deeper_than_a_walk_builds_scans_clean_and_lists_as_a_limit_whichever_family_holds_it() {
    let dir = scratch();
    let archive = at(&dir, "deep.tar");
    std::fs::write(&archive, deep_archive()).expect("write the archive");
    let archive = archive.to_str().expect("a text path");
    for (family, identity) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        let mut args = vec!["format", "-t", family, "--from-tar", archive];
        args.extend_from_slice(&identity);
        args.push(path);
        let out = run(&args);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = run(&["inspect", path]);
        assert_eq!(
            code(&out),
            OK,
            "{family}: a deep tree is no finding:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let out = run(&["extract", path, "--list"]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), OPERATIONAL, "{family}: {said}");
        assert!(said.contains("limit reached"), "{family}: {said}");
        assert!(!said.contains("--max-file-bytes"), "{family}: {said}");
    }
}

/// A path that descends through a regular file is the caller's error, on every family.
///
/// The exit-code contract draws the 4-versus-8 line at "a filesystem was read, and it is
/// bad", so a typo'd path must answer 8 with the path in the message whichever family
/// answers — a gate keyed on 4 must never receive a corruption verdict from a caller's typo.
#[test]
fn a_path_through_a_file_is_the_callers_error_whichever_family_answers() {
    let dir = scratch();
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("make the tree");
    std::fs::write(tree.join("hello.txt"), b"hello\n").expect("the file");
    // Modes the FAT and exFAT read-back reports for every entry, so the format loses
    // nothing this test is not about.
    std::fs::set_permissions(&tree, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("the directory's mode");
    std::fs::set_permissions(
        tree.join("hello.txt"),
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .expect("the file's mode");
    let tree = tree.to_str().expect("a text path");

    for (family, identity) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        let mut args = vec!["format", "-t", family, "--owner", "0:0", "--from-dir", tree];
        args.extend_from_slice(&identity);
        args.push(path);
        let out = run(&args);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

        let out = run(&["extract", path, "--cat", "/hello.txt/x"]);
        assert_eq!(
            code(&out),
            OPERATIONAL,
            "{family}: a typo'd path is not a verdict about the image:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("no such path in the filesystem: /hello.txt/x"),
            "{family}: what reaches the caller is the path it typed: {said}"
        );
    }
}

#[test]
fn an_exfat_label_is_text_and_a_lookup_is_case_insensitive() {
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    let path = image.to_str().expect("a text path");
    assert_eq!(code(&format_exfat(&image, &tree)), OK);

    // The volume's own up-case table is what a lookup folds through, so a path in a case
    // nobody wrote reaches the entry a driver reading the same volume would reach.
    assert_eq!(ok(&["extract", path, "--cat", "/README.TXT"]), b"hello\n");
    assert_eq!(ok(&["extract", path, "--cat", "/readme.txt"]), b"hello\n");

    // A label of twelve code units is one the eleven-unit field cannot hold, and it is refused
    // rather than truncated into a name no reader spells the way it was typed.
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "exfat",
        "--volume-serial",
        EXFAT_SERIAL,
        "--label",
        "TWELVE CHARS",
        at(&dir, "labelled.img").to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--label"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// -- the btrfs family -----------------------------------------------------------------
//
// The fourth family, and the one whose two halves shipped a release apart: the reading gates
// below came first and every fixture in them is a filesystem `mkfs.btrfs` built and filled,
// which is the case the exFAT gates had to construct deliberately and the one that matters
// most — a library that reads an image the shipping binary answers `unrecognized` for is a
// library nobody can point at anything. The writing gates follow, and what they add is the
// other direction: an image this tool laid out, put in front of the checker that has no hand
// in it.

/// How large the btrfs fixture is.
///
/// Above the smallest this pin will format at its default metadata profile, and sparse, so what
/// it costs is its metadata and the file put into it.
const BTRFS_BYTES: u64 = 512 << 20;

/// A btrfs nothing in this workspace wrote, filled from a tree nothing in this workspace reads.
///
/// One tool does both halves, which is this family's difference from exFAT's fixture: `mkfs.btrfs
/// -r` lays the filesystem out and copies a directory into it, and `--subvol` makes part of that
/// directory a filesystem tree of its own — so the fixture reaches a structure no other family
/// here has, without a second implementation being involved.
fn foreign_btrfs(dir: &tempfile::TempDir) -> PathBuf {
    let tree = dir.path().join("btrfs-tree");
    std::fs::create_dir_all(tree.join("etc")).expect("make the tree");
    std::fs::create_dir(tree.join("home")).expect("make the subvolume's directory");
    std::fs::write(tree.join("etc/hostname"), b"hello\n").expect("write the file");
    std::fs::write(tree.join("home/note.txt"), b"inside\n").expect("write the file");
    // A link naming a directory, which is how every current distribution's root filesystem is
    // laid out: `/bin`, `/lib`, and `/sbin` are links into `/usr`, so a path resolved through
    // one is the ordinary case rather than an edge of it.
    std::os::unix::fs::symlink("etc", tree.join("to-etc")).expect("link to a directory");

    let image = at(dir, "foreign-btrfs.img");
    std::fs::File::create(&image)
        .expect("create the image")
        .set_len(BTRFS_BYTES)
        .expect("size the image");
    let out = tool("mkfs.btrfs")
        .args([
            "-q", "-f", "-s", "4096", "-L", "FOREIGN", "--subvol", "rw:home", "-r",
        ])
        .arg(&tree)
        .arg(&image)
        .output()
        .expect("spawn mkfs.btrfs");
    assert!(
        out.status.success(),
        "the baseline could not build the filesystem: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

#[test]
fn a_btrfs_nothing_here_wrote_is_detected_described_and_read_back_by_the_binary() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let image = foreign_btrfs(&dir);
    let path = image.to_str().expect("a text path");

    // One word, and it is the family's: this format has one revision, no lineage to spell, and
    // nothing finer to sub-classify into.
    assert_eq!(ok(&["detect", path]), b"btrfs\n");

    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Filesystem family:          btrfs"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem variant:         btrfs"),
        "{report}"
    );
    assert!(
        report.contains("Label:                      FOREIGN"),
        "{report}"
    );
    // The body is this family's own vocabulary and none of the other three's: a tree block is
    // not a block group, and a chunk map is a layer no other family in this tool has.
    assert!(report.contains("Tree block size:"), "{report}");
    assert!(report.contains("Mapped chunks:"), "{report}");
    assert!(report.contains("FS_TREE at:"), "{report}");
    assert!(!report.contains("Block groups:"), "{report}");
    assert!(!report.contains("Allocation tables:"), "{report}");
    // Every superblock copy the volume has room for, said one by one rather than counted: which
    // copy is damaged is what a person acts on.
    assert!(
        report.contains("Superblock copies:          present"),
        "{report}"
    );
    // The subvolumes, which is the thing someone points this command at a btrfs to find out.
    // The top-level tree is one of them and is the one no directory entry names.
    assert!(report.contains("Subvolume <top-level>:"), "{report}");
    assert!(report.contains("Subvolume home:"), "{report}");
    // A filesystem a conformant foreign implementation wrote is one this tool finds nothing
    // wrong with. A finding here is either a real difference between two writers or a rule this
    // crate has stated too narrowly, and both are worth a red gate.
    assert!(report.contains("no findings"), "{report}");

    // And the contents, which is the half a clean scan does not cover: a reader that read
    // nothing would report no anomalies either. The walk crosses the subvolume boundary, so
    // what comes back is the filesystem rather than one of its trees.
    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    for name in ["/etc/hostname", "/home", "/home/note.txt", "/to-etc -> etc"] {
        assert!(listing.contains(name), "{name} is missing from\n{listing}");
    }
    assert_eq!(ok(&["extract", path, "--cat", "/etc/hostname"]), b"hello\n");
    assert_eq!(
        ok(&["extract", path, "--cat", "/home/note.txt"]),
        b"inside\n"
    );
    // A path continuing through a link to a directory, which is the resolution a distribution's
    // root filesystem needs on nearly every absolute path in it.
    assert_eq!(
        ok(&["extract", path, "--cat", "/to-etc/hostname"]),
        b"hello\n"
    );
    // And an ascent, on a filesystem this tool did not write: back out of one directory and
    // down into another, which is the other half of what a relative link on a real root
    // filesystem needs.
    assert_eq!(
        ok(&["extract", path, "--cat", "/home/../etc/hostname"]),
        b"hello\n"
    );
}

// -- the APFS family, read -----------------------------------------------------------
//
// The image is a committed fixture: a container of one volume, "Forged", holding a file of 5000
// patterned bytes at `/hello`, a directory, a symbolic link to the file, one file under two
// names, a named pipe, a character device, a sparse file, and a snapshot, "before", taken when
// the volume did not yet hold `/hello`. The library assembles that container byte by byte for
// its own gates, since this tool's writer makes neither a snapshot of an earlier state nor a
// hole, and this is its bytes.

/// The APFS fixture, written out as an image in `dir`.
fn apfs_fixture(dir: &tempfile::TempDir) -> PathBuf {
    sparse_fixture(dir, "apfs-forged.sparse", "forged-apfs.img")
}

/// The committed fixture `name`, kept sparse, written out whole as `out` in `dir`.
fn sparse_fixture(dir: &tempfile::TempDir, name: &str, out: &str) -> PathBuf {
    let sparse = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .expect("the committed fixture");
    assert_eq!(&sparse[..16], b"ferrosys-sparse\n", "a sparse fixture");
    let len = u64::from_le_bytes(sparse[16..24].try_into().expect("eight bytes"));
    let block = u32::from_le_bytes(sparse[24..28].try_into().expect("four bytes")) as usize;
    let mut image = vec![0u8; len as usize];
    for stored in sparse[28..].chunks(4 + block) {
        let index = u32::from_le_bytes(stored[..4].try_into().expect("four bytes")) as usize;
        image[index * block..(index + 1) * block].copy_from_slice(&stored[4..]);
    }
    let path = at(dir, out);
    std::fs::write(&path, image).expect("write the image");
    path
}

/// An ext4 a Linux 7.1 kernel encrypted part of: `/secret` under an fscrypt v2 policy, with
/// files, links and directories in it, and `/plain` beside it unencrypted. The library's
/// `kernel_ext_features` gate reads the same bytes.
fn encrypted_ext4_fixture(dir: &tempfile::TempDir) -> PathBuf {
    sparse_fixture(dir, "ext4-kernel-encrypt.sparse", "encrypted.img")
}

#[test]
fn an_encrypted_ext4_reads_its_plaintext_and_refuses_its_ciphertext_as_unsupported() {
    let dir = scratch();
    let image = encrypted_ext4_fixture(&dir);
    let path = image.to_str().expect("a text path");

    // The filesystem is sound, and reads as sound.
    ok(&["inspect", path]);
    assert_eq!(
        ok(&["extract", path, "--cat", "/plain/hello.txt"]),
        b"hello from a plain directory\n"
    );
    // What is ciphertext is beyond this tool without the key, which is no verdict about the
    // filesystem: through `--cat`, `--list` and an archive alike, it is a command that could
    // not be carried out, and it says so without calling the filesystem malformed.
    for args in [
        &["extract", path, "--cat", "/secret/a.txt"][..],
        &["extract", path, "--list"][..],
        &["extract", path, "--to-tar", "-"][..],
    ] {
        let out = run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), OPERATIONAL, "{args:?}: {stderr}");
        assert!(
            stderr.contains("encrypted") && !stderr.contains("malformed"),
            "{args:?}: {stderr}"
        );
    }
}

/// The bytes the fixture's `/hello` holds: the pattern the library's assembler writes.
fn apfs_hello() -> Vec<u8> {
    (0..5000u32)
        .map(|i| i.wrapping_mul(31).wrapping_add(7) as u8)
        .collect()
}

#[test]
fn an_apfs_container_is_detected_described_and_read_back_by_the_binary() {
    let dir = scratch();
    let image = apfs_fixture(&dir);
    let path = image.to_str().expect("a text path");

    assert_eq!(ok(&["detect", path]), b"apfs\n");

    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Filesystem family:          apfs"),
        "{report}"
    );
    assert!(
        report.contains("Filesystem variant:         apfs"),
        "{report}"
    );
    // The container and its volumes, which is what someone points this command at an APFS
    // image to find out, and the snapshot the volume keeps.
    assert!(
        report.contains("Volume 0:                   Forged"),
        "{report}"
    );
    assert!(
        report.contains("Read here:                yes, and reported on"),
        "{report}"
    );
    assert!(report.contains("Snapshot before:"), "{report}");
    assert!(report.contains("no findings"), "{report}");
    // Each of the volume's three feature words, as the format names them.
    assert!(
        report
            .contains("Features:                 0x2, read-only compatible 0x0, incompatible 0x1"),
        "{report}"
    );

    let listing = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    for name in [
        "/hello",
        "/dir/nested",
        "/dir/hard2",
        "/hard1",
        "/link -> hello",
        "/sparse",
    ] {
        assert!(listing.contains(name), "{name} is missing from\n{listing}");
    }
    assert_eq!(ok(&["extract", path, "--cat", "/hello"]), apfs_hello());
    assert_eq!(ok(&["extract", path, "--cat", "/link"]), apfs_hello());
    let sparse = ok(&["extract", path, "--cat", "/sparse"]);
    assert_eq!(sparse.len(), 3 * 4096);
    assert!(sparse[..4096].iter().all(|b| *b == 0));
    // A file over the cap is refused before a byte of it is written, as on every family.
    let out = run(&["extract", path, "--max-file-bytes", "1K", "--cat", "/hello"]);
    assert_ne!(code(&out), OK, "a file over the cap must not be written");
    assert!(
        out.stdout.is_empty(),
        "no bytes are written before the refusal"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("5000") && stderr.contains("1024"),
        "the message names the size and the cap: {stderr}"
    );
    // A listing and a description read no file: `/hello` keeps a 6000-byte attribute in a stream
    // of its own, which both give whole. An archive writes it, and holds it to the cap as it
    // holds a file.
    for args in [
        &["extract", path, "--list", "--json"][..],
        &["extract", path, "--stat", "/hello"][..],
    ] {
        let said = String::from_utf8(ok(args)).expect("text");
        assert!(said.contains("user.big"), "{args:?}: {said}");
    }
    let out = run(&["extract", path, "--max-file-bytes", "1K", "--to-tar", "-"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("attribute user.big of inode 16"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The volume by name and by slot, and the volume as its snapshot keeps it, which does not
    // yet hold `/hello`.
    assert_eq!(
        ok(&["extract", path, "--volume", "Forged", "--cat", "/hello"]),
        apfs_hello()
    );
    assert_eq!(
        ok(&["extract", path, "--volume", "0", "--cat", "/hello"]),
        apfs_hello()
    );
    let then =
        String::from_utf8(ok(&["extract", path, "--snapshot", "before", "--list"])).expect("text");
    assert!(!then.contains("/hello"), "{then}");
    assert!(then.contains("/hard1"), "{then}");
}

#[test]
fn a_volume_or_snapshot_the_container_does_not_hold_is_refused_by_name() {
    let dir = scratch();
    let image = apfs_fixture(&dir);
    let path = image.to_str().expect("a text path");
    let out = run(&["extract", path, "--volume", "Other", "--list"]);
    assert_eq!(code(&out), 8);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("holds no volume Other"), "{err}");
    assert!(err.contains("Forged (slot 0)"), "{err}");
    let out = run(&["extract", path, "--snapshot", "after", "--list"]);
    assert_eq!(code(&out), 8);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no snapshot after"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The APFS fixture with its volume listed in slot 1 as well as slot 0, where the volume's
/// superblock records slot 0, so slot 1 is a superblock that cannot be read as its own.
fn apfs_with_an_unreadable_slot(dir: &tempfile::TempDir) -> PathBuf {
    let image = apfs_fixture(dir);
    let mut bytes = std::fs::read(&image).expect("read the image");
    // The container superblock is block zero and the newest block of the descriptor area.
    for block in [0usize, 2] {
        let at = block * 4096;
        assert_eq!(&bytes[at + 32..at + 36], b"NXSB", "block {block}");
        let first: [u8; 8] = bytes[at + 184..at + 192].try_into().expect("eight bytes");
        bytes[at + 192..at + 200].copy_from_slice(&first);
        ferrosys::apfs::ondisk::seal(&mut bytes[at..at + 4096]);
    }
    std::fs::write(&image, bytes).expect("write the image");
    image
}

#[test]
fn a_volume_whose_superblock_cannot_be_read_is_listed_and_refused_only_where_chosen() {
    let dir = scratch();
    let image = apfs_with_an_unreadable_slot(&dir);
    let path = image.to_str().expect("a text path");
    // The first slot reads, and the report lists the second with why it does not.
    let out = run(&["inspect", path]);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        report.contains("Volumes:                    2 of 1"),
        "{report}"
    );
    assert!(
        report.contains("Volume 1:                   <unreadable>"),
        "{report}"
    );
    assert!(
        report.contains("Read here:                no: the object at block 20 is a volume superblock recording another slot as its own"),
        "{report}"
    );
    assert!(report.contains("the volume in slot 1"), "{report}");
    let json = String::from_utf8_lossy(&run(&["inspect", path, "--json"]).stdout).to_string();
    assert!(
        json.contains(r#""unreadable_volumes":[{"slot":1,"oid":1026,"error":"#),
        "{json}"
    );
    assert_eq!(ok(&["extract", path, "--cat", "/hello"]), apfs_hello());
    let out = run(&["extract", path, "--volume", "1", "--list"]);
    assert_ne!(code(&out), OK);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("recording another slot as its own"), "{err}");
}

/// Change `bytes` at `at` in the APFS fixture's block `block`, and seal the block again.
fn apfs_resealed(image: &Path, block: usize, at: usize, bytes: &[u8]) {
    let mut image_bytes = std::fs::read(image).expect("read the image");
    let start = block * 4096;
    image_bytes[start + at..start + at + bytes.len()].copy_from_slice(bytes);
    ferrosys::apfs::ondisk::seal(&mut image_bytes[start..start + 4096]);
    std::fs::write(image, image_bytes).expect("write the image");
}

#[test]
fn a_choice_of_volume_or_snapshot_is_refused_as_the_same_damage_is_without_one() {
    let dir = scratch();
    // A volume refused at open says so in the same words, and exits the same way, whether a
    // read named it or took it as the first: the volume's flags say it is encrypted.
    let image = apfs_fixture(&dir);
    apfs_resealed(&image, 20, 264, &0u64.to_le_bytes());
    let path = image.to_str().expect("a text path");
    for verb in ["inspect", "extract"] {
        let plain = run(&[verb, path, "--list"][..if verb == "inspect" { 2 } else { 3 }]);
        let chosen =
            run(&[verb, path, "--volume", "Forged", "--list"]
                [..if verb == "inspect" { 4 } else { 5 }]);
        assert_eq!(code(&plain), 8, "{verb}");
        assert_eq!(code(&chosen), code(&plain), "{verb}");
        assert_eq!(
            String::from_utf8_lossy(&chosen.stderr),
            String::from_utf8_lossy(&plain.stderr),
            "{verb}"
        );
    }
    // A snapshot whose copy of the superblock does not verify is a structure of an opened
    // volume that cannot be read, as a read past opening classes it.
    let image = apfs_fixture(&dir);
    let mut bytes = std::fs::read(&image).expect("read the image");
    bytes[42 * 4096 + 300] ^= 1;
    std::fs::write(&image, bytes).expect("write the image");
    let path = image.to_str().expect("a text path");
    let out = run(&["extract", path, "--snapshot", "before", "--list"]);
    assert_eq!(code(&out), 4);
    let err = String::from_utf8_lossy(&out.stderr);
    // Met after the open, the refusal names the image as a refusal at the open does.
    assert!(
        err.contains(&format!("ferrosys: {path}: malformed apfs filesystem")),
        "{err}"
    );
    // A snapshot the volume does not keep is named with the ones it does.
    let image = apfs_fixture(&dir);
    let path = image.to_str().expect("a text path");
    let out = run(&["extract", path, "--snapshot", "after", "--list"]);
    assert_eq!(code(&out), 8);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("the volume holds no snapshot after; it holds before"),
        "{err}"
    );
}

#[test]
fn a_report_says_how_block_zero_stands_and_when_the_snapshots_were_not_listed() {
    let dir = scratch();
    let image = apfs_fixture(&dir);
    let path = image.to_str().expect("a text path");
    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("Container state:            clean"),
        "{report}"
    );
    assert!(
        report.contains("Block zero:                 block zero holds the live superblock"),
        "{report}"
    );
    let json = String::from_utf8(ok(&["inspect", "--json", path])).expect("text");
    assert!(
        json.contains(r#""block_zero":"block zero holds the live superblock""#),
        "{json}"
    );
    // Block zero at an older transaction than the live checkpoint: a container a driver did
    // not put down cleanly.
    apfs_resealed(&image, 0, 16, &7u64.to_le_bytes());
    let report = String::from_utf8_lossy(&run(&["inspect", path]).stdout).to_string();
    assert!(
        report.contains("Container state:            not cleanly unmounted"),
        "{report}"
    );
    assert!(
        report.contains(
            "Block zero:                 block zero holds the superblock of transaction 7"
        ),
        "{report}"
    );
    // A snapshot tree that does not verify, described without a scan to report it.
    let image = apfs_fixture(&dir);
    let mut bytes = std::fs::read(&image).expect("read the image");
    bytes[41 * 4096 + 300] ^= 1;
    std::fs::write(&image, bytes).expect("write the image");
    let path = image.to_str().expect("a text path");
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    assert!(
        report.contains("Snapshots:                  not listed: "),
        "{report}"
    );
    let json = String::from_utf8(ok(&["inspect", "--quick", "--json", path])).expect("text");
    assert!(json.contains(r#""snapshots_not_listed":"#), "{json}");
}

#[test]
fn a_report_is_of_what_opens_where_the_snapshot_or_every_volume_does_not() {
    let dir = scratch();
    // A snapshot whose copy of the superblock does not verify, of a volume that opens: the
    // report is of the volume as it is, says why the snapshot is not read, and its scan names
    // the copy. The run ends as the refusal does.
    let image = apfs_fixture(&dir);
    let mut bytes = std::fs::read(&image).expect("read the image");
    bytes[42 * 4096 + 300] ^= 1;
    std::fs::write(&image, bytes).expect("write the image");
    let path = image.to_str().expect("a text path");
    let why = "volume superblock at block 42: the checksum does not cover it";
    let out = run(&["inspect", path, "--snapshot", "before"]);
    assert_eq!(code(&out), 4);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("yes, and reported on"), "{report}");
    assert!(report.contains(&format!("not read: {why}")), "{report}");
    assert!(
        report.contains("the superblock copy of the snapshot before"),
        "{report}"
    );
    let out = run(&["inspect", "--json", path, "--snapshot", "before"]);
    assert_eq!(code(&out), 4);
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.contains(&format!(r#""refusal":"{why}""#)), "{json}");
    // A container listing no volume, in block zero and in its live checkpoint: the container
    // is reported on by itself, and the run says it holds no volume.
    let image = apfs_fixture(&dir);
    for block in [0, 2] {
        apfs_resealed(&image, block, 184, &0u64.to_le_bytes());
    }
    let path = image.to_str().expect("a text path");
    for quick in [&[][..], &["--quick"][..]] {
        let out = run(&[&["inspect", path][..], quick].concat());
        assert_eq!(code(&out), OPERATIONAL);
        let report = String::from_utf8_lossy(&out.stdout);
        assert!(
            report.contains("Volumes:") && report.contains("0 of 1"),
            "{report}"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("holds no volume at all"), "{err}");
    }
}

/// The two-volume fixture, written out as an image in `dir`: `Forged` in slot 0, and in slot 1
/// `Second`, empty, whose identifier is every byte `0x44`.
fn apfs_two(dir: &tempfile::TempDir) -> PathBuf {
    sparse_fixture(dir, "apfs-two.sparse", "two-apfs.img")
}

#[test]
fn a_read_naming_no_volume_passes_over_a_first_slot_it_refuses_and_says_so() {
    // A Mac's own disk holds a volume this tool refuses in its first slot; here the first
    // slot's volume records itself as encrypted.
    let dir = scratch();
    let image = apfs_two(&dir);
    apfs_resealed(&image, 20, 264, &0u64.to_le_bytes());
    let path = image.to_str().expect("a text path");
    let out = run(&["inspect", path]);
    let report = String::from_utf8_lossy(&out.stdout);
    for line in [
        "Volume 0:                   Forged",
        "Read here:                no: volume 0 is encrypted",
        "Volume 1:                   Second",
        "Read here:                yes, and reported on",
    ] {
        assert!(report.contains(line), "{line}\n{report}");
    }
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("volume 0 (Forged) is not read here: volume 0 is encrypted"),
        "{said}"
    );
    assert!(
        said.contains("reading volume 1 (Second); --volume names another"),
        "{said}"
    );
    // The same choice for an extraction, and a choice of the first slot refused by name.
    let out = run(&["extract", path, "--list"]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["extract", path, "--volume", "0", "--list"]);
    assert_eq!(code(&out), 8);
    assert!(String::from_utf8_lossy(&out.stderr).contains("volume 0 is encrypted"));
}

#[test]
fn a_container_whose_volume_does_not_open_is_reported_on_and_the_run_fails() {
    // The object map of each volume in turn, blocks 21 and 231, with a byte its checksum
    // does not cover. Opening the volume refuses it, and the container and the other volume are
    // there to report on; the run fails as the open did, whatever the report was made of.
    let dir = scratch();
    for (slot, other, block) in [(0, 1, 21), (1, 0, 231)] {
        let image = apfs_two(&dir);
        let mut bytes = std::fs::read(&image).expect("read the image");
        bytes[block * 4096 + 100] ^= 1;
        std::fs::write(&image, bytes).expect("write the image");
        let path = image.to_str().expect("a text path");
        let chosen = slot.to_string();
        let refused = format!("object map at block {block}: the checksum does not cover it");
        for option in [&[][..], &["--quick"], &["--json"], &["--sarif"]] {
            let args = [&["inspect", path, "--volume", &chosen][..], option].concat();
            let out = run(&args);
            assert_eq!(code(&out), 4, "{args:?}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains(&refused), "{args:?}: {said}");
            let report = String::from_utf8_lossy(&out.stdout);
            match option {
                ["--json"] => {
                    for field in [
                        format!(r#""readable":false,"refusal":"{refused}","reported_on":false"#),
                        r#""readable":true,"reported_on":false"#.to_string(),
                        r#""clean":false"#.to_string(),
                    ] {
                        assert!(report.contains(&field), "{field}\n{report}");
                    }
                }
                ["--sarif"] => assert!(report.contains(&refused), "{report}"),
                _ => {
                    for line in [
                        format!("Read here:                no: {refused}"),
                        "Read here:                yes\n".to_string(),
                    ] {
                        assert!(report.contains(&line), "{line}\n{report}");
                    }
                    let scanned = report.contains(&format!("volume {slot}'s object map"));
                    assert_eq!(scanned, option.is_empty(), "{report}");
                }
            }
        }
        // The other volume reads as it did.
        let out = run(&["extract", path, "--volume", &other.to_string(), "--list"]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    }
    // A container that does not open has nothing to report, and says why it does not.
    let image = apfs_two(&dir);
    let mut bytes = std::fs::read(&image).expect("read the image");
    for block in 1..9 {
        bytes[block * 4096 + 100] ^= 1;
    }
    std::fs::write(&image, bytes).expect("write the image");
    let out = run(&["inspect", image.to_str().expect("a text path")]);
    assert_eq!(code(&out), 4);
    assert!(out.stdout.is_empty());
}

#[test]
fn a_volume_is_chosen_by_its_identifier_and_a_name_two_volumes_share_is_refused() {
    let dir = scratch();
    let image = apfs_two(&dir);
    let path = image.to_str().expect("a text path");
    for identifier in [
        "44444444-4444-4444-4444-444444444444",
        "44444444444444444444444444444444",
    ] {
        let report =
            String::from_utf8(ok(&["inspect", path, "--volume", identifier])).expect("text");
        assert!(
            report.contains("Volume 1:                   Second"),
            "{report}"
        );
        assert!(
            report.contains("Read here:                yes, and reported on"),
            "{identifier}: {report}"
        );
    }
    // Both volumes named `Forged`.
    apfs_resealed(&image, 230, 704, b"Forged");
    let out = run(&["extract", path, "--volume", "Forged", "--list"]);
    assert_eq!(code(&out), 8);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("more than one volume named Forged, in slots 0, 1"),
        "{said}"
    );
}

#[test]
fn a_read_naming_no_volume_reads_the_first_occupied_slot_and_says_when_there_is_none() {
    let dir = scratch();
    // The fixture's volume listed in slot 1 alone, its superblock recording slot 1.
    let image = apfs_fixture(&dir);
    for block in [0usize, 2] {
        apfs_resealed(&image, block, 184, &[0u8; 8]);
        apfs_resealed(&image, block, 192, &1026u64.to_le_bytes());
    }
    apfs_resealed(&image, 20, 36, &1u32.to_le_bytes());
    let path = image.to_str().expect("a text path");
    let report = String::from_utf8_lossy(&run(&["inspect", path]).stdout).to_string();
    assert!(
        report.contains("Volume 1:                   Forged"),
        "{report}"
    );
    assert!(
        report.contains("Read here:                yes, and reported on"),
        "{report}"
    );
    assert_eq!(ok(&["extract", path, "--cat", "/hello"]), apfs_hello());
    // A container listing no volume at all.
    let image = apfs_fixture(&dir);
    for block in [0usize, 2] {
        apfs_resealed(&image, block, 184, &[0u8; 8]);
    }
    let path = image.to_str().expect("a text path");
    for verb in [&["inspect", path][..], &["extract", path, "--list"]] {
        let out = run(verb);
        assert_eq!(code(&out), 8);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("the container holds no volume at all"),
            "{err}"
        );
    }
}

/// Invert one byte of an object of type `kind`, one the newest checkpoint of the container at
/// `image` keeps an ephemeral object of in its mapping blocks.
fn damage_an_object_of_the_newest_checkpoint(image: &Path, kind: u32) {
    let mut bytes = std::fs::read(image).expect("read the image");
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
    let long = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"));
    // The descriptor area is `word(104)` blocks from `long(112)`, by block zero.
    let (ring, base) = (word(104) as usize, long(112) as usize);
    let newest = (0..ring)
        .map(|slot| (base + slot) * 4096)
        .filter(|&at| &bytes[at + 32..at + 36] == b"NXSB")
        .max_by_key(|&at| long(at + 16))
        .expect("a checkpoint");
    let (first, held) = (word(newest + 136) as usize, word(newest + 140) as usize);
    let object = (0..held - 1)
        .map(|n| (base + (first + n) % ring) * 4096)
        .flat_map(|map| (0..word(map + 36) as usize).map(move |n| map + 40 + 40 * n))
        .find(|&mapping| word(mapping) & 0xffff == kind)
        .map(|mapping| long(mapping + 32) as usize * 4096)
        .expect("the object");
    bytes[object + 60] ^= 0xff;
    std::fs::write(image, bytes).expect("write the image");
}

#[test]
fn the_newest_checkpoint_of_an_apfs_container_is_read_where_it_is_asked_for() {
    // A container this tool wrote holds an empty state and then the one with the files. With an
    // object of the second damaged that no file is read through, macOS and a plain read give the
    // first, which has no volume.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, archive_of(&[("kept.txt", b"kept".to_vec())])).expect("write");
    let image = at(&dir, "newest.img");
    let path = image.to_str().expect("a text path");
    let archive = archive.to_str().expect("a text path");
    let format = ["format", "-t", "apfs", "--size", "64M", "--time", TIME];
    let named = ["--container-uuid", CONTAINER_UUID, "--volume", APFS_VOLUME];
    ok(&[&format[..], &named, &["--from-tar", archive, path]].concat());
    let newest = "--newest-checkpoint";
    let sound = ok(&["extract", path, "--list"]);
    // Of a sound container the newest is the one read either way, and nothing is said.
    let out = run(&["extract", "--strict", newest, path, "--list"]);
    assert_eq!((code(&out), &out.stdout), (OK, &sound));
    assert!(out.stderr.is_empty());

    for kind in [0x05, 0x11] {
        let damaged = at(&dir, "damaged.img");
        std::fs::copy(&image, &damaged).expect("copy");
        damage_an_object_of_the_newest_checkpoint(&damaged, kind);
        let before = (
            AsItWas::of(&damaged),
            std::fs::read(&damaged).expect("read"),
        );
        let path = damaged.to_str().expect("a text path");
        assert_ne!(code(&run(&["extract", path, "--list"])), OK, "{kind:#x}");
        assert_ne!(
            code(&run(&["extract", path, "--cat", "/kept.txt"])),
            DEVIATED
        );

        let out = run(&["extract", newest, path, "--list"]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), DEVIATED, "{kind:#x}: {said}");
        assert_eq!(out.stdout, sound, "{kind:#x}");
        assert!(said.contains("macOS does not load it"), "{said}");
        let out = run(&["extract", newest, path, "--cat", "/kept.txt"]);
        assert_eq!((code(&out), &out.stdout[..]), (DEVIATED, &b"kept"[..]));
        let strict = run(&["extract", "--strict", newest, path, "--list"]);
        assert_eq!(code(&strict), IMAGE_BAD, "{kind:#x}");
        assert!(strict.stdout.is_empty());

        // The report says it with a scan and without one.
        let out = run(&["inspect", newest, path]);
        assert_eq!(code(&out), IMAGE_BAD, "{kind:#x}");
        let quick = ok(&["inspect", newest, "--quick", path]);
        for report in [out.stdout, quick] {
            let report = String::from_utf8(report).expect("text");
            assert!(report.contains("not one macOS loads: "), "{report}");
        }
        let json = ok(&["inspect", newest, "--quick", "--json", path]);
        let json = String::from_utf8(json).expect("text");
        assert!(json.contains(r#""checkpoint_not_loaded":"#), "{json}");
        assert_eq!(AsItWas::of(&damaged), before.0, "{kind:#x}");
        assert!(std::fs::read(&damaged).expect("read") == before.1);
    }
}

#[test]
fn the_newest_checkpoint_is_refused_for_a_family_that_keeps_none() {
    let dir = scratch();
    let volumes = one_volume_per_family(&dir);
    for volume in volumes.iter().filter(|v| v.family != "apfs") {
        let path = volume.image.to_str().expect("a text path");
        for verb in [&["inspect", path][..], &["extract", path, "--list"]] {
            let out = run(&[verb, &["--newest-checkpoint"]].concat());
            assert_eq!(code(&out), OPERATIONAL, "{}: {verb:?}", volume.variant);
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("--newest-checkpoint"), "{said}");
        }
    }
}

#[test]
fn an_apfs_container_is_read_at_the_checkpoint_its_transaction_names() {
    // A container this tool wrote holds two states: the one before its volume was made, and
    // the one with the files, which macOS mounts.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, archive_of(&[("kept.txt", b"kept".to_vec())])).expect("write");
    let image = at(&dir, "chosen.img");
    let path = image.to_str().expect("a text path");
    let archive = archive.to_str().expect("a text path");
    let format = ["format", "-t", "apfs", "--size", "64M", "--time", TIME];
    let named = ["--container-uuid", CONTAINER_UUID, "--volume", APFS_VOLUME];
    ok(&[&format[..], &named, &["--from-tar", archive, path]].concat());
    let before = (AsItWas::of(&image), std::fs::read(&image).expect("read"));

    // The report lists both, newest first, and says which one macOS mounts.
    let json = ok(&["inspect", "--quick", "--json", path]);
    let json: serde_json::Value = serde_json::from_slice(&json).expect("a document");
    let container = &json["apfs"]["container"];
    let kept = container["checkpoints"].as_array().expect("a list");
    assert_eq!(kept.len(), 2, "{kept:?}");
    let (later, earlier) = (&kept[0], &kept[1]);
    for (checkpoint, mounted) in [(later, true), (earlier, false)] {
        assert_eq!(checkpoint["whole"], true, "{kept:?}");
        assert_eq!(checkpoint["mounted"], mounted, "{kept:?}");
        assert_eq!(checkpoint["read"], mounted, "{kept:?}");
    }
    assert_eq!(later["transaction"], container["transaction"]);
    assert!(
        container.get("checkpoint_chosen_over").is_none(),
        "{container}"
    );
    let now = later["transaction"].as_u64().expect("a number").to_string();
    let then = earlier["transaction"]
        .as_u64()
        .expect("a number")
        .to_string();
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    let lines: Vec<&str> = report
        .lines()
        .filter(|line| line.starts_with("Checkpoint at "))
        .collect();
    assert_eq!(lines.len(), 2, "{report}");
    let mounted = format!("transaction {now}, whole, the one macOS mounts");
    assert!(lines[0].ends_with(&mounted), "{report}");
    assert!(
        lines[1].ends_with(&format!("transaction {then}, whole")),
        "{report}"
    );

    // The one macOS mounts, by its transaction, is the plain read.
    let sound = ok(&["extract", path, "--list"]);
    let out = run(&["extract", "--strict", "--checkpoint", &now, path, "--list"]);
    assert_eq!((code(&out), &out.stdout), (OK, &sound));
    assert!(out.stderr.is_empty());

    // The one before it is the container without its volume, and each run says which state
    // it read.
    let chosen = format!("the container is read at the checkpoint of transaction {then}");
    let out = run(&["extract", "--checkpoint", &then, path, "--list"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), IMAGE_BAD, "{said}");
    assert!(out.stdout.is_empty());
    assert!(said.contains(&chosen), "{said}");
    assert!(
        said.contains("the container holds no volume at all"),
        "{said}"
    );
    let strict = run(&["extract", "--strict", "--checkpoint", &then, path, "--list"]);
    assert_eq!(code(&strict), IMAGE_BAD);
    assert!(String::from_utf8_lossy(&strict.stderr).contains(&chosen));
    let out = run(&["inspect", "--checkpoint", &then, "--quick", path]);
    let report = String::from_utf8(out.stdout).expect("text");
    let chosen_line = format!(
        "Checkpoint:                 chosen by its transaction, and macOS mounts the one of \
         transaction {now}"
    );
    assert!(report.contains(&chosen_line), "{report}");
    assert!(
        report.contains(&format!("transaction {then}, whole, the one read")),
        "{report}"
    );
    let later_state = format!("block zero holds transaction {now}, a later state");
    assert!(report.contains(&later_state), "{report}");
    let json = run(&["inspect", "--checkpoint", &then, "--quick", "--json", path]);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("a document");
    let container = &json["apfs"]["container"];
    assert_eq!(container["checkpoint_chosen_over"].to_string(), now);
    assert_eq!(container["transaction"].to_string(), then);
    assert_eq!(container["checkpoints"][1]["read"], true);
    assert_eq!(container["checkpoints"][0]["read"], false);
    // A scan of that state says the choice among its findings. The container has no volume to
    // report on, which is what the run exits for.
    let out = run(&["inspect", "--checkpoint", &then, path]);
    assert_eq!(code(&out), OPERATIONAL);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("integrity  checkpoint"), "{report}");
    assert!(report.contains(&chosen), "{report}");

    // A transaction it keeps no whole checkpoint of is a run that cannot be carried out, and
    // names the ones it keeps. A number that is no transaction is a usage error, and so are the
    // two options that each choose a checkpoint.
    let out = run(&["extract", "--checkpoint", "99", path, "--list"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OPERATIONAL, "{said}");
    let none = format!(
        "keeps no whole checkpoint of transaction 99; it keeps those of transactions {now} and \
         {then}"
    );
    assert!(said.contains(&none), "{said}");
    for bad in ["0", "x", "18446744073709551616"] {
        let out = run(&["extract", "--checkpoint", bad, path, "--list"]);
        assert_eq!(code(&out), USAGE, "{bad}");
    }
    for both in [
        ["--checkpoint", now.as_str(), "--newest-checkpoint"],
        ["--newest-checkpoint", "--checkpoint", now.as_str()],
    ] {
        let out = run(&[&["extract"][..], &both, &[path, "--list"]].concat());
        assert_eq!(code(&out), USAGE, "{both:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("each choose the checkpoint to read"),
            "{said}"
        );
    }
    assert_eq!(AsItWas::of(&image), before.0);
    assert!(std::fs::read(&image).expect("read") == before.1);
}

#[test]
fn a_checkpoint_by_its_transaction_is_refused_for_a_family_that_keeps_none() {
    let dir = scratch();
    let volumes = one_volume_per_family(&dir);
    for volume in volumes.iter().filter(|v| v.family != "apfs") {
        let path = volume.image.to_str().expect("a text path");
        for verb in [&["inspect", path][..], &["extract", path, "--list"]] {
            let out = run(&[verb, &["--checkpoint", "7"]].concat());
            assert_eq!(code(&out), OPERATIONAL, "{}: {verb:?}", volume.variant);
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("--checkpoint does not apply to"), "{said}");
            // A btrfs keeps earlier states of its own, and is told where.
            assert_eq!(
                said.contains("--generation"),
                volume.family == "btrfs",
                "{said}"
            );
        }
    }
}

#[test]
fn a_btrfs_is_read_as_an_earlier_generation_left_it_where_one_is_asked_for() {
    if !available("mkfs.btrfs") || !available("btrfs") {
        return;
    }
    let dir = scratch();
    let image = foreign_btrfs(&dir);
    let path = image.to_str().expect("a text path");
    // One more transaction, which the pinned tool commits on the image with nothing mounted and
    // which changes no file.
    let out = tool("btrfs")
        .args(["filesystem", "label", path, "LATER"])
        .output()
        .expect("spawn btrfs");
    assert!(out.status.success());
    let before = (AsItWas::of(&image), std::fs::read(&image).expect("read"));

    // The report lists each root the superblock keeps, and the last two transactions read.
    let json = ok(&["inspect", "--quick", "--json", path]);
    let json: serde_json::Value = serde_json::from_slice(&json).expect("a document");
    let live = json["btrfs"]["superblock"]["generation"]
        .as_u64()
        .expect("a number");
    assert_eq!(json["btrfs"]["superblock"]["read_generation"], live);
    let roots = json["btrfs"]["backup_roots"].as_array().expect("a list");
    assert_eq!(roots.len(), 4, "{roots:?}");
    let of = |generation: u64| {
        let found = roots.iter().find(|root| root["generation"] == generation);
        found.unwrap_or_else(|| panic!("no root of {generation}: {roots:?}"))
    };
    assert_eq!(
        (&of(live)["live"], &of(live)["reads"]),
        (&true.into(), &true.into())
    );
    assert_eq!(
        (&of(live - 1)["live"], &of(live - 1)["reads"]),
        (&false.into(), &true.into())
    );
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    let own = format!("generation {live}, root tree at ");
    let lines: Vec<&str> = report
        .lines()
        .filter(|line| line.starts_with("Backup root "))
        .collect();
    assert_eq!(lines.len(), 4, "{report}");
    let named = lines.iter().filter(|line| line.contains(&own));
    let named: Vec<_> = named.collect();
    assert_eq!(named.len(), 1, "{report}");
    assert!(
        named[0].ends_with(", reads, the superblock's own"),
        "{report}"
    );

    // The superblock's own generation by its number is the plain read.
    let (now, then) = (live.to_string(), (live - 1).to_string());
    let sound = ok(&["extract", path, "--list"]);
    let out = run(&["extract", "--strict", "--generation", &now, path, "--list"]);
    assert_eq!((code(&out), &out.stdout), (OK, &sound));
    assert!(out.stderr.is_empty());

    // The one before it reads, says that it is an earlier state, and is refused strictly.
    let out = run(&["extract", "--generation", &then, path, "--list"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), DEVIATED, "{said}");
    assert_eq!(out.stdout, sound);
    let earlier = format!("the filesystem is read as transaction {then} left it");
    assert!(said.contains(&earlier), "{said}");
    let out = run(&[
        "extract",
        "--generation",
        &then,
        path,
        "--cat",
        "/etc/hostname",
    ]);
    assert_eq!((code(&out), &out.stdout[..]), (DEVIATED, &b"hello\n"[..]));
    let strict = run(&["extract", "--strict", "--generation", &then, path, "--list"]);
    assert_eq!(code(&strict), IMAGE_BAD);
    assert!(strict.stdout.is_empty());
    assert!(String::from_utf8_lossy(&strict.stderr).contains(&earlier));

    // The report says which state it is of, with a scan and without one.
    let out = run(&["inspect", "--generation", &then, path]);
    assert_eq!(code(&out), IMAGE_BAD);
    let report = String::from_utf8(out.stdout).expect("text");
    assert!(report.contains(&earlier), "{report}");
    let quick = ok(&["inspect", "--generation", &then, "--quick", path]);
    for report in [report, String::from_utf8(quick).expect("text")] {
        let read = format!("Read at generation:         {then}");
        assert!(report.contains(&read), "{report}");
    }
    let json = ok(&["inspect", "--generation", &then, "--quick", "--json", path]);
    let json: serde_json::Value = serde_json::from_slice(&json).expect("a document");
    assert_eq!(json["btrfs"]["superblock"]["read_generation"], live - 1);
    assert_eq!(json["btrfs"]["superblock"]["generation"], live);

    // A generation it keeps no root of is a run that cannot be carried out, and names the ones
    // it keeps. A number that is no generation is a usage error.
    let out = run(&["extract", "--generation", "1", path, "--list"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OPERATIONAL, "{said}");
    assert!(
        said.contains("keeps no backup root of transaction 1; it keeps those of"),
        "{said}"
    );
    assert!(out.stdout.is_empty());
    for bad in ["0", "x", "-3", "18446744073709551616"] {
        let out = run(&["extract", "--generation", bad, path, "--list"]);
        assert_eq!(code(&out), USAGE, "{bad}");
    }
    assert_eq!(AsItWas::of(&image), before.0);
    assert!(std::fs::read(&image).expect("read") == before.1);
}

#[test]
fn a_generation_is_refused_for_a_family_that_keeps_no_root_by_one() {
    let dir = scratch();
    let volumes = one_volume_per_family(&dir);
    for volume in volumes.iter().filter(|v| v.family != "btrfs") {
        let path = volume.image.to_str().expect("a text path");
        for verb in [&["inspect", path][..], &["extract", path, "--list"]] {
            let out = run(&[verb, &["--generation", "7"]].concat());
            assert_eq!(code(&out), OPERATIONAL, "{}: {verb:?}", volume.variant);
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("--generation does not apply to"), "{said}");
        }
    }
}

#[test]
fn a_volume_selection_is_refused_for_a_family_that_holds_one_filesystem() {
    // Choosing a volume or a snapshot is APFS's alone, and each family that holds one
    // filesystem reaches the refusal through its own open, so it is checked on every one.
    let dir = scratch();
    for volume in one_volume_per_family(&dir)
        .iter()
        .filter(|v| v.family != "apfs")
    {
        let path = volume.image.to_str().expect("a text path");
        let variant = volume.variant;
        let article = if volume.family.starts_with(['a', 'e', 'i', 'o', 'u']) {
            "an"
        } else {
            "a"
        };
        for verb in [
            &["inspect", path, "--volume", "Data"][..],
            &["extract", path, "--snapshot", "s", "--list"],
        ] {
            let out = run(verb);
            assert_eq!(code(&out), 8, "{variant}: `{}`", verb.join(" "));
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains(&format!(
                    "does not apply to {article} {} filesystem",
                    volume.family
                )),
                "{variant}: {err}"
            );
            // A btrfs keeps snapshots too, and is not told it has none.
            if volume.family == "btrfs" && verb.contains(&"--snapshot") {
                assert!(err.contains("a btrfs snapshot is a subvolume"), "{err}");
            }
        }
    }
}

// -- the btrfs family, written --------------------------------------------------------
//
// What the gates above establish is that this tool reads a filesystem it had no hand in.
// These are the other direction, and the authority runs the other way with it: the checker
// that built none of these images is what says each one is a filesystem, and this tool's own
// reader is what says the tree inside it is the tree that went in. Neither claim alone is
// enough — a checker accepts an empty filesystem happily, and a reader agreeing with the
// writer it was built beside proves only that the two share a misunderstanding.

/// How large the images these gates write are.
///
/// Well past the smallest this pin formats at the default profile pairing, and sparse, so what
/// one costs is its metadata and whatever went into it.
const BTRFS_WRITTEN_BYTES: &str = "1G";

/// The filesystem id every image here is written with, in the dashed form the tool prints.
const FSID: &str = "5f2ac1de-0000-4000-8000-000000000001";

/// Assert `btrfs check` finds nothing to fault, with its data pass as well.
///
/// Both passes, because they are two checkers rather than one loud one: a file whose bytes
/// have been altered is a clean filesystem to the first and a fault to the second, so an image
/// that has only met the first has not been asked about its data at all.
///
/// And a zero exit is not the whole verdict: where one copy of a mirrored tree block fails its
/// checksum, the checker says so, reads the other copy, and exits zero. So every line it
/// prints must be one [`is_clean_check_line`] admits.
fn btrfs_check_clean(image: &Path) {
    // The checker is held to the pin as the formatter is: a release beside the pinned one
    // on PATH is another judge under this one's name.
    if !available("btrfs") {
        return;
    }
    for extra in [&[][..], &["--check-data-csum"][..]] {
        let out = tool("btrfs")
            .args(["check", "--readonly"])
            .args(extra)
            .arg(image)
            .output()
            .unwrap_or_else(|e| panic!("spawn btrfs check: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let unexpected: Vec<&str> = stdout
            .lines()
            .chain(stderr.lines())
            .filter(|line| !is_clean_check_line(line))
            .collect();
        assert!(
            out.status.success() && unexpected.is_empty(),
            "btrfs check {extra:?} faulted an image this tool wrote: exited {:?}, reported \
             {unexpected:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status.code()
        );
    }
}

/// Whether `line` is one `btrfs check` prints for an image it found nothing to report about:
/// a stage heading, the opening, the filesystem's identity, or a summary count. The pinned
/// release's clean output is all of them and nothing else.
fn is_clean_check_line(line: &str) -> bool {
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

/// A source tree with one of everything the round trip below asserts on.
///
/// Small, and each entry is a distinct claim: a nested directory, a file whose bytes are past
/// what a leaf holds so it becomes an addressed extent, a file small enough to live inside the
/// metadata, a symbolic link, and a second name for a file. Two directories at the root, which
/// is what lets the subvolume gate make one a tree of its own and leave the other where it is.
fn btrfs_source(dir: &tempfile::TempDir) -> PathBuf {
    let root = dir.path().join("btrfs-source");
    std::fs::create_dir_all(root.join("system/etc")).expect("make the tree");
    std::fs::create_dir_all(root.join("people/user")).expect("make the tree");
    std::fs::write(root.join("system/etc/hostname"), b"ferrosys\n").expect("write the file");
    // Every byte a function of its own position, so a read that returned another file's
    // correctly-checksummed bytes is caught by the contents rather than by the length.
    let large: Vec<u8> = (0..300_000u32).map(|at| (at % 251) as u8).collect();
    std::fs::write(root.join("people/user/blob.bin"), &large).expect("write the file");
    std::os::unix::fs::symlink("etc/hostname", root.join("system/name")).expect("link to a file");
    std::fs::hard_link(
        root.join("system/etc/hostname"),
        root.join("system/etc/hostname.also"),
    )
    .expect("a second name for one file");
    root
}

#[test]
fn a_btrfs_this_tool_wrote_is_a_filesystem_the_checker_accepts_and_reads_back_as_it_went_in() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let source = btrfs_source(&dir);
    let image = at(&dir, "written.img");
    let path = image.to_str().expect("a text path");

    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--label",
        "ferrosys",
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // The authority that had no hand in it.
    btrfs_check_clean(&image);

    // And this tool's own reader over the same image, which is the half a checker cannot make:
    // a filesystem with the wrong bytes under the right checksums passes `check` and fails here.
    assert_eq!(ok(&["detect", path]), b"btrfs\n");
    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(
        report.contains("Filesystem family:          btrfs"),
        "{report}"
    );
    assert!(
        report.contains(FSID),
        "the id it was written with: {report}"
    );
    assert!(report.contains("ferrosys"), "the label: {report}");
    assert!(report.contains("no findings"), "{report}");

    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname"]),
        b"ferrosys\n"
    );
    // Through the symbolic link, and through it to the file it names.
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/name"]),
        b"ferrosys\n"
    );
    // The second name for one file is the same file.
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname.also"]),
        b"ferrosys\n"
    );
    // And the file whose bytes are past what a leaf holds comes back as what went in, byte for
    // byte, which is what says the extents were addressed rather than merely counted.
    let large: Vec<u8> = (0..300_000u32).map(|at| (at % 251) as u8).collect();
    assert_eq!(
        ok(&["extract", path, "--cat", "/people/user/blob.bin"]),
        large
    );
}

/// A feature named on the command line reaches the superblock, and the filesystem it produces
/// is one the checker still accepts.
///
/// The case worth writing the option for: `block-group-tree` is a default of this pin and a
/// kernel older than 6.1 cannot mount a filesystem carrying it, so clearing it is how a caller
/// writes an image for an older kernel. What is asserted is the whole path — the word is
/// parsed in btrfs's vocabulary, the planner writes the word it selected, `inspect` prints the
/// same word back, and an authority that had no hand in any of it calls the result sound.
#[test]
fn a_feature_named_on_the_command_line_reaches_the_filesystem_and_is_read_back_by_its_name() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let source = btrfs_source(&dir);
    let image = at(&dir, "features.img");
    let path = image.to_str().expect("a text path");

    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "-O",
        "^block-group-tree",
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    btrfs_check_clean(&image);

    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    let features = report
        .lines()
        .find_map(|line| line.trim().strip_prefix("Filesystem features:"))
        .map(str::trim)
        .unwrap_or_else(|| panic!("inspect reported no feature line\n{report}"));
    assert!(
        !features.split(' ').any(|word| word == "block-group-tree"),
        "the feature the command line cleared is still there: {features}"
    );
    // The rest of the baseline is untouched, which is what says one name moved one feature.
    for word in ["free-space-tree", "no-holes", "skinny-metadata", "extref"] {
        assert!(
            features.split(' ').any(|have| have == word),
            "{word} is missing from {features}"
        );
    }

    // A word of another family's vocabulary is refused rather than ignored, so a command line
    // that asked for something this filesystem has no concept of does not quietly succeed.
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "-O",
        "has_journal",
        "--time",
        TIME,
        at(&dir, "refused.img").to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not a feature name of the btrfs family"),
        "{err}"
    );
}

/// A btrfs image of [`btrfs_source`], written by this tool.
fn btrfs_written(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    let source = btrfs_source(dir);
    let image = at(dir, name);
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    image
}

/// Rewrite `len` bytes of `image` at `offset` through `edit`.
fn amend_image(image: &Path, offset: u64, len: usize, edit: impl FnOnce(&mut [u8])) {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let mut file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(image)
        .expect("open the image");
    let mut bytes = vec![0u8; len];
    file.seek(SeekFrom::Start(offset)).expect("seek");
    file.read_exact(&mut bytes).expect("read");
    edit(&mut bytes);
    file.seek(SeekFrom::Start(offset)).expect("seek");
    file.write_all(&bytes).expect("write");
}

/// Where the second copy of a btrfs superblock sits.
const BTRFS_SECOND_SUPERBLOCK: u64 = 64 << 20;

/// Change one byte of the data of the large file [`btrfs_written`] puts in `image`.
///
/// The file's bytes are each a function of its position, and are found by searching for them:
/// the damage lands inside the file without translating an address.
fn change_a_byte_of_the_large_file(image: &Path) {
    let bytes = std::fs::read(image).expect("read the image");
    let marker: Vec<u8> = (0..64u32).map(|at| (at % 251) as u8).collect();
    let found = bytes
        .windows(marker.len())
        .position(|window| window == marker.as_slice())
        .expect("the large file's bytes are in the image");
    drop(bytes);
    amend_image(image, found as u64 + 10, 1, |byte| byte[0] ^= 0xff);
}

/// A file whose bytes changed under sound metadata is found wherever its bytes are read, and
/// by nothing that reads metadata alone.
///
/// The filesystem records a checksum for every sector of file data, and reading a file holds
/// each sector to it: an extraction stops at the altered one, `inspect --data` reports the
/// file, and a plain `inspect`, which reads no file data, says nothing is wrong and says so
/// honestly. A strict read stops there. Any other writes the bytes as the volume holds them,
/// and every file after them, names each sector it has no assurance of, and ends with the
/// status that says so.
#[test]
fn a_btrfs_file_whose_bytes_changed_is_found_by_every_read_of_them() {
    let dir = scratch();
    let image = btrfs_written(&dir, "altered.img");
    let path = image.to_str().expect("a text path");

    change_a_byte_of_the_large_file(&image);

    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(report.contains("no findings"), "{report}");

    let out = run(&["inspect", "--data", path]);
    assert_eq!(code(&out), IMAGE_BAD);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        report.contains("does not match the checksum recorded for it"),
        "{report}"
    );

    let into = at(&dir, "tree");
    for mode in [
        &["--cat", "/people/user/blob.bin"][..],
        &["--to-tar", "-"],
        &[
            "--to-dir",
            into.to_str().expect("a text path"),
            "--skip-privileged",
        ],
    ] {
        let mut args = vec!["extract", path];
        args.extend_from_slice(mode);
        let out = run(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), DEVIATED, "{mode:?}: {err}");
        assert!(
            err.contains("does not match the checksum recorded for it"),
            "{mode:?}: {err}"
        );
        // Nothing but that file's content is wrong, so nothing else was read leniently.
        assert!(!err.contains("leniently"), "{mode:?}: {err}");
        if mode[0] == "--to-tar" {
            let names: Vec<_> = tar::Archive::new(out.stdout.as_slice())
                .entries()
                .expect("entries")
                .map(|e| e.expect("a whole member").path_bytes().into_owned())
                .collect();
            assert!(names.contains(&b"./system/etc/hostname".to_vec()));
        }
        args.push("--strict");
        if mode[0] != "--to-dir" {
            let out = run(&args);
            assert_eq!(code(&out), IMAGE_BAD, "{mode:?} --strict");
        }
    }
    assert_eq!(
        std::fs::read(into.join("system/etc/hostname")).expect("written past the damage"),
        b"ferrosys\n"
    );
    // A file the damage is not in is read as it was written, and the run says nothing.
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname"]),
        b"ferrosys\n"
    );

    // With a copy of the superblock gone as well, a strict open refuses the filesystem and
    // the whole of it is read leniently, which the run says before it says what it read past.
    amend_image(&image, BTRFS_SECOND_SUPERBLOCK, 4096, |copy| copy.fill(0));
    let archive = at(&dir, "altered.tar");
    let out = run(&[
        "extract",
        path,
        "--to-tar",
        archive.to_str().expect("a text path"),
    ]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("leniently"), "{err}");
    assert!(
        err.contains("does not match the checksum recorded for it"),
        "{err}"
    );
    let out = run(&["extract", "--strict", path, "--to-tar", "-"]);
    assert_ne!(code(&out), OK, "a strict read refuses the filesystem");
    assert!(out.stdout.is_empty(), "and writes nothing");
}

/// `--data` is the scan of a family that checksums file data, and a family that records none
/// refuses it by name.
#[test]
fn the_data_scan_is_refused_for_a_family_that_records_no_checksum_of_file_data() {
    let dir = scratch();
    let image = at(&dir, "ext.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let out = run(&["inspect", "--data", image.to_str().expect("a text path")]);
    assert_ne!(code(&out), OK);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--data does not apply to an ext filesystem"),
        "{err}"
    );
}

/// A btrfs left holding a log tree is read with a notice and refused by a strict read.
///
/// The log tree holds the filesystem's last writes and this tool reads the transaction
/// committed before them. So an extraction says so on every run, `--strict` refuses to write
/// output that is short of what a mount would show, and `inspect` reports it below the grade
/// that makes a filesystem bad by default.
#[test]
fn a_btrfs_holding_a_log_tree_is_read_with_a_notice_and_refused_strictly() {
    let dir = scratch();
    let image = kernel_left(&dir, "btrfs-kernel-unclean");
    let path = image.to_str().expect("a text path");

    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(report.contains("not cleanly unmounted"), "{report}");
    assert!(report.contains("conformance"), "{report}");
    // The kernel records the log in the first copy of the superblock alone, and the second is a
    // copy of it all the same.
    assert!(!report.contains("integrity"), "{report}");
    assert!(
        report.contains("present, present, outside the device"),
        "{report}"
    );
    let out = run(&["inspect", "--fail-on", "conformance", path]);
    assert_eq!(code(&out), IMAGE_BAD);

    let archive = at(&dir, "logged.tar");
    let out = run(&[
        "extract",
        path,
        "--to-tar",
        archive.to_str().expect("a text path"),
    ]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("leniently"), "{err}");
    assert!(err.contains("log tree"), "{err}");

    let out = run(&["extract", "--strict", path, "--to-tar", "-"]);
    assert_ne!(code(&out), OK);
    assert!(out.stdout.is_empty(), "a strict read writes nothing");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("log tree"), "{err}");
}

/// A feature list that leaves a filesystem its own superblock would misdescribe is refused by
/// name, and the destination is not created.
///
/// Three shapes of one rule: a word naming the form every record is written in may not be
/// cleared, a word an option sets may not be named without the option, and both are answered
/// before anything is written.
#[test]
fn a_feature_list_the_writer_has_no_records_for_is_refused_before_the_destination_exists() {
    let dir = scratch();
    for (list, says) in [
        ("^skinny-metadata", "carries skinny-metadata"),
        ("^mixed-backref", "carries mixed-backref"),
        ("none", "carries mixed-backref, skinny-metadata"),
        ("metadata-uuid", "a metadata UUID that differs"),
        ("default-subvol", "a default subvolume other than"),
    ] {
        let image = at(&dir, "refused-word.img");
        let out = run(&[
            "format",
            "--size",
            BTRFS_WRITTEN_BYTES,
            "-t",
            "btrfs",
            "--fsid",
            FSID,
            "-O",
            list,
            "--time",
            TIME,
            image.to_str().expect("a text path"),
        ]);
        assert_eq!(code(&out), OPERATIONAL, "-O {list}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(says), "-O {list}: {err}");
        assert!(!image.exists(), "-O {list} left a destination behind");
    }
}

#[test]
fn subvolumes_are_written_where_the_command_line_put_them_and_the_checker_takes_them() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let source = btrfs_source(&dir);
    let image = at(&dir, "subvolumes.img");
    let path = image.to_str().expect("a text path");

    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--subvol",
        "5f2ac1de-0000-4000-8000-0000000000a1:/system",
        "--subvol",
        "ro:5f2ac1de-0000-4000-8000-0000000000a2:/people",
        "--default-subvol",
        "/system",
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    btrfs_check_clean(&image);

    // The checker's root-reference pass is what says the linkage between a subvolume and the
    // directory it hangs under is sound, and it runs above. What this adds is that the trees
    // are the ones asked for: two beside the one every btrfs has, one of them read-only, and a
    // mount told no subvolume landing on the first.
    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(report.contains("Subvolume system:"), "{report}");
    assert!(report.contains("default"), "{report}");
    assert!(
        report.contains("Subvolume people:") && report.contains("read-only"),
        "{report}"
    );

    // A walk crosses the boundary rather than stopping at it, so the tree a reader sees is the
    // filesystem rather than one of its trees — which is the property that makes a subvolume
    // layout usable at all.
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname"]),
        b"ferrosys\n"
    );
}

#[test]
fn every_identifier_and_every_geometry_knob_reaches_the_image() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let image = at(&dir, "knobs.img");
    let path = image.to_str().expect("a text path");

    // Each identifier a distinct value, so a field written out of the wrong one is visible
    // rather than a coincidence of zeros — and a geometry that is not the default at any of
    // its knobs, so a knob that was read and dropped is a difference rather than a match.
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--metadata-uuid",
        "5f2ac1de-0000-4000-8000-0000000000b1",
        "--chunk-tree-uuid",
        "5f2ac1de-0000-4000-8000-0000000000b2",
        "--device-uuid",
        "5f2ac1de-0000-4000-8000-0000000000b3",
        "--subvolume-uuid",
        "5f2ac1de-0000-4000-8000-0000000000b4",
        "--sector-size",
        "4096",
        "--node-size",
        "4096",
        "--checksum",
        "xxhash64",
        "--metadata-profile",
        "single",
        "--data-profile",
        "dup",
        "--time",
        TIME,
        "--json",
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    btrfs_check_clean(&image);

    let receipt = String::from_utf8_lossy(&out.stdout).into_owned();
    for uuid in [
        "5f2ac1de-0000-4000-8000-0000000000b1",
        "5f2ac1de-0000-4000-8000-0000000000b2",
        "5f2ac1de-0000-4000-8000-0000000000b3",
        "5f2ac1de-0000-4000-8000-0000000000b4",
    ] {
        assert!(receipt.contains(uuid), "{uuid} is not in {receipt}");
    }
    assert!(receipt.contains("\"node_size\":4096"), "{receipt}");
    assert!(receipt.contains("\"checksum\":\"xxhash64\""), "{receipt}");
    // A profile decides how many copies of a chunk the device carries, and this line asks for
    // them the other way round from the defaults — so a run that ignored both options would
    // still differ from one that ignored only one.
    let copies = |contents: &str| {
        receipt
            .split(&format!("\"contents\":\"{contents}\""))
            .nth(1)
            .and_then(|tail| tail.split("\"device_offsets\":[").nth(1))
            .and_then(|tail| tail.split(']').next())
            .map(|list| list.split(',').count())
            .unwrap_or_else(|| panic!("no {contents} chunk in {receipt}"))
    };
    assert_eq!(copies("metadata"), 1, "unreplicated metadata is one copy");
    assert_eq!(copies("system"), 1, "the system chunk follows the metadata");
    assert_eq!(copies("data"), 2, "replicated data is two copies");
}

#[test]
fn every_checksum_algorithm_the_format_defines_is_written_and_the_word_for_it_read_back() {
    if !available("mkfs.btrfs") {
        return;
    }
    let dir = scratch();
    let tree = esp_tree(&dir);
    for word in ["crc32c", "xxhash64", "sha256", "blake2b"] {
        let image = at(&dir, &format!("{word}.img"));
        let path = image.to_str().expect("a text path");
        let out = run(&[
            "format",
            "--size",
            BTRFS_WRITTEN_BYTES,
            "-t",
            "btrfs",
            "--fsid",
            FSID,
            "--checksum",
            word,
            "--from-dir",
            tree.to_str().expect("a text path"),
            "--time",
            TIME,
            path,
        ]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(&format!("Checksum algorithm:     {word}\n")),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        btrfs_check_clean(&image);

        // The word `inspect` prints is the word `--checksum` took, in both renderings.
        let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
        assert!(
            report.contains(&format!("Checksum algorithm:         {word}\n")),
            "{report}"
        );
        let document = String::from_utf8_lossy(&ok(&["inspect", "--json", path])).into_owned();
        assert!(
            document.contains(&format!("\"checksum\":\"{word}\"")),
            "{document}"
        );
    }
}

#[test]
fn a_btrfs_format_this_tool_refuses_says_which_word_it_refused_and_writes_nothing() {
    let dir = scratch();

    // Two subvolumes under one identifier make a UUID tree with a repeated key. Caught by the
    // name the caller typed rather than by the tree that came out of it, which is a fact about
    // a structure nobody asked about.
    let image = at(&dir, "repeated.img");
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--subvol",
        "5f2ac1de-0000-4000-8000-0000000000a1:/one",
        "--subvol",
        "5f2ac1de-0000-4000-8000-0000000000a1:/two",
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("/one") && said.contains("/two"), "{said}");
    assert!(!image.exists(), "a refused line wrote nothing");

    // An identity is required, as every family's is: an image whose bytes are a function of
    // its inputs is one that has been given them.
    let image = at(&dir, "unidentified.img");
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--fsid"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!image.exists(), "a refused line wrote nothing");

    // Another family's identity is refused by name rather than passed over. `--uuid` is the
    // same width as `--fsid` and a field of a different format, which is exactly the pairing
    // that would otherwise be quietly accepted.
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--uuid",
        FSID,
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--uuid") && said.contains("btrfs"), "{said}");

    // An algorithm the format does not define is refused with the ones it does, and the option
    // is refused for a family that has no such choice.
    let out = run(&[
        "format",
        "--size",
        BTRFS_WRITTEN_BYTES,
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--checksum",
        "md5",
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--checksum") && said.contains("crc32c, xxhash64, sha256, blake2b"),
        "{said}"
    );
    let out = run(&[
        "format",
        "--size",
        "64M",
        "--uuid",
        UUID,
        "--checksum",
        "crc32c",
        "--time",
        TIME,
        image.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--checksum") && said.contains("btrfs family"),
        "{said}"
    );
    assert!(!image.exists(), "a refused line wrote nothing");
}

#[test]
fn two_btrfs_formats_of_one_command_line_are_one_image() {
    let dir = scratch();
    // The reproducibility claim reaching the command line: the tool reads neither the clock nor
    // a random source, so the same words twice are the same bytes twice. Every identifier this
    // family invents is an input above, which is what makes it true here.
    //
    // **From an archive rather than from a directory tree, and the difference is the host's.**
    // A tar member's times are in the archive, so reading it twice describes one source twice.
    // A host tree's times are the host's, and *walking one changes them*: on a filesystem that
    // records access times, the walk that reads a file updates that file's access time, so the
    // second walk of one tree is a walk of a tree that is no longer what the first one saw.
    // btrfs is the family where that shows, because it is the only one of the four that stores
    // an access time to the nanosecond — and the difference is a millisecond. So the claim this
    // asserts is about the tool, and pointing it at a directory would have been asserting
    // something about the machine.
    let archive = write_archive(&dir);
    let mut written = Vec::new();
    for name in ["first.img", "second.img"] {
        let image = at(&dir, name);
        let out = run(&[
            "format",
            "--size",
            BTRFS_WRITTEN_BYTES,
            "-t",
            "btrfs",
            "--fsid",
            FSID,
            "--subvol",
            "5f2ac1de-0000-4000-8000-0000000000a1:/etc",
            "--time",
            TIME,
            "--from-tar",
            archive.to_str().expect("a text path"),
            image.to_str().expect("a text path"),
        ]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        written.push(std::fs::read(&image).expect("read the image back"));
    }
    assert!(
        written[0] == written[1],
        "the same inputs wrote different bytes"
    );
}

// ---------------------------------------------------------------------------
// format -t apfs
// ---------------------------------------------------------------------------

/// The container's identifier every APFS format here is given.
const CONTAINER_UUID: &str = "a9f5c0de-0000-4000-8000-000000000001";

/// One volume as `--volume` takes it: case-sensitive, its identifier, and its name.
const APFS_VOLUME: &str = "case-sensitive:a9f5c0de-0000-4000-8000-000000000002:Data";

/// A second volume, folding case, with a colon in its name.
const APFS_SECOND: &str = "a9f5c0de-0000-4000-8000-000000000003:Second: empty";

#[test]
fn an_apfs_container_this_tool_wrote_reads_back_as_it_went_in() {
    let dir = scratch();
    let source = btrfs_source(&dir);
    let image = at(&dir, "written.img");
    let path = image.to_str().expect("a text path");

    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--volume",
        APFS_SECOND,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    // A container of 64 MiB has one slot, and two volumes were asked for: refused before the
    // destination is opened, naming both numbers.
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("at most 1 volume, not 2"), "{said}");
    assert!(!image.exists(), "a refused line wrote nothing");

    let out = run(&[
        "format",
        "--size",
        "1G",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--volume",
        APFS_SECOND,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        summary.contains("Volumes:                2 of 2"),
        "{summary}"
    );
    assert!(
        summary.contains("nothing dropped or synthesized"),
        "{summary}"
    );

    // This tool's own reader over the image, in the words `inspect` prints: the container by
    // its identifier, each volume in the slot it was given, by its name and how it compares
    // names, and a scan with nothing to say.
    assert_eq!(ok(&["detect", path]), b"apfs\n");
    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(
        report.contains(&format!("Filesystem identifier:      {CONTAINER_UUID}")),
        "{report}"
    );
    assert!(
        report.contains("Volume 0:                   Data"),
        "{report}"
    );
    assert!(
        report.contains("Volume 1:                   Second: empty"),
        "{report}"
    );
    let names: Vec<&str> = report
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Names:"))
        .map(str::trim)
        .collect();
    assert_eq!(names, ["case-sensitive", "case-insensitive"], "{report}");
    assert!(report.contains("no findings"), "{report}");

    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname"]),
        b"ferrosys\n"
    );
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/name"]),
        b"ferrosys\n"
    );
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname.also"]),
        b"ferrosys\n"
    );
    let large: Vec<u8> = (0..300_000u32).map(|at| (at % 251) as u8).collect();
    assert_eq!(
        ok(&["extract", path, "--cat", "/people/user/blob.bin"]),
        large
    );
    // And the second volume, by its name, holds nothing but its root.
    let listing = ok(&["extract", "--volume", "Second: empty", "--list", path]);
    assert!(listing.is_empty(), "{}", String::from_utf8_lossy(&listing));
}

#[test]
fn every_apfs_knob_reaches_the_container() {
    let dir = scratch();
    let image = at(&dir, "knobs.img");
    let path = image.to_str().expect("a text path");

    // Each a value other than its default, so a knob that was read and dropped is a
    // difference rather than a match.
    let out = run(&[
        "format",
        "--size",
        "1G",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--volume",
        APFS_SECOND,
        "--block-size",
        "16384",
        "--profile",
        "macos15",
        "--formatted-by",
        "mkimage (1.0)",
        "--time",
        TIME,
        "--json",
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let receipt = String::from_utf8_lossy(&out.stdout).into_owned();
    for field in [
        "\"family\":\"apfs\"",
        "\"profile\":\"macos15\"",
        "\"formatted_by\":\"mkimage (1.0)\"",
        "\"block_size\":16384",
        "\"block_count\":65536",
        "\"max_volumes\":2",
        "\"names\":\"case-sensitive\"",
        "\"names\":\"case-insensitive\"",
        "\"name\":\"Second: empty\"",
        "\"written\":true",
    ] {
        assert!(receipt.contains(field), "{field} is not in {receipt}");
    }
    assert!(receipt.contains(CONTAINER_UUID), "{receipt}");

    // What the receipt states, the image holds, read back by a report that had no hand in it.
    let report = String::from_utf8_lossy(&ok(&["inspect", "--json", path])).into_owned();
    for field in [
        "\"block_size\":16384",
        "\"formatted_by\":\"mkimage (1.0)\"",
        "\"names\":\"case-sensitive\"",
        "\"names\":\"case-insensitive\"",
        "\"uuid\":\"a9f5c0de-0000-4000-8000-000000000003\"",
    ] {
        assert!(report.contains(field), "{field} is not in {report}");
    }
}

#[test]
fn an_apfs_auto_size_fits_the_contents_and_slack_leaves_room_in_it() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let receipt_of = |name: &str, slack: Option<&str>| {
        let image = at(&dir, name);
        let mut args = vec![
            "format",
            "-t",
            "apfs",
            "--size",
            "auto",
            "--container-uuid",
            CONTAINER_UUID,
            "--volume",
            APFS_VOLUME,
            "--time",
            TIME,
            "--from-tar",
            archive.to_str().expect("a text path"),
            "--json",
        ];
        if let Some(slack) = slack {
            args.extend_from_slice(&["--slack", slack]);
        }
        args.push(image.to_str().expect("a text path"));
        let receipt = String::from_utf8(ok(&args)).expect("text");
        let number = |key: &str| -> u64 {
            receipt
                .split(&format!("\"{key}\":"))
                .nth(1)
                .and_then(|tail| tail.split([',', '}']).next())
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("no {key} in {receipt}"))
        };
        let (bytes, blocks, free, writable) = (
            number("bytes"),
            number("block_count"),
            number("free_blocks"),
            number("writable_blocks"),
        );
        assert!(writable <= free, "{writable} writable of {free} free");
        // The destination is the size the search settled on, a whole number of blocks.
        assert_eq!(
            std::fs::metadata(&image).expect("the image exists").len(),
            bytes
        );
        assert_eq!(bytes, blocks * 4096);
        let report =
            String::from_utf8_lossy(&ok(&["inspect", image.to_str().unwrap()])).into_owned();
        assert!(report.contains("no findings"), "{report}");
        (blocks, free, writable)
    };

    let (blocks, free, _) = receipt_of("fitted.img", None);
    let (roomy_blocks, roomy_free, roomy_writable) = receipt_of("roomy.img", Some("20%"));
    assert!(
        roomy_blocks > blocks,
        "{roomy_blocks} blocks with slack is not larger than {blocks} without"
    );
    assert!(
        roomy_writable >= roomy_blocks / 5,
        "{roomy_writable} of {roomy_blocks} blocks writable is under the fifth asked for"
    );
    assert!(free < roomy_free);

    // A dry run reports the same size and writes nothing.
    let never = at(&dir, "never.img");
    let out = run(&[
        "format",
        "-t",
        "apfs",
        "--size",
        "auto",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--time",
        TIME,
        "--from-tar",
        archive.to_str().expect("a text path"),
        "--json",
        "--dry-run",
        never.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let receipt = String::from_utf8_lossy(&out.stdout);
    assert!(receipt.contains("\"written\":false"), "{receipt}");
    assert!(
        receipt.contains(&format!("\"block_count\":{blocks},")),
        "{receipt}"
    );
    assert!(!never.exists(), "a dry run wrote nothing");
}

#[test]
fn an_apfs_format_this_tool_refuses_says_which_word_it_refused_and_writes_nothing() {
    let dir = scratch();
    let image = at(&dir, "refused.img");
    let path = image.to_str().expect("a text path");
    let base = ["format", "-t", "apfs", "--size", "64M", "--time", TIME];
    let refused = |extra: &[&str], code_wanted: i32, says: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        args.push(path);
        let out = run(&args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), code_wanted, "{extra:?}: {said}");
        for word in says {
            assert!(said.contains(word), "{extra:?}: {word} is not in {said}");
        }
        assert!(!image.exists(), "{extra:?}: a refused line wrote nothing");
    };

    // An identity is required, as every family's is, and a volume: a container without one
    // has nothing a mount can open.
    refused(&["--volume", APFS_VOLUME], USAGE, &["--container-uuid"]);
    refused(&["--container-uuid", CONTAINER_UUID], USAGE, &["--volume"]);
    // Another family's identity, and the name a container does not record, are refused by
    // name rather than passed over.
    let both = ["--container-uuid", CONTAINER_UUID, "--volume", APFS_VOLUME];
    for (flag, value) in [("--uuid", UUID), ("--label", "Data"), ("-O", "none")] {
        let mut extra = both.to_vec();
        extra.extend_from_slice(&[flag, value]);
        refused(&extra, USAGE, &[flag, "this format writes apfs"]);
    }
    // A directive with no name after its identifier, a kind no volume has, a block size no
    // container has, a release with no profile.
    for (flag, value, says) in [
        (
            "--volume",
            "a9f5c0de-0000-4000-8000-000000000002",
            "UUID:NAME",
        ),
        (
            "--volume",
            "case-blind:a9f5c0de-0000-4000-8000-000000000002:Data",
            "16 bytes of hex",
        ),
        ("--block-size", "2048", "4096, 8192, 16384, 32768, 65536"),
        ("--profile", "macos13", "macos14, macos15, macos26, macos27"),
    ] {
        let mut extra = vec!["--container-uuid", CONTAINER_UUID];
        if flag != "--volume" {
            extra.extend_from_slice(&["--volume", APFS_VOLUME]);
        }
        extra.extend_from_slice(&[flag, value]);
        refused(&extra, USAGE, &[flag, says]);
    }
    // An identifier the line repeats is the line's mistake, named by the flags that repeat it;
    // one the library refuses on its own is named by what it belongs to.
    refused(
        &[
            "--container-uuid",
            "a9f5c0de-0000-4000-8000-000000000002",
            "--volume",
            APFS_VOLUME,
        ],
        USAGE,
        &["--container-uuid and --volume Data both name a9f5c0de-0000-4000-8000-000000000002"],
    );
    refused(
        &[
            "--container-uuid",
            "00000000-0000-0000-0000-000000000000",
            "--volume",
            APFS_VOLUME,
        ],
        OPERATIONAL,
        &["the identifier of the container is zero"],
    );
    // A root snapshot with no name after its identifier, and one sharing its volume's.
    refused(
        &[
            "--container-uuid",
            CONTAINER_UUID,
            "--volume",
            APFS_VOLUME,
            "--root-snapshot",
            "a9f5c0de-0000-4000-8000-000000000004",
        ],
        USAGE,
        &["--root-snapshot", "UUID:NAME"],
    );
    refused(
        &[
            "--container-uuid",
            CONTAINER_UUID,
            "--volume",
            APFS_VOLUME,
            "--root-snapshot",
            "a9f5c0de-0000-4000-8000-000000000002:root",
        ],
        USAGE,
        &["--volume Data and --root-snapshot root both name"],
    );
}

/// The root snapshot every APFS format below is given: its identifier and its name.
const APFS_ROOT_SNAPSHOT: &str = "a9f5c0de-0000-4000-8000-000000000004:root";

#[test]
fn an_apfs_root_snapshot_is_written_by_the_binary_and_read_back_beside_the_volume() {
    let dir = scratch();
    let source = btrfs_source(&dir);
    let image = at(&dir, "rooted.img");
    let path = image.to_str().expect("a text path");
    let out = run(&[
        "format",
        "--size",
        "64M",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--root-snapshot",
        APFS_ROOT_SNAPSHOT,
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        source.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        summary.contains("Root snapshot 0:        a9f5c0de-0000-4000-8000-000000000004 root"),
        "{summary}"
    );

    // The volume roots from the snapshot, which is listed by its name and transaction, and
    // the snapshot reads as the volume does.
    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    assert!(
        report.contains("Roots from:               the snapshot of transaction 2"),
        "{report}"
    );
    assert!(report.contains("Snapshot root:"), "{report}");
    assert!(report.contains("no findings"), "{report}");
    let report =
        String::from_utf8_lossy(&ok(&["inspect", path, "--snapshot", "root"])).into_owned();
    assert!(report.contains("no findings"), "{report}");
    assert_eq!(
        ok(&[
            "extract",
            path,
            "--snapshot",
            "root",
            "--cat",
            "/system/name"
        ]),
        ok(&["extract", path, "--cat", "/system/name"])
    );
    assert_eq!(
        ok(&["extract", path, "--snapshot", "root", "--list"]),
        ok(&["extract", path, "--list"])
    );
}

/// The Data volume every APFS group below is given, in the slot after the System volume.
const APFS_DATA_VOLUME: &str = "a9f5c0de-0000-4000-8000-000000000005:Data";

#[test]
fn an_apfs_volume_group_is_written_by_the_binary_with_each_volume_from_its_own_tree() {
    let dir = scratch();
    let system = btrfs_source(&dir);
    std::fs::create_dir_all(system.join("linked")).expect("make the tree");
    let data = dir.path().join("data-source");
    std::fs::create_dir_all(data.join("people/user")).expect("make the tree");
    std::fs::write(data.join("people/user/note"), b"kept\n").expect("write the file");
    let links = at(&dir, "firmlinks");
    std::fs::write(&links, b"/linked\tpeople\n/absent\tabsent\n").expect("write the list");
    let image = at(&dir, "group.img");
    let path = image.to_str().expect("a text path");
    let out = run(&[
        "format",
        "--size",
        "1G",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        "a9f5c0de-0000-4000-8000-000000000002:System",
        "--volume",
        APFS_DATA_VOLUME,
        "--root-snapshot",
        APFS_ROOT_SNAPSHOT,
        "--volume-group",
        "0:1",
        "--firmlinks",
        links.to_str().expect("a text path"),
        "--time",
        TIME,
        "--owner",
        "0:0",
        "--from-dir",
        system.to_str().expect("a text path"),
        "--volume-from-dir",
        &format!("1:{}", data.to_str().expect("a text path")),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let summary = String::from_utf8_lossy(&out.stderr).into_owned();
    for line in [
        "Volume group:           System in slot 0, Data in slot 1, identified as \
         a9f5c0de-0000-4000-8000-000000000005",
        "Firmlinks:              1 of 2 listed directories",
    ] {
        assert!(summary.contains(line), "{line} is not in {summary}");
    }

    // Both volumes report their roles and the group, and scan clean.
    let report = String::from_utf8_lossy(&ok(&["inspect", path])).into_owned();
    for line in [
        "  Role:                     system",
        "  Role:                     data",
        "  Volume group:             a9f5c0de-0000-4000-8000-000000000005",
    ] {
        assert!(report.contains(line), "{line} is not in {report}");
    }
    assert!(report.contains("no findings"), "{report}");
    let report = String::from_utf8_lossy(&ok(&["inspect", path, "--volume", "Data"])).into_owned();
    assert!(report.contains("no findings"), "{report}");
    // Each volume holds its own tree, and the firmlinked directory its target.
    assert_eq!(
        ok(&["extract", path, "--cat", "/system/etc/hostname"]),
        b"ferrosys\n"
    );
    assert_eq!(
        ok(&[
            "extract",
            path,
            "--volume",
            "Data",
            "--cat",
            "/people/user/note"
        ]),
        b"kept\n"
    );
    let listing = String::from_utf8_lossy(&ok(&["extract", path, "--list", "--json"])).into_owned();
    assert!(
        listing.contains(r#""name":"com.apple.fs.firmlink","value":"people\u0000""#),
        "{listing}"
    );
    let receipt = ok(&[
        "format",
        "--dry-run",
        "--json",
        "--size",
        "1G",
        "-t",
        "apfs",
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        "a9f5c0de-0000-4000-8000-000000000002:System",
        "--volume",
        APFS_DATA_VOLUME,
        "--volume-group",
        "0:1",
        "--time",
        TIME,
        "unwritten.img",
    ]);
    let receipt = String::from_utf8_lossy(&receipt).into_owned();
    assert!(receipt.contains(r#""volume_group""#), "{receipt}");
}

#[test]
fn an_apfs_group_line_this_tool_cannot_carry_out_is_refused_by_name_and_writes_nothing() {
    let dir = scratch();
    let image = at(&dir, "refused.img");
    let path = image.to_str().expect("a text path");
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(&tree).expect("make the tree");
    let tree = tree.to_str().expect("a text path");
    let bad_list = at(&dir, "bad-list");
    std::fs::write(&bad_list, b"linked\tpeople\n").expect("write the list");
    let bad_list = bad_list.to_str().expect("a text path");
    let base = [
        "format",
        "-t",
        "apfs",
        "--size",
        "1G",
        "--time",
        TIME,
        "--container-uuid",
        CONTAINER_UUID,
        "--volume",
        APFS_VOLUME,
        "--volume",
        APFS_DATA_VOLUME,
    ];
    let refused = |extra: &[&str], code_wanted: i32, says: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        args.push(path);
        let out = run(&args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), code_wanted, "{extra:?}: {said}");
        for word in says {
            assert!(said.contains(word), "{extra:?}: {word} is not in {said}");
        }
        assert!(!image.exists(), "{extra:?}: a refused line wrote nothing");
    };
    refused(
        &["--volume-group", "0"],
        USAGE,
        &["--volume-group", "SYSTEM:DATA"],
    );
    refused(&["--volume-group", "0:2"], USAGE, &["slot 2", "2 volumes"]);
    refused(&["--volume-group", "1:1"], USAGE, &["slot 1 for both"]);
    // Two volumes of one identifier are refused as the line's, as two subvolumes are.
    let same = APFS_VOLUME.replace("Data", "Again");
    refused(
        &["--volume", &same],
        USAGE,
        &["--volume Data and --volume Again both name"],
    );
    refused(&["--volume-from-dir", "1"], USAGE, &["SLOT:DIR"]);
    let first = format!("0:{tree}");
    refused(
        &["--volume-from-dir", &first],
        USAGE,
        &["--volume-from-dir 0"],
    );
    let past = format!("2:{tree}");
    refused(&["--volume-from-dir", &past], USAGE, &["slot 2"]);
    let once = format!("1:{tree}");
    refused(
        &["--volume-from-dir", &once, "--volume-from-dir", &once],
        USAGE,
        &["slot 1 twice"],
    );
    refused(&["--firmlinks", bad_list], USAGE, &["--volume-group"]);
    refused(
        &["--volume-group", "0:1", "--firmlinks", bad_list],
        OPERATIONAL,
        &["not a firmlink list", "line 1"],
    );
}

#[test]
fn two_apfs_formats_of_one_command_line_are_one_image() {
    // From an archive, for the reason the btrfs case says: a host tree's access times move when
    // it is walked, and APFS records them to the nanosecond.
    let dir = scratch();
    let archive = write_archive(&dir);
    let mut written = Vec::new();
    for name in ["first.img", "second.img"] {
        let image = at(&dir, name);
        let out = run(&[
            "format",
            "--size",
            "1G",
            "-t",
            "apfs",
            "--container-uuid",
            CONTAINER_UUID,
            "--volume",
            APFS_VOLUME,
            "--volume",
            APFS_SECOND,
            "--time",
            TIME,
            "--from-tar",
            archive.to_str().expect("a text path"),
            image.to_str().expect("a text path"),
        ]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        written.push(std::fs::read(&image).expect("read the image back"));
    }
    assert!(
        written[0] == written[1],
        "the same inputs wrote different bytes"
    );
}

// ---------------------------------------------------------------------------
// the matrix: one question, every family
// ---------------------------------------------------------------------------

/// One volume of each family, and the two words every report names it by.
struct Volume {
    /// The word `detect` prints and every report carries as `variant`.
    variant: &'static str,
    /// The lineage the variant belongs to, which is the reports' `family`.
    family: &'static str,
    image: PathBuf,
}

/// Write one volume per family from a single tree, so a case can ask each of them the same
/// question and compare the answers.
///
/// What differs between the calls is only what a family must be told: an identifier of its
/// own kind, a size its minimum fits inside, and — for the two formats with no field for an
/// owner, a mode, or a change time — permission to lose the properties a host tree always
/// carries. Everything a question below could pick up on is the same in every family.
fn one_volume_per_family(dir: &tempfile::TempDir) -> Vec<Volume> {
    let tree = esp_tree(dir);
    let tree = tree.to_str().expect("a text path");
    // The two formats that record neither an owner nor a mode lose the same pair here, plus
    // the change time and the sub-second part of the times, exactly as the FAT and exFAT
    // gates above accept them.
    const LOST: &str = "ownership,permissions,change-time,time-precision";
    let mut volumes = Vec::new();
    for (variant, family, name, argv) in [
        (
            "ext4",
            "ext",
            "ext.img",
            vec![
                "-t", "ext4", "--size", "64M", "--uuid", UUID, "--time", TIME,
            ],
        ),
        (
            "fat32",
            "fat",
            "fat.img",
            vec![
                "-t",
                "fat32",
                "--size",
                "64M",
                "--volume-id",
                SERIAL,
                "--time",
                TIME,
                "--accept-loss",
                LOST,
            ],
        ),
        (
            "exfat",
            "exfat",
            "exfat.img",
            vec![
                "-t",
                "exfat",
                "--size",
                "64M",
                "--volume-serial",
                EXFAT_SERIAL,
                "--accept-loss",
                LOST,
            ],
        ),
        (
            "btrfs",
            "btrfs",
            "btrfs.img",
            vec![
                "-t",
                "btrfs",
                "--size",
                BTRFS_WRITTEN_BYTES,
                "--fsid",
                FSID,
                "--time",
                TIME,
            ],
        ),
        (
            "apfs",
            "apfs",
            "apfs.img",
            vec![
                "-t",
                "apfs",
                "--size",
                "64M",
                "--container-uuid",
                CONTAINER_UUID,
                "--volume",
                APFS_VOLUME,
                "--time",
                TIME,
            ],
        ),
    ] {
        let image = at(dir, name);
        let path = image.to_str().expect("a text path");
        let mut args = vec!["format"];
        args.extend_from_slice(&argv);
        args.extend_from_slice(&["--from-dir", tree, path]);
        let out = run(&args);
        assert_eq!(
            code(&out),
            OK,
            "{variant} did not format:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        volumes.push(Volume {
            variant,
            family,
            image,
        });
    }
    volumes
}

#[test]
fn every_family_answers_every_read_command_the_matrix_pairs_it_with() {
    // Per-family drift lives where a command is exercised on one family and assumed for the
    // rest, so the cells are filled rather than sampled: every read verb, every output
    // dialect, and the base offset, against each family. What each answer *says* is a
    // family's own business; that it answers at all, in the shape the shared surface
    // promises, is this crate's.
    let dir = scratch();
    let volumes = one_volume_per_family(&dir);
    for volume in &volumes {
        let path = volume.image.to_str().expect("a text path");
        let Volume {
            variant, family, ..
        } = volume;

        // What the image is, in one word.
        assert_eq!(
            String::from_utf8_lossy(&ok(&["detect", path])),
            format!("{variant}\n")
        );

        // The report, in each of its three dialects, plus the two flags that change what a
        // scan costs and what its verdict decides.
        let table = String::from_utf8(ok(&["inspect", path])).expect("text");
        assert!(table.contains("no findings"), "{variant} inspect:\n{table}");
        let head = json_head(&ok(&["inspect", "--json", path]));
        assert_eq!(
            head,
            format!("{family} {variant}"),
            "{variant} inspect json"
        );
        let sarif = String::from_utf8(ok(&["inspect", "--sarif", path])).expect("text");
        assert!(
            sarif.contains("\"version\":\"2.1.0\""),
            "{variant} sarif:\n{sarif}"
        );
        ok(&["inspect", "--quick", path]);
        ok(&["inspect", "--fail-on", "integrity", path]);
        ok(&["inspect", "--fail-on", "conformance", path]);

        // Every way of getting the contents back out. The listing and the single entry come
        // in both dialects, so a consumer of either reads the same tree.
        let listing = String::from_utf8(ok(&["extract", "--list", path])).expect("text");
        assert!(
            listing.contains("/EFI/BOOT/BOOTX64.EFI") && listing.contains("/readme.txt"),
            "{variant} listing:\n{listing}"
        );
        for argv in [
            vec!["extract", "--list", "--json", path],
            vec!["extract", "--stat", "/readme.txt", path],
            vec!["extract", "--stat", "/readme.txt", "--json", path],
        ] {
            let out = ok(&argv);
            assert!(
                !out.is_empty(),
                "{variant}: `{}` said nothing",
                argv.join(" ")
            );
        }
        assert_eq!(
            ok(&["extract", "--cat", "/readme.txt", path]),
            b"hello\n",
            "{variant} --cat"
        );
        // And held to a cap below the file's size, before a byte of it is written.
        let out = run(&[
            "extract",
            "--max-file-bytes",
            "3",
            "--cat",
            "/readme.txt",
            path,
        ]);
        assert_ne!(code(&out), OK, "{variant}: a file over the cap was written");
        assert!(
            out.stdout.is_empty(),
            "{variant}: bytes were written before the refusal"
        );

        // Out to an archive, and out to a tree. The destination is named rather than
        // prepared, and the tree needs the owner a read of the image reports to be one this
        // process may set -- which for the two formats with no owner field is what
        // `--assume-owner` decides.
        let tar = at(&dir, &format!("{variant}.tar"));
        ok(&[
            "extract",
            "--to-tar",
            tar.to_str().expect("a text path"),
            path,
        ]);
        let tar_bytes = std::fs::read(&tar).expect("read the archive");
        assert!(
            tar_bytes
                .windows(b"readme.txt".len())
                .any(|w| w == b"readme.txt"),
            "{variant}: the archive carries no readme"
        );
        let unpacked = at(&dir, &format!("{variant}-tree"));
        let owner = owner_of(&volume.image);
        ok(&[
            "extract",
            "--to-dir",
            unpacked.to_str().expect("a text path"),
            "--assume-owner",
            &owner,
            path,
        ]);
        assert_eq!(
            std::fs::read(unpacked.join("readme.txt")).expect("read the file back"),
            b"hello\n",
            "{variant}: the tree came back wrong"
        );

        // And the same image a megabyte into a larger one, which is where a partition puts
        // it: every read is relative to where the filesystem begins, on every family.
        let disk = at(&dir, &format!("{variant}-disk.img"));
        let mut bytes = vec![0x00; 1 << 20];
        bytes.extend_from_slice(&std::fs::read(&volume.image).expect("read the image"));
        std::fs::write(&disk, &bytes).expect("write the disk");
        let disk = disk.to_str().expect("a text path");
        assert_eq!(
            String::from_utf8_lossy(&ok(&["detect", "--offset", "1M", disk])),
            format!("{variant}\n")
        );
        assert_eq!(
            ok(&["extract", "--offset", "1M", "--cat", "/readme.txt", disk]),
            b"hello\n",
            "{variant} at an offset"
        );
        // And both documents that describe the partition carry the coordinate it was found
        // at, spelled the same way, so a caller scanning a disk can line the pair up.
        let described = ok(&["inspect", "--json", "--offset", "1M", disk]);
        let detected = ok(&["detect", "--json", "--offset", "1M", disk]);
        for document in [&described, &detected] {
            assert!(
                String::from_utf8_lossy(document).contains("\"offset\":1048576"),
                "{variant}: {}",
                String::from_utf8_lossy(document)
            );
        }
    }
}

/// The `family` and `variant` a JSON report names itself by, as one string to compare.
///
/// Read with `python3` rather than a JSON crate for the reason every other JSON gate here
/// does: the document has to be one something outside this workspace parses.
fn json_head(document: &[u8]) -> String {
    let judge = r#"
import json, sys
doc = json.load(sys.stdin)
# The five head fields mean the same thing whatever family answered, so a consumer that
# reads only these never learns which one did.
assert doc["schema"] == 4, doc
assert isinstance(doc["size"], int) and doc["size"] > 0, doc
assert isinstance(doc["allocation_unit"], int) and doc["allocation_unit"] > 0, doc
assert doc["identifier"], doc
assert doc["findings"]["clean"] is True, doc["findings"]
# And the body is the family's own, under its own name and no other's.
for name in ("ext", "fat", "exfat", "btrfs", "apfs"):
    assert (name in doc) == (name == doc["family"]), (name, doc["family"])
print(doc["family"], doc["variant"])
"#;
    let mut child = tool("python3")
        .args(["-c", judge])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(document)
        .expect("write the document");
    let out = child.wait_with_output().expect("python3 finishes");
    assert!(
        out.status.success(),
        "the report is not the document a consumer reads:\n{}\n{}",
        String::from_utf8_lossy(document),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The owner of a file this process wrote, spelled the way `--assume-owner` reads it.
///
/// Taken from a file rather than asked of the system, because what the option has to name is
/// an owner this process may set on a file it creates -- which is exactly the owner the
/// files it just created have.
fn owner_of(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).expect("stat a file this process wrote");
    format!("{}:{}", meta.uid(), meta.gid())
}

#[test]
fn an_option_only_one_family_can_answer_is_refused_by_name_on_each_of_the_others() {
    // Scoping is enforced after parsing, by name, so the refusal has to be checked on every
    // family that lacks the option rather than on the first one that does. Both of these
    // are ext's alone: a block group is how an ext filesystem divides itself, and `identity`
    // rewrites ext's own identifying fields.
    let dir = scratch();
    for volume in &one_volume_per_family(&dir) {
        let path = volume.image.to_str().expect("a text path");
        let variant = volume.variant;
        if volume.family == "ext" {
            ok(&["inspect", "--groups", path]);
            continue;
        }

        let out = run(&["inspect", "--groups", path]);
        assert_eq!(
            code(&out),
            OPERATIONAL,
            "{variant}: --groups is refused, not faulted"
        );
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("--groups"), "{variant}: {said}");
        assert!(said.contains(volume.family), "{variant}: {said}");
        // The family's word takes the article its sound does: an exfat filesystem, a btrfs.
        let article = if volume.family.starts_with(['a', 'e', 'i', 'o', 'u']) {
            "an"
        } else {
            "a"
        };
        assert!(
            said.contains(&format!(
                "does not apply to {article} {} filesystem",
                volume.family
            )),
            "{variant}: {said}"
        );

        // The verdict a request the tool cannot carry out gets, and never the corruption
        // verdict: the volume is sound and a gate keyed on 4 must not hear otherwise.
        let out = run(&["identity", "--label", "renamed", path]);
        assert_eq!(
            code(&out),
            OPERATIONAL,
            "{variant}: identity is refused, not faulted"
        );
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains(variant), "{variant}: {said}");
        assert!(said.contains("ext"), "{variant}: {said}");
    }
}

#[test]
fn a_strict_read_refuses_what_the_default_interprets_and_says_which_refusal_it_fell_back_from() {
    // The contract `--strict` exists for: extraction writes an image's contents somewhere,
    // so a filesystem carrying something the reader does not follow yields output that looks
    // complete and is not. The default recovers what it can and says so; `--strict` makes
    // the refusal the answer.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = write_archive(&dir);
    assert_eq!(code(&format(&image, "64M", Some(&archive))), OK);

    // An incompatible feature bit no ext feature defines, which is exactly the shape a
    // reader must refuse rather than guess at: `s_feature_incompat` is 0x60 into the
    // superblock, which is 1024 bytes into the image.
    let mut bytes = std::fs::read(&image).expect("read the image");
    let at_bit = 1024 + 0x60;
    let mut word = u32::from_le_bytes(bytes[at_bit..at_bit + 4].try_into().expect("four bytes"));
    word |= 1 << 27;
    bytes[at_bit..at_bit + 4].copy_from_slice(&word.to_le_bytes());
    let unknown = at(&dir, "unknown.img");
    std::fs::write(&unknown, &bytes).expect("write the image");
    let path = unknown.to_str().expect("a text path");
    let tar = at(&dir, "out.tar");
    let tar = tar.to_str().expect("a text path");

    // Leniently by default: the contents come out, and the run says which refusal it fell
    // back from rather than dropping it.
    let out = run(&["extract", "--to-tar", tar, path]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "the default recovers what it can:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("0x08000000"), "{said}");
    assert!(said.contains("--strict refuses instead"), "{said}");

    // And with the flag, the refusal is the answer -- exit 8, because a request the tool
    // will not carry out is not a verdict that the filesystem is damaged.
    let out = run(&["extract", "--strict", "--to-tar", tar, path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("0x08000000"), "{said}");
    assert!(!said.contains("best-effort"), "{said}");
}

#[test]
fn what_a_format_cannot_record_is_reported_as_whatever_the_caller_says_to_assume() {
    // A FAT directory entry has no owner and no mode, so a read of one fills both in. What
    // it fills them in *with* is the caller's to name, and the same two options decide what
    // a format compares a source against -- which is what makes a round trip through a
    // format that records neither of them lossless on paper as well as in fact.
    let dir = scratch();
    let tree = esp_tree(&dir);
    let image = at(&dir, "esp.img");
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let path = image.to_str().expect("a text path");

    // The defaults a read fills in: root, and the conventional modes.
    let listing = String::from_utf8(ok(&["extract", "--list", path])).expect("text");
    assert!(
        listing.contains("drwxr-xr-x   -      0      0"),
        "{listing}"
    );
    assert!(
        listing.contains("-rw-r--r--   -      0      0"),
        "{listing}"
    );

    // And what the caller said to assume instead, in both halves of both options: the file
    // mode and the directory mode are named apart, and so are the owner's two numbers.
    let listing = String::from_utf8(ok(&[
        "extract",
        "--list",
        "--assume-owner",
        "1000:100",
        "--assume-modes",
        "600:700",
        path,
    ]))
    .expect("text");
    assert!(
        listing.contains("drwx------   -   1000    100"),
        "{listing}"
    );
    assert!(
        listing.contains("-rw-------   -   1000    100"),
        "{listing}"
    );

    // The same values reach a single entry's report, so a caller reading one file sees what
    // a caller listing the tree saw.
    let stat = String::from_utf8(ok(&[
        "extract",
        "--stat",
        "/readme.txt",
        "--assume-owner",
        "1000:100",
        "--assume-modes",
        "600:700",
        path,
    ]))
    .expect("text");
    assert!(stat.contains("1000"), "{stat}");
    assert!(stat.contains("600"), "{stat}");
}

#[test]
fn every_family_writes_a_receipt_a_consumer_reads_the_same_way() {
    // A receipt is what a build hands the step after it, so the head is the same five fields
    // whichever family wrote it and the geometry underneath is the family's own. The verbs
    // that read an image already answer in one shape (the case above); this is the verb that
    // writes one.
    let dir = scratch();
    for (variant, family, name, argv) in [
        (
            "ext4",
            "ext",
            "ext.img",
            vec![
                "-t", "ext4", "--size", "64M", "--uuid", UUID, "--time", TIME,
            ],
        ),
        (
            "fat32",
            "fat",
            "fat.img",
            vec![
                "-t",
                "fat32",
                "--size",
                "64M",
                "--volume-id",
                SERIAL,
                "--time",
                TIME,
            ],
        ),
        (
            "exfat",
            "exfat",
            "exfat.img",
            vec![
                "-t",
                "exfat",
                "--size",
                "64M",
                "--volume-serial",
                EXFAT_SERIAL,
            ],
        ),
        (
            "btrfs",
            "btrfs",
            "btrfs.img",
            vec![
                "-t",
                "btrfs",
                "--size",
                BTRFS_WRITTEN_BYTES,
                "--fsid",
                FSID,
                "--time",
                TIME,
            ],
        ),
        (
            "apfs",
            "apfs",
            "apfs.img",
            vec![
                "-t",
                "apfs",
                "--size",
                "64M",
                "--container-uuid",
                CONTAINER_UUID,
                "--volume",
                APFS_VOLUME,
                "--time",
                TIME,
            ],
        ),
    ] {
        let image = at(&dir, name);
        let mut args = vec!["format", "--json"];
        args.extend_from_slice(&argv);
        args.push(image.to_str().expect("a text path"));
        let receipt = ok(&args);

        let judge = r#"
import json, sys
doc = json.load(sys.stdin)
assert doc["schema"] == 4, doc
# How much of the destination the filesystem occupies -- what a step after this one acts on.
assert doc["written"] > 0, doc
# And what the build cost the source, from the families that can cost it anything. ext holds
# every property this crate names, so its receipt has no fidelity object to carry.
if doc["family"] != "ext":
    assert doc["fidelity"]["faithful"] is True, doc["fidelity"]
print(doc["family"], doc["variant"])
"#;
        let mut child = tool("python3")
            .args(["-c", judge])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python3");
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(&receipt)
            .expect("write the document");
        let out = child.wait_with_output().expect("python3 finishes");
        assert!(
            out.status.success(),
            "{variant}: the receipt is not a document a consumer reads:\n{}\n{}",
            String::from_utf8_lossy(&receipt),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("{family} {variant}")
        );

        // The creation time is reported by every family that has one to report, and the one
        // that refuses `--time` reports none -- so the key's absence means the format has no
        // field rather than that the receipt forgot.
        let carries_time = String::from_utf8_lossy(&receipt).contains("\"created\"");
        assert_eq!(
            carries_time,
            variant != "exfat",
            "{variant}: `created` is reported by exactly the families that record one"
        );
    }
}

/// A FAT16 and an exFAT volume the binary wrote, each then given the bit its format defines for
/// a driver that had the volume mounted and did not put it down, set the way a driver sets it.
///
/// The record is the format working rather than failing, so it is a cosmetic finding: the
/// report says it in the same words for both families, and a verdict drawn at the conformance
/// line passes the volume.
#[test]
fn a_volume_left_mounted_is_described_and_passes_a_conformance_verdict() {
    let dir = scratch();
    for fs in ["fat16", "exfat"] {
        let image = at(&dir, &format!("{fs}.img"));
        let path = image.to_str().expect("a text path");
        // An exFAT volume records no time anywhere until it holds a file, so it takes none.
        let identity: &[&str] = if fs == "exfat" {
            &["--volume-serial", EXFAT_SERIAL]
        } else {
            &["--volume-id", SERIAL, "--time", TIME]
        };
        let mut args = vec!["format", "--size", "32M", "-t", fs];
        args.extend(identity);
        args.push(path);
        assert_eq!(code(&run(&args)), OK, "{fs}: format");

        let mut bytes = std::fs::read(&image).expect("read the image");
        if fs == "fat16" {
            // The clean-shutdown bit, the top bit of entry 1, cleared in every copy of the table.
            let le16 = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
            let (per_sector, reserved, per_table) = (le16(11), le16(14), le16(22));
            for copy in 0..usize::from(bytes[16]) {
                bytes[(reserved + copy * per_table) * per_sector + 3] &= !0x80;
            }
        } else {
            // `VolumeDirty`, bit 1 of the volume flags, which the boot region's checksum leaves
            // out so a driver can set it.
            bytes[106] |= 0x02;
        }
        std::fs::write(&image, &bytes).expect("write the image");

        let out = run(&["inspect", "--fail-on", "conformance", path]);
        let report = String::from_utf8_lossy(&out.stdout);
        assert_eq!(code(&out), OK, "{fs}: {report}");
        assert!(
            report
                .lines()
                .any(|l| l.starts_with("Volume state:") && l.ends_with("not cleanly unmounted")),
            "{fs}: {report}"
        );
        let finding = report
            .lines()
            .find(|l| l.starts_with("cosmetic"))
            .unwrap_or_else(|| panic!("{fs}: no cosmetic finding in\n{report}"));
        assert!(
            finding.ends_with(
                "the filesystem was not cleanly unmounted, so its metadata may not describe its \
                 contents"
            ),
            "{fs}: {finding}"
        );
        let json = String::from_utf8(ok(&["inspect", "--quick", "--json", path])).expect("text");
        assert!(json.contains("\"volume_dirty\":true"), "{fs}: {json}");
    }
}

#[test]
fn a_symbolic_link_loop_is_no_such_path_on_every_family() {
    // `a` names `b` and `b` names `a`: a sound filesystem, with a path that resolves to
    // nothing. That is the answer btrfs and APFS give, and the one the shared surface gives
    // for ext; the ext reader's own error reaches the same exit, not "malformed".
    let dir = scratch();
    let archive = at(&dir, "loop.tar");
    let mut b = tar::Builder::new(Vec::new());
    for (name, target) in [("a", "b"), ("b", "a")] {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_mode(0o777);
        h.set_uid(0);
        h.set_gid(0);
        h.set_size(0);
        h.set_mtime(1_700_000_000);
        h.set_path(name).expect("a name");
        h.set_link_name(target).expect("a target");
        h.set_cksum();
        b.append(&h, std::io::empty()).expect("append");
    }
    std::fs::write(&archive, b.into_inner().expect("the archive")).expect("write");
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");
    let out = run(&["extract", path, "--cat", "/a"]);
    assert_eq!(code(&out), OPERATIONAL);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no such path"), "{stderr}");
    assert!(!stderr.contains("malformed"), "{stderr}");
}

#[test]
fn an_image_two_families_claim_is_refused_by_every_read_verb_until_t_names_one() {
    // A btrfs leaves its first 64 KiB unwritten, and an ext superblock sits in them, so an
    // ext image's first 64 KiB laid over a btrfs leave both filesystems' structures where
    // their readers look. Detection finds both, and no verb picks one on its own: `identity`
    // writing ext's fields would write them over the btrfs's.
    let dir = scratch();
    let btrfs = at(&dir, "btrfs.img");
    let ext = at(&dir, "ext.img");
    ok(&[
        "format",
        "--size",
        "128M",
        "-t",
        "btrfs",
        "--fsid",
        FSID,
        "--time",
        TIME,
        btrfs.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let mut bytes = std::fs::read(&btrfs).expect("the btrfs");
    bytes[..64 << 10].copy_from_slice(&std::fs::read(&ext).expect("the ext")[..64 << 10]);
    let both = at(&dir, "both.img");
    std::fs::write(&both, &bytes).expect("write");
    let path = both.to_str().expect("a text path");

    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(out.stdout, b"ambiguous\n");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("ext4 and btrfs each claim this image"),
        "{said}"
    );
    assert!(said.contains("-t FAMILY"), "{said}");
    let json = String::from_utf8(run(&["detect", "--json", path]).stdout).expect("text");
    assert!(
        json.contains(
            "\"family\":\"ambiguous\",\"variant\":null,\"offset\":0,\"claims\":[\
             {\"family\":\"ext\",\"variant\":\"ext4\"},{\"family\":\"btrfs\",\"variant\":null}]"
        ),
        "{json}"
    );
    assert_eq!(ok(&["detect", "-t", "btrfs", path]), b"btrfs\n");
    assert_eq!(ok(&["detect", "-t", "ext", path]), b"ext4\n");
    let out = run(&["detect", "-t", "fat", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(out.stdout, b"unrecognized\n");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no fat filesystem claims this image"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    for verb in [&["inspect", path][..], &["extract", path, "--list"]] {
        let out = run(verb);
        assert_eq!(code(&out), OPERATIONAL, "{verb:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("each claim this image"), "{verb:?}: {said}");
    }
    let report =
        String::from_utf8_lossy(&run(&["inspect", "-t", "btrfs", path]).stdout).into_owned();
    assert!(
        report.contains("Filesystem family:          btrfs"),
        "{report}"
    );
    ok(&["extract", "-t", "btrfs", path, "--list"]);

    // `identity` refuses before it writes a byte, and names ext only where `-t` does.
    // Another family is one it does not rewrite, whatever the image holds.
    for (argv, status) in [
        (&["identity", "--label", "renamed", path][..], OPERATIONAL),
        (
            &["identity", "-t", "btrfs", "--label", "renamed", path],
            USAGE,
        ),
    ] {
        let out = run(argv);
        assert_eq!(code(&out), status, "{argv:?}");
        assert!(
            std::fs::read(&both).expect("read") == bytes,
            "{argv:?} wrote to the image"
        );
    }
    // Its hint is the one family its `-t` takes, and the option does what the hint says.
    let out = run(&["identity", "--label", "renamed", path]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("-t ext takes"), "{said}");
    assert!(!said.contains("-t FAMILY"), "{said}");
    ok(&["identity", "-t", "ext", "--label", "renamed", path]);
    std::fs::write(&both, &bytes).expect("write");
    assert_eq!(
        code(&run(&["identity", "-t", "fat32", "--label", "x", path])),
        USAGE
    );
}

/// Write record `slot` (1 to 4) of the MBR-shaped sector `sector`: of type `system_id`, from
/// sector `start` for `sectors` (UEFI 2.10, Tables 5.1 and 5.2), and the sector's signature.
fn put_record(sector: &mut [u8], slot: usize, system_id: u8, start: u32, sectors: u32) {
    let record = &mut sector[446 + 16 * (slot - 1)..][..16];
    record[4] = system_id;
    record[8..12].copy_from_slice(&start.to_le_bytes());
    record[12..16].copy_from_slice(&sectors.to_le_bytes());
    sector[510] = 0x55;
    sector[511] = 0xAA;
}

/// Write an MBR into `sector`: one record in slot 1, of type `0x83`, from sector `start` for
/// `sectors`.
fn put_mbr(sector: &mut [u8], start: u32, sectors: u32) {
    put_record(sector, 1, 0x83, start, sectors);
}

/// The committed disks the partition locator's fuzz target is seeded with: GPTs at 512 and
/// 4096 bytes a block, MBRs with chains of logical partitions, Apple partition maps, a stale
/// GPT behind an MBR, and an APM beside an MBR. Each is a mebibyte the pinned `sfdisk` or
/// `parted` wrote.
fn partition_seed(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ferrosys/fuzz/seeds/partition_locate")
        .join(name)
}

#[test]
fn a_whole_disk_is_answered_with_its_table_and_a_partition_read_through_its_region() {
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let fs = std::fs::read(&ext).expect("the ext");

    // A disk whose MBR holds one partition, the ext filesystem, a mebibyte in.
    let mut disk = vec![0u8; (1 << 20) + fs.len() + (1 << 20)];
    put_mbr(&mut disk, 2048, (fs.len() / 512) as u32);
    disk[1 << 20..][..fs.len()].copy_from_slice(&fs);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");

    // The table's scheme is the answer, then a line for each partition: its number, its
    // region, and what it holds. The message lists the regions, and the hint names the
    // partition by its number.
    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(out.stdout, b"mbr\n1 1048576 16777216 ext4\n");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "a partition table claims this image, and no filesystem does; mbr at 512 bytes a \
             block: 1 at 1048576 for 16777216 bytes"
        ),
        "{said}"
    );
    assert!(
        said.contains("hint: --partition N reads the partition"),
        "{said}"
    );
    assert!(!said.contains("-t FAMILY"), "{said}");
    let json = String::from_utf8(run(&["detect", "--json", path]).stdout).expect("text");
    assert!(
        json.contains(
            "\"family\":\"partitioned\",\"variant\":\"mbr\",\"offset\":0,\"claims\":[\
             {\"family\":\"partitioned\",\"variant\":\"mbr\"}],\"superblock_copies\":{\
             \"filesystems\":[],\"unread\":[]},\"table\":{\"scheme\":\"mbr\",\
             \"block_size\":512,\"partitions\":[{\"number\":1,\"offset\":1048576,\
             \"length\":16777216,\"type\":\"0x83\",\"name\":null,\"bootable\":false,\
             \"role\":\"primary\",\"family\":\"ext\",\"variant\":\"ext4\",\"claims\":[\
             {\"family\":\"ext\",\"variant\":\"ext4\"}],\"superblock_copies\":{\
             \"filesystems\":[],\"unread\":[]}}],\"anomalies\":[]}}"
        ),
        "{json}"
    );
    let out = run(&["inspect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("1 at 1048576 for 16777216 bytes"), "{said}");
    assert!(said.contains("--partition N"), "{said}");

    // The partition's number names the region its table gives, as its offset and length do.
    for region in [
        &["--partition", "1"][..],
        &["--offset", "1048576", "--length", "16777216"][..],
    ] {
        assert_eq!(ok(&[&["detect"][..], region, &[path]].concat()), b"ext4\n");
        ok(&[&["inspect"][..], region, &[path]].concat());
    }
    // A filesystem's own answer carries no table.
    let json =
        String::from_utf8(ok(&["detect", "--json", "--partition", "1", path])).expect("text");
    assert!(
        json.contains("\"variant\":\"ext4\",\"offset\":1048576,")
            && json.contains("\"table\":null"),
        "{json}"
    );

    // An MBR written over the boot block of an ext filesystem made on the whole disk: the
    // filesystem and the table each claim it, and the hint names both ways to say which.
    let mut both = fs.clone();
    put_mbr(&mut both, 2048, 2048);
    let image = at(&dir, "both.img");
    std::fs::write(&image, &both).expect("write");
    let path = image.to_str().expect("a text path");
    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(out.stdout, b"ambiguous\n");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("ext4 and mbr each claim this image"),
        "{said}"
    );
    assert!(
        said.contains("-t FAMILY") && said.contains("--partition N"),
        "{said}"
    );
    let json = String::from_utf8(run(&["detect", "--json", path]).stdout).expect("text");
    assert!(
        json.contains(
            "\"claims\":[{\"family\":\"ext\",\"variant\":\"ext4\"},\
             {\"family\":\"partitioned\",\"variant\":\"mbr\"}],\"superblock_copies\":{\
             \"filesystems\":[],\"unread\":[]},\"table\":null"
        ),
        "{json}"
    );
    assert_eq!(ok(&["detect", "-t", "ext", path]), b"ext4\n");
    // The table's partition is read where a filesystem claims the whole image as well: here,
    // a mebibyte inside the ext filesystem, which holds none of its own.
    let out = run(&["detect", "--partition", "1", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(out.stdout, b"unrecognized\n");
}

/// A 44 MiB disk: an ext filesystem in primary partition 1, an extended partition in slot 2,
/// and in its chain logical partition 5, eight mebibytes of zeros, and logical partition 6,
/// a second ext filesystem. Each EBR is 2048 sectors before its logical partition, a logical
/// record counts from its own EBR, and a link counts from the extended partition's start, as
/// the pinned `sfdisk` writes a chain.
fn disk_with_logical_partitions(fs: &[u8]) -> Vec<u8> {
    let sectors = (fs.len() / 512) as u32;
    let extended = 2048 + sectors;
    let second_ebr = extended + 2048 + 16384;
    let end = second_ebr + 2048 + sectors;
    let mut disk = vec![0u8; (end as usize + 2048) * 512];
    put_record(&mut disk, 1, 0x83, 2048, sectors);
    put_record(&mut disk, 2, 0x05, extended, end - extended);
    let ebr = extended as usize * 512;
    put_record(&mut disk[ebr..], 1, 0x83, 2048, 16384);
    put_record(
        &mut disk[ebr..],
        2,
        0x05,
        second_ebr - extended,
        end - second_ebr,
    );
    let ebr = second_ebr as usize * 512;
    put_record(&mut disk[ebr..], 1, 0x83, 2048, sectors);
    disk[2048 * 512..][..fs.len()].copy_from_slice(fs);
    disk[(second_ebr as usize + 2048) * 512..][..fs.len()].copy_from_slice(fs);
    disk
}

/// A 34 MiB disk whose MBR counts in 4096-byte blocks, as macOS's tools write one on a device of
/// that block: an ext filesystem in primary partition 1 at block 256, and an extended partition
/// in slot 2 whose one EBR opens its first block and records logical partition 5, a second ext
/// filesystem, 256 blocks on.
fn disk_counted_in_4096(fs: &[u8]) -> Vec<u8> {
    let blocks = (fs.len() / 4096) as u32;
    let extended = 256 + blocks;
    let end = extended + 256 + blocks;
    let mut disk = vec![0u8; end as usize * 4096];
    put_record(&mut disk, 1, 0x83, 256, blocks);
    put_record(&mut disk, 2, 0x05, extended, end - extended);
    put_record(&mut disk[extended as usize * 4096..], 1, 0x83, 256, blocks);
    disk[256 * 4096..][..fs.len()].copy_from_slice(fs);
    disk[(extended as usize + 256) * 4096..][..fs.len()].copy_from_slice(fs);
    disk
}

#[test]
fn a_hint_for_a_table_found_in_the_block_named_names_the_block() {
    // An MBR counted in 512-byte sectors, which either spelling finds: the hint repeats the
    // block that was given, since the table read without it may be another.
    let dir = scratch();
    let mut disk = vec![0u8; 4 << 20];
    put_record(&mut disk, 1, 0x83, 2048, 2048);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");
    let hint = |given: &[&str]| {
        let out = run(&[&["detect"], given, &[path]].concat());
        assert_eq!(code(&out), OPERATIONAL);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(hint(&[]).contains("hint: --partition N reads the partition"));
    let named = hint(&["--block-size", "512"]);
    assert!(
        named.contains("hint: --partition N with --block-size 512 reads the partition"),
        "{named}"
    );
}

#[test]
fn every_verb_reads_an_mbr_in_the_block_named() {
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let fs = std::fs::read(&ext).expect("the ext");
    let disk = disk_counted_in_4096(&fs);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");

    let out = run(&["detect", "--block-size", "4096", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "mbr\n\
         1 1048576 16777216 ext4\n\
         2 17825792 17825792 mbr\n\
         5 18874368 16777216 ext4\n"
    );
    // The table is one only the block named finds, so the hint names it with the partition.
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("hint: --partition N with --block-size 4096 reads the partition"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8(run(&["detect", "--json", "--block-size", "4096", path]).stdout)
        .expect("text");
    assert!(json.contains("\"block_size\":4096"), "{json}");

    // Every verb that opens the whole disk lists that table, and its hint names the block.
    for verb in [
        &["inspect"][..],
        &["extract", "--list"][..],
        &["extract", "--no-replay", "--list"][..],
        &["identity", "--label", "disk"][..],
    ] {
        let out = run(&[verb, &["--block-size", "4096", path][..]].concat());
        assert_eq!(code(&out), OPERATIONAL, "{verb:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("mbr at 4096 bytes a block: 1 at 1048576 for 16777216 bytes"),
            "{verb:?}: {said}"
        );
        assert!(
            said.contains("hint: --partition N with --block-size 4096 reads the partition"),
            "{verb:?}: {said}"
        );
    }
    assert_eq!(std::fs::read(&image).expect("the disk"), disk);

    // Each verb reads partition 5 where the block puts it.
    assert_eq!(
        ok(&["detect", "--block-size", "4096", "--partition", "5", path]),
        b"ext4\n"
    );
    let json = String::from_utf8(ok(&[
        "inspect",
        "--json",
        "--partition",
        "5",
        "--block-size",
        "4096",
        path,
    ]))
    .expect("text");
    assert!(json.contains("\"offset\":18874368"), "{json}");
    ok(&[
        "extract",
        "--list",
        "--block-size",
        "4096",
        "--partition",
        "1",
        path,
    ]);
    ok(&[
        "identity",
        "--block-size",
        "4096",
        "--partition",
        "5",
        "--uuid",
        "5a5a5a5a5a5a4a5a8a5a5a5a5a5a5a5a",
        path,
    ]);
    let rewritten = std::fs::read(&image).expect("the disk");
    let five = 18874368..18874368 + fs.len();
    assert_ne!(rewritten[five.clone()], disk[five.clone()]);
    assert_eq!(rewritten[..five.start], disk[..five.start]);
    assert_eq!(rewritten[five.end..], disk[five.end..]);

    // A manifest records the option as given.
    let manifest = at(&dir, "five.manifest");
    let manifest_path = manifest.to_str().expect("a text path");
    ok(&[
        "extract",
        "--block-size",
        "4096",
        "--partition",
        "5",
        path,
        "--manifest",
        manifest_path,
    ]);
    let recorded = std::fs::read_to_string(&manifest).expect("the manifest");
    assert_eq!(
        recorded.lines().nth(1),
        Some("{\"arguments\":[\"--block-size\",\"4096\",\"--partition\",\"5\"]}")
    );

    // Unnamed, the records count in 512-byte sectors, and partition 1 is somewhere else.
    let out = run(&["detect", "--partition", "1", path]);
    assert_ne!(out.stdout, b"ext4\n");
    // A block no table counts in is refused, naming the ones that are.
    let out = run(&["detect", "--block-size", "1000", path]);
    assert_eq!(code(&out), USAGE);
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--block-size: 1000: expected one of 512, 1024, 2048, 4096"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_partition_holding_a_disk_is_listed_in_the_block_named() {
    // Partition 1 of an MBR counted in 4096-byte blocks is a disk whose GPT counts in 512-byte
    // ones. The word for it is what `detect --partition 1` answers, which with a block named is a
    // table found in that block or none.
    let dir = scratch();
    let inner = std::fs::read(partition_seed("gpt-3.img")).expect("the seed");
    let mut disk = vec![0u8; 64 * 4096];
    put_mbr(&mut disk, 64, (inner.len() / 4096) as u32);
    disk.extend_from_slice(&inner);
    let image = at(&dir, "nested.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");
    for block in ["512", "4096"] {
        let listed = run(&["detect", "--block-size", block, path]).stdout;
        let listed = String::from_utf8(listed).expect("text");
        let line = listed.lines().nth(1).expect("partition 1");
        let word = line.split(' ').nth(3).expect("a word");
        assert_eq!(word, "unrecognized", "{block}: {line}");
        let alone = run(&["detect", "--block-size", block, "--partition", "1", path]).stdout;
        assert_eq!(
            String::from_utf8(alone).expect("text").lines().next(),
            Some(word),
            "{block}: {line}"
        );
    }
    // Read alone with no block named, the partition's table is found.
    let out = run(&["detect", "--offset", "262144", path]);
    assert_eq!(out.stdout.split(|&b| b == b'\n').next(), Some(&b"gpt"[..]));
}

#[test]
fn a_table_met_in_a_named_region_is_hinted_at_by_its_partitions_bytes() {
    // The same ext filesystem twice: in partition 1 of the disk, and in partition 1 of a second
    // disk, which is the disk's partition 2.
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let fs = std::fs::read(&ext).expect("the ext");
    let sectors = (fs.len() / 512) as u32;
    let inner = (2048 + sectors) as usize * 512;
    let mut disk = vec![0u8; inner + (1 << 20) + fs.len()];
    let inner_sectors = 2048 + sectors;
    put_record(&mut disk, 1, 0x83, 2048, sectors);
    put_record(&mut disk, 2, 0x83, inner_sectors, inner_sectors);
    put_mbr(&mut disk[inner..], 2048, sectors);
    disk[1 << 20..][..fs.len()].copy_from_slice(&fs);
    disk[inner + (1 << 20)..][..fs.len()].copy_from_slice(&fs);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");

    let offset = inner.to_string();
    let length = (inner_sectors as usize * 512).to_string();
    for region in [
        &["--offset", &offset][..],
        &["--offset", &offset, "--length", &length][..],
        &["--length", &length][..],
        &["--partition", "2"][..],
    ] {
        for verb in [
            &["detect"][..],
            &["inspect"][..],
            &["extract", "--list"][..],
            &["identity", "--label", "x"][..],
        ] {
            let out = run(&[verb, region, &[path][..]].concat());
            assert_eq!(code(&out), OPERATIONAL, "{verb:?} {region:?}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(
                said.contains("hint: --offset and --length read one partition"),
                "{verb:?} {region:?}: {said}"
            );
            assert!(
                !said.contains("--partition N"),
                "{verb:?} {region:?}: {said}"
            );
        }
    }
    // What the hint names is the inner disk's filesystem, and the outer one's bytes are left.
    ok(&[
        "identity",
        "--offset",
        &(inner + (1 << 20)).to_string(),
        "--length",
        &fs.len().to_string(),
        "--label",
        "inner",
        path,
    ]);
    let rewritten = std::fs::read(&image).expect("the disk");
    assert_eq!(rewritten[..inner + (1 << 20)], disk[..inner + (1 << 20)]);
    assert_ne!(rewritten, disk);
}

#[test]
fn a_hybrid_image_is_listed_with_its_filesystem_from_sector_0() {
    // The table a hybrid ISO 9660 image carries: the volume from sector 0, then an appended EFI
    // system partition, here a FAT.
    let dir = scratch();
    let esp = at(&dir, "esp.img");
    let esp_path = esp.to_str().expect("a text path");
    ok(&[
        "format",
        "-t",
        "fat12",
        "--size",
        "2M",
        "--volume-id",
        "12345678",
        "--time",
        TIME,
        esp_path,
    ]);
    let fat = std::fs::read(&esp).expect("the FAT");
    let mut disk = vec![0u8; 724 * 512];
    put_record(&mut disk, 1, 0x83, 0, 724);
    put_record(&mut disk, 2, 0xEF, 724, (fat.len() / 512) as u32);
    disk.extend_from_slice(&fat);
    let image = at(&dir, "hybrid.iso");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");
    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "mbr\n1 0 370688 mbr\n2 370688 2097152 fat12\n"
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "mbr table: over table (conformance) at byte 446: record 1 begins at sector 0"
        ),
        "{said}"
    );
    assert_eq!(ok(&["detect", "--partition", "2", path]), b"fat12\n");
}

#[test]
fn every_verb_reads_a_partition_by_the_number_its_table_gives_it() {
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let fs = std::fs::read(&ext).expect("the ext");
    let disk = disk_with_logical_partitions(&fs);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");

    // Primary 1, the extended record 2, whose region holds the chain's first EBR and so reads
    // as an MBR, and logical 5 and 6 in chain order. Slots 3 and 4 are empty and unnumbered.
    let listed = "mbr\n\
                  1 1048576 16777216 ext4\n\
                  2 17825792 27262976 mbr\n\
                  5 18874368 8388608 unrecognized\n\
                  6 28311552 16777216 ext4\n";
    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(String::from_utf8_lossy(&out.stdout), listed);
    // Each line's word is what `detect --partition N` answers.
    for line in listed.lines().skip(1) {
        let fields: Vec<&str> = line.split(' ').collect();
        let out = run(&["detect", "--partition", fields[0], path]);
        let answered = String::from_utf8_lossy(&out.stdout);
        assert_eq!(answered.lines().next(), Some(fields[3]), "{line}");
    }

    // A number the table does not give is refused with the ones it does.
    let out = run(&["inspect", "--partition", "3", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "--partition 3: the table lists no partition 3; mbr at 512 bytes a block: 1 at \
             1048576 for 16777216 bytes, 2 at 17825792 for 27262976 bytes, 5 at 18874368 for \
             8388608 bytes, 6 at 28311552 for 16777216 bytes"
        ),
        "{said}"
    );
    // The extended partition holds a table whose numbers are not the disk's, so the hint
    // names its regions by their bytes.
    let out = run(&["inspect", "--partition", "2", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("hint: --offset and --length read one partition"),
        "{said}"
    );
    assert!(!said.contains("--partition N"), "{said}");
    // A region is named once.
    let out = run(&[
        "extract",
        "--list",
        "--partition",
        "6",
        "--offset",
        "0",
        path,
    ]);
    assert_eq!(code(&out), USAGE);
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("extract: --partition names a region, and so do --offset and --length"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // An image with no table has no partition to name.
    let out = run(&[
        "detect",
        "--partition",
        "1",
        ext.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--partition 1: no partition table: the region holds no GPT, MBR or APM"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A manifest records the option as given and the partition's bytes.
    let manifest = at(&dir, "six.manifest");
    let manifest_path = manifest.to_str().expect("a text path");
    ok(&[
        "extract",
        "--partition",
        "6",
        path,
        "--manifest",
        manifest_path,
    ]);
    let recorded = std::fs::read_to_string(&manifest).expect("the manifest");
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(lines[1], "{\"arguments\":[\"--partition\",\"6\"]}");
    assert_eq!(
        lines[2],
        format!(
            "{{\"image\":{{\"bytes\":{},\"sha256\":\"{}\"}}}}",
            fs.len(),
            sha256_hex(&disk[28311552..][..fs.len()])
        )
    );
    ok(&[
        "extract",
        "--partition",
        "6",
        path,
        "--check-manifest",
        manifest_path,
    ]);

    // The rewrite reaches the partition named and no byte outside it.
    ok(&[
        "identity",
        "--partition",
        "6",
        "--uuid",
        "5a5a5a5a5a5a4a5a8a5a5a5a5a5a5a5a",
        path,
    ]);
    let rewritten = std::fs::read(&image).expect("the disk");
    let six = 28311552..28311552 + fs.len();
    assert_ne!(rewritten[six.clone()], disk[six.clone()]);
    assert_eq!(rewritten[..six.start], disk[..six.start]);
    assert_eq!(rewritten[six.end..], disk[six.end..]);
    let json =
        String::from_utf8(ok(&["inspect", "--json", "--partition", "6", path])).expect("text");
    assert!(
        json.contains("\"identifier\":\"5a5a5a5a-5a5a-4a5a-8a5a-5a5a5a5a5a5a\""),
        "{json}"
    );
    assert!(json.contains("\"offset\":28311552"), "{json}");
}

#[test]
fn a_partition_shorter_than_its_filesystem_reads_as_the_region_its_offset_and_length_name() {
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    assert_eq!(code(&format(&ext, "16M", None)), OK);
    let fs = std::fs::read(&ext).expect("the ext");
    // The record gives the filesystem half its length.
    let mut disk = vec![0u8; (1 << 20) + fs.len()];
    put_mbr(&mut disk, 2048, (fs.len() / 1024) as u32);
    disk[1 << 20..][..fs.len()].copy_from_slice(&fs);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, &disk).expect("write");
    let path = image.to_str().expect("a text path");

    let half = (fs.len() / 2).to_string();
    let bytes = ["--offset", "1048576", "--length", &half];
    for verb in [
        &["inspect"][..],
        &["extract", "--list"][..],
        &["identity", "--label", "short"][..],
    ] {
        let named = run(&[verb, &["--partition", "1", path][..]].concat());
        let given = run(&[verb, &bytes[..], &[path][..]].concat());
        assert_ne!(code(&named), OK, "{verb:?}");
        assert_eq!(code(&named), code(&given), "{verb:?}");
        assert_eq!(named.stdout, given.stdout, "{verb:?}");
        assert_eq!(named.stderr, given.stderr, "{verb:?}");
    }
    // Refused untouched.
    assert_eq!(std::fs::read(&image).expect("the disk"), disk);
}

#[test]
fn detect_lists_every_committed_disk_as_its_json_does_and_names_what_the_table_holds() {
    use ferrosys::partition::locate;

    for name in [
        "apm-several-free.img",
        "gpt-3.img",
        "gpt-7.img",
        "gpt-hybrid.img",
        "gpt-my-lba.img",
        "gpt-stale.img",
        "gpt-residual-entry.img",
        "gpt-backup-only.img",
        "gpt-header-reserved.img",
        "mbr-10.img",
        "mbr-9.img",
        "mbr-chain-loop.img",
        "mbr-residual-link.img",
    ] {
        let seed = partition_seed(name);
        let path = seed.to_str().expect("a text path");
        let table = locate(std::fs::File::open(&seed).expect("the seed")).expect(name);
        let out = run(&["detect", path]);
        assert_eq!(code(&out), OPERATIONAL, "{name}");
        // The scheme, then each partition the table lists, in its order, with the word
        // `detect --partition N` gives.
        let text = String::from_utf8(out.stdout).expect("text");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(table.scheme.as_str()), "{name}");
        for partition in &table.partitions {
            let number = partition.number.to_string();
            let inside = run(&["detect", "--partition", &number, path]).stdout;
            let word = String::from_utf8(inside).expect("text");
            let word = word.lines().next().expect("an answer");
            assert_eq!(
                lines.next(),
                Some(format!("{number} {} {} {word}", partition.offset, partition.len).as_str()),
                "{name}"
            );
        }
        assert_eq!(lines.next(), None, "{name}");
        // What the table holds out of the ordinary is named, each anomaly on a line.
        let said = String::from_utf8_lossy(&out.stderr);
        for anomaly in &table.anomalies {
            let note = format!("{path}: {} table: {anomaly}", table.scheme.as_str());
            assert!(said.contains(&note), "{name}: {said}");
        }
        // The JSON carries the same partitions and anomalies.
        let json = String::from_utf8(run(&["detect", "--json", path]).stdout).expect("text");
        for partition in &table.partitions {
            let region = format!(
                "{{\"number\":{},\"offset\":{},\"length\":{},\"type\":",
                partition.number, partition.offset, partition.len
            );
            assert!(json.contains(&region), "{name}: {json}");
        }
        for anomaly in &table.anomalies {
            let kind = format!("\"kind\":\"{}\"", anomaly.kind.as_str());
            assert!(json.contains(&kind), "{name}: {json}");
            // The regions another reading names are in the message as in the document.
            for partition in &anomaly.partitions {
                let (number, offset, len) = (partition.number, partition.offset, partition.len);
                let shown = format!(" {number} at {offset} for {len} bytes");
                assert!(said.contains(&shown), "{name}: {said}");
                let region =
                    format!("{{\"number\":{number},\"offset\":{offset},\"length\":{len},\"type\":");
                assert!(json.contains(&region), "{name}: {json}");
            }
        }
    }

    // A GPT partition in its table's words: the type and unique GUIDs as text, its attributes,
    // and a name of UTF-16 read as text.
    let json = String::from_utf8(
        run(&[
            "detect",
            "--json",
            partition_seed("gpt-7.img").to_str().expect("a text path"),
        ])
        .stdout,
    )
    .expect("text");
    assert!(
        json.contains(
            "{\"number\":1,\"offset\":24576,\"length\":131072,\
             \"type\":\"0FC63DAF-8483-4772-8E79-3D69D8477DE4\",\"name\":\"café\",\
             \"guid\":\"5054A106-0000-4000-8000-000000000001\",\"attributes\":10376293541461622789,"
        ),
        "{json}"
    );
    assert!(json.contains("\"name\":\"Ωμέγα\""), "{json}");
    assert!(!json.contains("name_hex"), "{json}");
    // A stale GPT is the MBR's anomaly, naming the GPT's partitions.
    let json = String::from_utf8(
        run(&[
            "detect",
            "--json",
            partition_seed("gpt-stale.img")
                .to_str()
                .expect("a text path"),
        ])
        .stdout,
    )
    .expect("text");
    assert!(
        json.contains(
            "\"anomalies\":[{\"kind\":\"stale gpt\",\"severity\":\"conformance\",\"offset\":512,"
        ),
        "{json}"
    );
    assert!(
        json.contains(
            "\"partitions\":[{\"number\":1,\"offset\":51200,\"length\":131072,\
             \"type\":\"0FC63DAF-8483-4772-8E79-3D69D8477DE4\","
        ),
        "{json}"
    );
    // An entry whose type alone was zeroed is listed as an anomaly, with the GUID it keeps.
    let json = String::from_utf8(
        run(&[
            "detect",
            "--json",
            partition_seed("gpt-residual-entry.img")
                .to_str()
                .expect("a text path"),
        ])
        .stdout,
    )
    .expect("text");
    assert!(
        json.contains(
            "\"partitions\":[{\"number\":2,\"offset\":313344,\"length\":131072,\
             \"type\":\"00000000-0000-0000-0000-000000000000\",\"name\":"
        ),
        "{json}"
    );
    // An APM entry's type and name are its bytes as text.
    let json = String::from_utf8(
        run(&[
            "detect",
            "--json",
            partition_seed("apm-several-free.img")
                .to_str()
                .expect("a text path"),
        ])
        .stdout,
    )
    .expect("text");
    assert!(
        json.contains("{\"number\":2,\"offset\":262144,\"length\":131072,\"type\":\"Apple_HFS\",\"name\":\"alpha\",\"status\":127,"),
        "{json}"
    );

    // Two tables: no partition's number says which, so --partition is refused with both and
    // the hint names their regions' bytes.
    let path = partition_seed("apm-beside-mbr.img");
    let path = path.to_str().expect("a text path");
    let out = run(&["detect", path]);
    assert_eq!(out.stdout, b"ambiguous\n");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("hint: --offset and --length"), "{said}");
    let out = run(&["detect", "--partition", "1", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--partition 1: mbr and apm each claim this disk; mbr at 512 bytes a block"),
        "{said}"
    );
    assert!(said.contains("hint: --offset and --length"), "{said}");
}

#[test]
fn a_gpt_name_whose_units_are_not_utf16_is_carried_as_its_bytes_beside_the_text() {
    if !available("python3") {
        return;
    }
    // The first unit of entry 1's name, in both arrays, made an unpaired high surrogate, and
    // every CRC over it sealed again by Python's `zlib`.
    let reseal = r#"
import struct, sys, zlib
disk = bytearray(open(sys.argv[1], "rb").read())
for lba in (1, len(disk) // 512 - 1):
    at = lba * 512
    size, = struct.unpack_from("<I", disk, at + 12)
    first, count, each = struct.unpack_from("<QII", disk, at + 72)
    entries = first * 512
    struct.pack_into("<H", disk, entries + 56, 0xD800)
    struct.pack_into("<I", disk, at + 88, zlib.crc32(bytes(disk[entries:entries + count * each])))
    struct.pack_into("<I", disk, at + 16, 0)
    struct.pack_into("<I", disk, at + 16, zlib.crc32(bytes(disk[at:at + size])))
open(sys.argv[2], "wb").write(disk)
"#;
    let dir = scratch();
    let image = at(&dir, "surrogate.img");
    let seed = partition_seed("gpt-3.img");
    let status = tool("python3")
        .args(["-c", reseal])
        .arg(&seed)
        .arg(&image)
        .status()
        .expect("python3 runs");
    assert!(status.success());
    let path = image.to_str().expect("a text path");
    let out = run(&["detect", "--json", path]);
    let json = String::from_utf8(out.stdout).expect("text");
    let mut hex = String::from("00d8");
    for unit in "bcdefghijklmnopqrstuvwxyz0123456789".bytes() {
        hex.push_str(&format!("{unit:02x}00"));
    }
    assert!(
        json.contains(&format!(
            "\"name\":\"\u{FFFD}bcdefghijklmnopqrstuvwxyz0123456789\",\"name_hex\":\"{hex}\","
        )),
        "{json}"
    );
    // Sealed again, the table reads with nothing out of the ordinary.
    assert!(json.contains("\"anomalies\":[]"), "{json}");
}

#[test]
fn a_filesystem_its_family_refuses_is_bad_and_one_this_build_does_not_follow_is_no_verdict() {
    // Two ext images every open refuses, each still recognized by its superblock's header.
    // One inode more than its groups hold is a filesystem whose bytes are wrong: every verb
    // that reads it says the filesystem is bad, as `identity` does. An incompatible feature
    // bit no reader here follows is a filesystem this build cannot read, which is no verdict
    // on it.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let path = image.to_str().expect("a text path");
    // Without metadata checksums, so each change below is the one thing wrong with it.
    ok(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "-O",
        "^metadata_csum,^metadata_csum_seed",
        path,
    ]);
    let pristine = std::fs::read(&image).expect("read");
    let field = |bytes: &mut Vec<u8>, at: usize, change: &dyn Fn(u32) -> u32| {
        let word = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
        bytes[at..at + 4].copy_from_slice(&change(word).to_le_bytes());
    };
    // `s_inodes_count`, then `s_feature_incompat` with a bit no revision defines. An
    // extraction not told to be strict reads past the second, so it is the one verb with
    // another answer there. A scan reads past it too and reports it, and has no verdict on a
    // filesystem it is not certain how to read.
    let every: [&[&str]; 3] = [
        &["inspect", path],
        &["extract", "--strict", path, "--list"],
        &["identity", "--label", "x", path],
    ];
    let lenient: [&[&str]; 1] = [&["extract", path, "--list"]];
    for (offset, change, verdict, verbs) in [
        (
            1024usize,
            (&|n: u32| n + 1) as &dyn Fn(u32) -> u32,
            IMAGE_BAD,
            [&lenient[..], &every].concat(),
        ),
        (
            1024 + 0x60,
            &|n: u32| n | 0x8000_0000,
            OPERATIONAL,
            every.to_vec(),
        ),
    ] {
        let mut bytes = pristine.clone();
        field(&mut bytes, offset, change);
        std::fs::write(&image, &bytes).expect("write");
        assert_eq!(ok(&["detect", path]), b"ext4\n", "{offset:#x}");
        for verb in verbs {
            let out = run(verb);
            assert_eq!(
                code(&out),
                verdict,
                "{offset:#x} {verb:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn a_tree_a_strict_read_refuses_past_its_open_is_read_leniently_from_the_start() {
    // The root directory's entry for `EFI` given a byte above ASCII, with no long name beside
    // it: a FAT volume records no code page, so a strict read refuses the name where it meets
    // it, which is after the volume has opened. Every mode meets it before writing anything,
    // and reads leniently from the start, so a tar on the standard output holds one reading
    // of the volume. A code page named reads it strictly.
    let dir = scratch();
    let image = at(&dir, "esp.img");
    let tree = esp_tree(&dir);
    assert_eq!(code(&format_esp(&image, &tree)), OK);
    let mut bytes = std::fs::read(&image).expect("read");
    let entry = bytes
        .windows(12)
        .position(|w| w == b"EFI        \x10")
        .expect("the entry for EFI");
    bytes[entry] = 0x90;
    std::fs::write(&image, &bytes).expect("write");
    let path = image.to_str().expect("a text path");

    let out = run(&["extract", "--strict", path, "--list"]);
    assert_eq!(code(&out), IMAGE_BAD);
    assert!(
        out.stdout.is_empty(),
        "nothing is listed before the refusal"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("above ASCII"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let leniently = |out: &Output| {
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("leniently"), "{said}");
        assert!(said.contains("above ASCII"), "{said}");
    };
    // A file the lookup reaches past the entry, and the whole tree three ways.
    let out = run(&["extract", path, "--cat", "/readme.txt"]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello\n");
    leniently(&out);
    let out = run(&["extract", path, "--stat", "/readme.txt"]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    leniently(&out);
    let out = run(&["extract", path, "--list"]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    leniently(&out);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("FI/BOOT/BOOTX64.EFI"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = run(&["extract", path, "--to-tar", "-"]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    leniently(&out);
    let mut names: Vec<Vec<u8>> = tar::Archive::new(out.stdout.as_slice())
        .entries()
        .expect("entries")
        .map(|e| e.expect("an entry").path_bytes().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            &b"./"[..],
            b"./readme.txt",
            b"./\x90FI/",
            b"./\x90FI/BOOT/",
            b"./\x90FI/BOOT/BOOTX64.EFI",
        ]
    );

    // Named, the page interprets the byte, and the strict read reads it.
    let listed = String::from_utf8(ok(&[
        "extract",
        "--strict",
        "--charset",
        "cp437",
        path,
        "--list",
    ]))
    .expect("text");
    assert!(listed.contains("/\u{c9}FI/BOOT/BOOTX64.EFI"), "{listed}");
    assert_eq!(
        code(&run(&["extract", "--charset", "cp1252", path, "--list"])),
        USAGE
    );
}

#[test]
fn a_code_page_is_refused_for_a_family_whose_names_are_text() {
    let dir = scratch();
    let image = at(&dir, "ext.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let path = image.to_str().expect("a text path");
    for verb in [
        &["inspect", "--charset", "cp437", path][..],
        &["extract", "--charset", "cp437", path, "--list"],
    ] {
        let out = run(verb);
        assert_eq!(code(&out), OPERATIONAL, "{verb:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--charset"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `image`, an exFAT volume, with no zone beside any time of any file.
fn without_zones(image: &Path) {
    let mut bytes = std::fs::read(image).expect("read the image");
    let mut changed = 0;
    for at in (0..bytes.len() - 32).step_by(32) {
        if bytes[at] != 0x85 || bytes[at + 32] != 0xc0 {
            continue;
        }
        let set = at..at + 32 * (1 + usize::from(bytes[at + 1]));
        bytes[at + 22..at + 25].fill(0);
        let sum = ferrosys::exfat::ondisk::entry_set_checksum(&bytes[set]);
        bytes[at + 2..at + 4].copy_from_slice(&sum.to_le_bytes());
        changed += 1;
    }
    assert!(changed > 0, "the volume holds a file");
    std::fs::write(image, bytes).expect("write the image");
}

/// 2024-07-15 12:00:00, and 2024-10-27 02:30:00, the hour the clocks of Paris went back over,
/// each as though it were UTC.
const SHOWN: [u64; 2] = [1_721_044_800, 1_729_996_200];

/// A volume of each family whose times have no zone, holding `summer` and `twice`, written when
/// a clock showed the two times of [`SHOWN`].
fn zoneless(dir: &tempfile::TempDir) -> [(&'static str, PathBuf); 2] {
    let mut archive = tar::Builder::new(Vec::new());
    for (name, shown) in ["summer", "twice"].into_iter().zip(SHOWN) {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(shown);
        h.set_size(4);
        h.set_cksum();
        let body = &b"body"[..];
        archive.append_data(&mut h, name, body).expect("append");
    }
    let tar = at(dir, "zoneless.tar");
    std::fs::write(&tar, archive.into_inner().expect("finish")).expect("write");
    let accepted = ["--accept-loss", "change-time,time-precision"];
    [
        ("fat16", ["--size", "16M", "--volume-id", SERIAL]),
        ("exfat", ["--size", "8M", "--volume-serial", EXFAT_SERIAL]),
    ]
    .map(|(family, options)| {
        let image = at(dir, &format!("zoneless-{family}.img"));
        let mut options = [&options[..], &accepted].concat();
        if family == "fat16" {
            options.extend(["--time", TIME]);
        }
        let out = format_with(family, &options, &tar, &[], &image);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        if family == "exfat" {
            without_zones(&image);
        }
        (family, image)
    })
}

#[test]
fn every_form_of_extract_reads_the_times_by_the_clock_and_names_one_in_doubt() {
    let dir = scratch();
    let clock = [
        "--clock-zone",
        "CET-1CEST,M3.5.0,M10.5.0/3",
        "--clock-error",
        "90",
    ];
    // Two hours of summer time and the ninety seconds, off each.
    let utc = SHOWN.map(|shown| (shown - 7200 - 90).to_string());
    let shown = SHOWN.map(|shown| shown.to_string());
    let tar = at(&dir, "out.tar");
    let manifest = at(&dir, "manifest");
    let (t, m) = (
        tar.to_str().expect("text"),
        manifest.to_str().expect("text"),
    );
    for (family, image) in zoneless(&dir) {
        let i = image.to_str().expect("a text path");
        let times = match family {
            "exfat" => "access-time, modification-time, birth-time",
            _ => "modification-time, birth-time",
        };
        let words: Vec<_> = times
            .split(", ")
            .map(|time| format!("\"{time}\":\"ambiguous\""))
            .collect();
        let object = format!("\"doubtful_times\":{{{}}}", words.join(","));
        let named = format!(
            "ferrosys: /twice: {times} in doubt: the clock was put back and showed it twice, and \
             it is read as the first\n"
        );
        // A time in doubt is read, so the run is a whole one, and a strict one is as well.
        let read = |argv: &[&str]| {
            let out = run(&[&["extract", i, "--strict"], &clock[..], argv].concat());
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            assert_eq!(code(&out), OK, "{family}: {argv:?}: {said}");
            // `--stat` has it in the report it writes, and every other form names the entry.
            let names = usize::from(argv[0] != "--stat");
            assert_eq!(said.matches(&named).count(), names, "{argv:?}: {said}");
            assert_eq!(said.matches("in doubt").count(), names, "{argv:?}: {said}");
            String::from_utf8(out.stdout).expect("text")
        };
        // What the same read says with neither option, which has nothing of a clock in it.
        let plain = |argv: &[&str]| {
            let out = run(&[&["extract", i, "--strict"], argv].concat());
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            assert_eq!(code(&out), OK, "{family}: {argv:?}: {said}");
            assert!(!said.contains("doubt"), "{family}: {argv:?}: {said}");
            let said = String::from_utf8(out.stdout).expect("text");
            assert!(!said.contains("oubtful"), "{family}: {argv:?}: {said}");
            said
        };

        let listed = read(&["--list"]);
        assert!(listed.contains("2024-07-15T09:58:30Z /summer"), "{listed}");
        assert!(listed.contains("2024-10-27T00:28:30Z /twice"), "{listed}");
        let listed = plain(&["--list"]);
        assert!(listed.contains("2024-07-15T12:00:00Z /summer"), "{listed}");
        assert!(listed.contains("2024-10-27T02:30:00Z /twice"), "{listed}");

        for argv in [&["--list", "--json"][..], &["--manifest", "-"]] {
            for (said, times) in [(read(argv), &utc), (plain(argv), &shown)] {
                for time in times {
                    let field = format!("\"mtime\":{time},");
                    assert!(said.contains(&field), "{family}: {field}: {said}");
                }
            }
            assert_eq!(read(argv).matches(&object).count(), 1, "{family}");
        }
        let one = read(&["--stat", "/twice", "--json"]);
        assert!(one.contains(&object), "{one}");
        let one = read(&["--stat", "/twice"]);
        let row = "Doubtful:               modification-time: ambiguous\n";
        assert!(one.contains(row), "{one}");
        plain(&["--stat", "/twice"]);

        let body = |said: String| {
            let mut fields = said.lines().map(|line| line.split('|').nth(8));
            [fields.next(), fields.next()].map(|f| f.flatten().expect("a time").to_string())
        };
        assert_eq!(body(read(&["--list", "--bodyfile"])), utc);
        assert_eq!(body(plain(&["--list", "--bodyfile"])), shown);

        let members = || {
            let bytes = std::fs::read(&tar).expect("read the archive");
            let mut archive = tar::Archive::new(&bytes[..]);
            let entries = archive.entries().expect("entries");
            let files = entries.map(|e| e.expect("an entry").header().clone());
            let files = files.filter(|h| h.entry_type().is_file());
            let times = files.map(|h| h.mtime().expect("a time").to_string());
            times.collect::<Vec<_>>()
        };
        read(&["--to-tar", t]);
        assert_eq!(members(), utc);
        plain(&["--to-tar", t]);
        assert_eq!(members(), shown);

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt as _;
            let tree = at(&dir, &format!("{family}.tree"));
            let to = tree.to_str().expect("a text path");
            read(&["--to-dir", to, "--skip-privileged"]);
            for (name, utc) in ["summer", "twice"].into_iter().zip(&utc) {
                let held = std::fs::metadata(tree.join(name)).expect("a file");
                assert_eq!(held.mtime().to_string(), *utc);
            }
        }

        // A manifest holds the clock it was recorded with, and a read by another differs.
        read(&["--manifest", m, "--force"]);
        read(&["--check-manifest", m]);
        let out = run(&["extract", i, "--check-manifest", m]);
        assert_ne!(code(&out), OK, "{family}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--clock-zone"));

        // No time of the volume is at a change of a clock that has none.
        let out = run(&["extract", i, "--list", "--clock-zone", "+05:30"]);
        assert_eq!(code(&out), OK);
        assert_eq!(String::from_utf8_lossy(&out.stderr), "");
        let said = String::from_utf8(out.stdout).expect("text");
        assert!(said.contains("2024-07-15T06:30:00Z /summer"), "{said}");
    }
}

#[test]
fn a_run_names_a_thousand_entries_with_a_time_in_doubt_and_says_there_are_more() {
    let dir = scratch();
    let mut archive = tar::Builder::new(Vec::new());
    for n in 0..1001 {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(SHOWN[1]);
        h.set_size(0);
        h.set_cksum();
        let name = format!("{n}");
        archive
            .append_data(&mut h, name, std::io::empty())
            .expect("append");
    }
    let tar = at(&dir, "many.tar");
    std::fs::write(&tar, archive.into_inner().expect("finish")).expect("write");
    let image = at(&dir, "many.img");
    let accepted = ["--accept-loss", "change-time,time-precision"];
    let options = ["--size", "8M", "--volume-serial", EXFAT_SERIAL];
    let options = [&options[..], &accepted].concat();
    let out = format_with("exfat", &options, &tar, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    without_zones(&image);
    let i = image.to_str().expect("a text path");
    let clock = ["--clock-zone", "CET-1CEST,M3.5.0,M10.5.0/3"];
    let more = "and more entries with a time in doubt; a manifest names every one\n";
    for form in [&["--list"][..], &["--to-tar", "-"], &["--manifest", "-"]] {
        let out = run(&[&["extract", i], &clock[..], form].concat());
        assert_eq!(code(&out), OK, "{form:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(said.matches("is read as the first").count(), 1000);
        assert_eq!(said.matches(more).count(), 1, "{form:?}: {said}");
        if form[0] == "--manifest" {
            let lines = String::from_utf8_lossy(&out.stdout);
            assert_eq!(lines.matches("\"doubtful_times\"").count(), 1001);
        }
    }
}

#[test]
fn an_exfat_time_with_a_zone_keeps_it_and_the_clocks_error_is_taken_from_it() {
    // The image a format writes, which records UTC beside each time.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    let image = at(&dir, "exfat.img");
    let (_, options) = &every_family()[2];
    let out = format_with("exfat", options, &archive, &[], &image);
    assert_eq!(code(&out), OK);
    let i = image.to_str().expect("a text path");
    let list = |argv: &[&str]| ok(&[&["extract", i, "--list"], argv].concat());
    let plain = String::from_utf8(list(&[])).expect("text");
    assert!(plain.contains("2023-11-14T22:13:20Z"), "{plain}");
    let zoned = list(&["--clock-zone", "EST5EDT,M3.2.0,M11.1.0"]);
    assert_eq!(String::from_utf8(zoned).expect("text"), plain);
    let late = String::from_utf8(list(&["--clock-error=-20"])).expect("text");
    let right = plain.replace("22:13:20Z", "22:13:40Z");
    assert_eq!(late, right);
}

#[test]
fn a_clock_is_refused_for_a_family_that_records_its_times_in_utc() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let out = format_with(family, &options, &archive, &[], &image);
        assert_eq!(code(&out), OK);
        let i = image.to_str().expect("a text path");
        let taken = matches!(family, "fat32" | "exfat");
        for (option, value) in [("--clock-zone", "+00:00"), ("--clock-error", "0")] {
            let out = run(&["extract", "--list", option, value, i]);
            let said = String::from_utf8_lossy(&out.stderr);
            if taken {
                assert_eq!(code(&out), OK, "{family} {option}: {said}");
            } else {
                assert_eq!(code(&out), OPERATIONAL, "{family} {option}");
                assert!(said.contains(option), "{family}: {said}");
                assert!(said.contains("records each time as an instant"), "{said}");
            }
        }
    }
}

#[test]
fn a_volume_opened_with_a_clock_is_refused_in_the_words_of_one_opened_without() {
    let dir = scratch();
    for (family, image) in zoneless(&dir) {
        let mut bytes = std::fs::read(&image).expect("read the image");
        // The root directory's first cluster, past every cluster the volume has, and the length
        // of a table, which is then past the volume's end.
        let field = if family == "exfat" { 96..100 } else { 22..24 };
        bytes[field].fill(0xf0);
        std::fs::write(&image, bytes).expect("write the image");
        let i = image.to_str().expect("a text path");
        let plain = run(&["extract", "--list", i]);
        let clocked = run(&["extract", "--list", "--clock-zone", "+01:00", i]);
        assert_ne!(code(&plain), OK, "{family}");
        assert_eq!(code(&clocked), code(&plain), "{family}");
        assert_eq!(
            String::from_utf8_lossy(&clocked.stderr),
            String::from_utf8_lossy(&plain.stderr)
        );
    }
}

/// The number `extract --stat` reports for `path` in `image`, as the command line takes it.
fn number_of(image: &str, path: &str) -> String {
    let stat = String::from_utf8(ok(&["extract", "--stat", path, image])).expect("text");
    let field = |name: &str| {
        stat.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(|value| value.trim().to_string())
    };
    let number = field("Inode:").expect("a number");
    match field("Subvolume:") {
        Some(subvolume) => format!("{subvolume}:{number}"),
        None => number,
    }
}

#[test]
fn an_inode_is_read_by_the_number_its_path_reports() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let archive = archive.to_str().expect("a text path");
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let image = image.to_str().expect("a text path");
        let numbered = !matches!(family, "fat32" | "exfat");
        let mut argv = vec!["format", "-t", family];
        argv.extend(&options);
        if numbered {
            argv.extend(["--from-tar", archive]);
        }
        argv.push(image);
        ok(&argv);
        if !numbered {
            for option in ["--cat-inode", "--stat-inode", "--list-inode"] {
                let out = run(&["extract", option, "2", image]);
                assert_eq!(code(&out), OPERATIONAL, "{family}");
                let said = String::from_utf8_lossy(&out.stderr);
                assert!(said.contains(option), "{family}: {said}");
                assert!(said.contains("numbers no file"), "{family}: {said}");
            }
            continue;
        }

        // The file with two names, by its number: its bytes, its metadata but for a path, and
        // both names.
        let file = "/etc/hostname";
        let number = number_of(image, file);
        let strict = |option: &str| ok(&["extract", "--strict", option, &number, image]);
        assert_eq!(
            strict("--cat-inode"),
            ok(&["extract", "--cat", file, image]),
            "{family}"
        );
        let by_path = String::from_utf8(ok(&["extract", "--stat", file, image])).expect("text");
        let by_number = String::from_utf8(strict("--stat-inode")).expect("text");
        // An ext filesystem keeps a record for an inode in use or not, and says which it is.
        let in_use = "In use:                 yes\n";
        assert_eq!(by_number.contains(in_use), family == "ext4", "{family}");
        assert_eq!(
            by_path.split_once('\n').expect("a path line").1,
            by_number.replace(in_use, ""),
            "{family}"
        );
        let listed = String::from_utf8(strict("--list-inode")).expect("text");
        // In the order the family stores them, which is a hash's on APFS.
        let mut names: Vec<&str> = listed
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .collect();
        names.sort_unstable();
        assert_eq!(names, [file, "/etc/hostname.link"], "{family}");

        // The root has no entry that names it, and is where every path begins.
        let root = String::from_utf8(ok(&[
            "extract",
            "--strict",
            "--list-inode",
            &number_of(image, "/"),
            image,
        ]))
        .expect("text");
        assert_eq!(root.lines().count(), 1, "{family}: {root}");
        assert!(
            root.starts_with('d') && root.ends_with(" /\n"),
            "{family}: {root}"
        );

        // A number with no inode, and one of another shape than the family's.
        let out = run(&["extract", "--stat-inode", "4000000000", image]);
        assert_eq!(code(&out), OPERATIONAL, "{family}");
        assert!(out.stdout.is_empty(), "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("no such inode in the filesystem: 4000000000"),
            "{family}: {said}"
        );
        if family != "btrfs" {
            let out = run(&["extract", "--stat-inode", "5:2", image]);
            assert_eq!(code(&out), OPERATIONAL, "{family}");
            assert!(String::from_utf8_lossy(&out.stderr).contains("SUBVOLUME:N"));
        }
        // A directory has metadata and no bytes.
        let out = run(&["extract", "--cat-inode", &number_of(image, "/etc"), image]);
        assert_eq!(code(&out), OPERATIONAL, "{family}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
    }
}

#[test]
fn a_report_gives_what_an_ext_filesystem_records_of_its_own_use() {
    // A filesystem a kernel mounted once, wrote to, and met a damaged extent tree in.
    let dir = scratch();
    let image = kernel_left(&dir, "ext4-kernel-errors");
    let path = image.to_str().expect("a text path");
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    let row = |label: &str| {
        report
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_else(|| panic!("no {label} in\n{report}"))
            .trim()
            .to_string()
    };
    assert_eq!(row("Mount count:"), "1");
    assert_eq!(row("Last mount time:"), "1970-01-01T00:00:02Z");
    assert_eq!(row("Lifetime writes:"), "53 KiB");
    assert_eq!(row("Errors recorded:"), "1");
    // The function the kernel named is read out of the superblock, and `dumpe2fs` is asked for
    // it below.
    let bytes = std::fs::read(&image).expect("read the image");
    let superblock = ferrosys::ext::ondisk::SuperBlock::read_from(&bytes[1024..2048]);
    let record = superblock.expect("a superblock").first_error;
    let function = std::str::from_utf8(record.function_name()).expect("text");
    assert!(!function.is_empty());
    let error = format!("1970-01-01T00:00:02Z, EFSCORRUPTED, inode 12, from {function}:521");
    assert_eq!(row("First error:"), error);
    assert_eq!(row("Last error:"), error);
    // The guest mounted it from its own initial filesystem and recorded no path.
    assert!(!report.contains("Last mounted on:"), "{report}");
    let json = String::from_utf8(ok(&["inspect", "--quick", "--json", path])).expect("text");
    for field in [
        r#""last_mounted_on":"","last_mounted":2,"mount_count":1,"kib_written":53,"error_count":1"#
            .to_string(),
        format!(
            "\"last_error\":{{\"time\":2,\"function\":\"{function}\",\"line\":521,\
             \"inode\":12,\"block\":0,\"code\":5,\"code_name\":\"EFSCORRUPTED\"}}"
        ),
    ] {
        assert!(json.contains(&field), "no {field} in\n{json}");
    }

    // `dumpe2fs` reads the same of the same bytes.
    if available("dumpe2fs") {
        let out = tool("dumpe2fs")
            .args(["-h", path])
            .output()
            .expect("spawn dumpe2fs");
        let dumped = String::from_utf8(out.stdout).expect("text");
        for (theirs, value) in [
            ("Mount count:", "1"),
            ("Lifetime writes:", "53 kB"),
            ("FS Error count:", "1"),
            ("First error function:", function),
            ("First error line #:", "521"),
            ("First error inode #:", "12"),
            ("First error err:", "EFSCORRUPTED"),
        ] {
            let said = dumped.lines().find_map(|line| line.strip_prefix(theirs));
            assert_eq!(said.map(str::trim), Some(value), "{theirs}");
        }
    }

    // `debugfs` records a path, and a filesystem no driver has met an error in has no row for
    // one, where the document has every field for both.
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let path = image.to_str().expect("a text path");
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    for label in ["Last mount", "Lifetime", "Errors recorded", "error:"] {
        assert!(!report.contains(label), "{label} in\n{report}");
    }
    let json = String::from_utf8(ok(&["inspect", "--quick", "--json", path])).expect("text");
    assert!(json.contains(r#""first_error":{"time":0,"#), "{json}");
    if !available("debugfs") {
        return;
    }
    let out = tool("debugfs")
        .args(["-w", "-R", "ssv last_mounted /srv/data", path])
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");
    let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
    let said = report
        .lines()
        .find_map(|line| line.strip_prefix("Last mounted on:"));
    assert_eq!(said.map(str::trim), Some("/srv/data"), "{report}");
}

#[test]
fn a_report_gives_when_a_volume_and_a_subvolume_were_made_and_changed() {
    let dir = scratch();
    for (family, options) in every_family() {
        let rows: &[&str] = match family {
            "btrfs" => &["created 2023-11-14T22:13:20Z, changed 2023-11-14T22:13:20Z"],
            "apfs" => &[
                ", 2023-11-14T22:13:20Z, transaction 2\n",
                "  Last modified:            2023-11-14T22:13:20Z\n",
            ],
            _ => continue,
        };
        let fields: &[&str] = match family {
            "btrfs" => &[
                r#""created":1700000000,"changed":1700000000,"sent":0,"received":0"#,
                r#""received_uuid":"00000000-0000-0000-0000-000000000000""#,
            ],
            _ => &[
                r#""formatted":1700000000,"modified_by":[],"last_modified":1700000000"#,
                r#""last_unmounted":"#,
            ],
        };
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        ok(&[&["format", "-t", family], &options[..], &[path]].concat());
        let report = String::from_utf8(ok(&["inspect", "--quick", path])).expect("text");
        for row in rows {
            assert!(report.contains(row), "{family}: no {row} in\n{report}");
        }
        let json = String::from_utf8(ok(&["inspect", "--quick", "--json", path])).expect("text");
        for field in fields {
            assert!(json.contains(field), "{family}: no {field} in\n{json}");
        }
    }
}

#[test]
fn an_inode_number_is_one_of_the_subvolume_named_with_it() {
    let dir = scratch();
    let tree = at(&dir, "tree");
    std::fs::create_dir_all(tree.join("data")).expect("the tree");
    std::fs::write(tree.join("top"), b"top\n").expect("a file");
    std::fs::write(tree.join("data/inner"), b"inner\n").expect("a file");
    let image = at(&dir, "btrfs.img");
    let image = image.to_str().expect("a text path");
    ok(&[
        "format",
        "-t",
        "btrfs",
        "--size",
        "128M",
        "--fsid",
        FSID,
        "--time",
        TIME,
        "--subvol",
        "5f2ac1de-0000-4000-8000-0000000000a1:/data",
        "--from-dir",
        tree.to_str().expect("a text path"),
        image,
    ]);
    // Each subvolume's first file has the same number, and the two are different files.
    let (top, inner) = (number_of(image, "/top"), number_of(image, "/data/inner"));
    let bare = |id: &str| id.split_once(':').expect("a subvolume").1.to_string();
    assert_eq!(bare(&top), bare(&inner));
    assert_ne!(top, inner);
    assert_eq!(ok(&["extract", "--cat-inode", &top, image]), b"top\n");
    assert_eq!(ok(&["extract", "--cat-inode", &inner, image]), b"inner\n");
    // A number alone is the top-level subvolume's.
    assert_eq!(
        ok(&["extract", "--cat-inode", &bare(&inner), image]),
        b"top\n"
    );
    let listed = String::from_utf8(ok(&["extract", "--list-inode", &inner, image])).expect("text");
    assert_eq!(listed.lines().count(), 1, "{listed}");
    assert!(listed.trim_end().ends_with(" /data/inner"), "{listed}");
    let json = ok(&["extract", "--list", "--json", image]);
    let json = String::from_utf8(json).expect("text");
    let (subvolume, _) = inner.split_once(':').expect("a subvolume");
    assert!(
        json.contains(&format!(r#""subvolume":{subvolume},"#)),
        "{json}"
    );
}

#[test]
fn an_inode_no_name_leads_to_is_read_by_its_number() {
    // `debugfs` removes one file's only name and leaves its inode in use, which is what a file
    // deleted while a process held it open is after a crash.
    if !available("debugfs") {
        return;
    }
    let dir = scratch();
    let tree = at(&dir, "tree");
    std::fs::create_dir(&tree).expect("the tree");
    std::fs::write(tree.join("gone"), b"still here\n").expect("a file");
    let image = at(&dir, "fs.img");
    let path = image.to_str().expect("a text path");
    let out = run(&[
        "format",
        "--size",
        "16M",
        "--uuid",
        UUID,
        "--hash-seed",
        UUID,
        "--time",
        TIME,
        "--from-dir",
        tree.to_str().expect("a text path"),
        path,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let number = number_of(path, "/gone");
    let out = tool("debugfs")
        .args(["-w", "-R", "unlink /gone"])
        .arg(&image)
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");

    assert_eq!(
        code(&run(&["extract", "--cat", "/gone", path])),
        OPERATIONAL
    );
    assert_eq!(
        ok(&["extract", "--cat-inode", &number, path]),
        b"still here\n"
    );
    let out = run(&["extract", "--list-inode", &number, path]);
    assert_eq!(code(&out), OK);
    assert!(out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(&format!("no name leads to inode {number}")),
        "{said}"
    );
    // The document of one is an entry with no path.
    let json = ok(&["extract", "--stat-inode", &number, "--json", path]);
    let json = String::from_utf8(json).expect("text");
    assert!(
        json.contains(&format!(r#""entry":{{"inode":{number},"type":"file""#)),
        "{json}"
    );
}

/// An ext4 image of 16 MiB at `name` in `dir`, holding `files`.
fn ext_image(dir: &tempfile::TempDir, name: &str, files: &[(&str, &[u8])]) -> String {
    let tree = at(dir, &format!("{name}.tree"));
    std::fs::create_dir(&tree).expect("the tree");
    for (file, bytes) in files {
        std::fs::write(tree.join(file), bytes).expect("a file");
    }
    let image = at(dir, name).to_str().expect("a text path").to_string();
    let tree = tree.to_str().expect("a text path");
    let identity = ["--uuid", UUID, "--hash-seed", UUID, "--time", TIME];
    let mut argv = vec!["format", "--size", "16M", "--from-dir", tree];
    argv.extend(identity);
    argv.push(&image);
    ok(&argv);
    image
}

#[test]
fn an_inode_not_in_use_is_reported_as_free_and_its_bytes_are_never_passed_for_a_files() {
    if !available("debugfs") {
        return;
    }
    let dir = scratch();
    let deleted = vec![b'd'; 9000];
    let path = &ext_image(
        &dir,
        "fs.img",
        &[("deleted", &deleted), ("kept", b"kept\n")],
    );
    let number = number_of(path, "/deleted");
    // `debugfs` removes the file as a kernel does but for its record, which it leaves: the
    // inode and its blocks are free, and the inode holds the time.
    let script = at(&dir, "script");
    std::fs::write(&script, "set_current_time @1700000123\nrm /deleted\n").expect("the script");
    let out = tool("debugfs")
        .args(["-w", "-f"])
        .arg(&script)
        .arg(path)
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");

    let free = format!("inode {number} is not in use");
    // The record says it is free, and what it holds is reported by either read.
    for policy in [&["--strict"][..], &[]] {
        let mut argv = vec!["extract"];
        argv.extend(policy);
        argv.extend(["--stat-inode", &number, path]);
        let table = String::from_utf8(ok(&argv)).expect("text");
        assert!(table.contains("In use:                 no\n"), "{table}");
        assert!(
            table.contains("Deleted:                2023-11-14T22:15:23Z\n"),
            "{table}"
        );
        assert!(table.contains("Size:                   9000\n"), "{table}");
    }
    let json = ok(&["extract", "--stat-inode", &number, "--json", path]);
    let json = String::from_utf8(json).expect("text");
    assert!(
        json.contains(r#""in_use":false,"dtime":1700000123}"#),
        "{json}"
    );

    // Its content is refused under --strict, and otherwise written, named and exit 1.
    let out = run(&["extract", "--strict", "--cat-inode", &number, path]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains(&free));
    let out = run(&["extract", "--cat-inode", &number, path]);
    assert_eq!(code(&out), DEVIATED);
    assert_eq!(out.stdout, deleted);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.lines().last().is_some_and(|l| l.contains("--strict")),
        "{said}"
    );
    assert!(said.contains(&free), "{said}");

    // An image that is lenient for another reason names it all the same.
    let mut bytes = std::fs::read(path).expect("the image");
    // `s_state`, under the superblock's checksum.
    bytes[1024 + 0x3a] ^= 0x04;
    let damaged = at(&dir, "damaged.img");
    std::fs::write(&damaged, &bytes).expect("write");
    let damaged = damaged.to_str().expect("a text path");
    let out = run(&["extract", "--cat-inode", &number, damaged]);
    assert_eq!(code(&out), DEVIATED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains(&free), "{said}");
}

/// Give the descriptor of group 0 of an ext4 with 4 KiB blocks the checksum of what it holds: the
/// low half of a crc32c over the filesystem's UUID, the group's number, and the 64 bytes with the
/// checksum's own as zeros.
fn seal_first_descriptor(bytes: &mut [u8]) {
    let at = 4096;
    bytes[at + 0x1e..at + 0x20].fill(0);
    let mut sum = !0u32;
    for &byte in bytes[1024 + 0x68..][..16]
        .iter()
        .chain(&[0; 4])
        .chain(&bytes[at..at + 64])
    {
        sum ^= u32::from(byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ (0x82f6_3b78 & (sum & 1).wrapping_neg());
        }
    }
    bytes[at + 0x1e..at + 0x20].copy_from_slice(&(sum as u16).to_le_bytes());
}

#[test]
fn an_inode_whose_slot_was_never_written_is_free_and_holds_no_record() {
    // A table a lazy format leaves unwritten holds what the device did, which here is no
    // record at all, and the filesystem is sound.
    let dir = scratch();
    let path = &ext_image(&dir, "fs.img", &[("kept", b"kept\n")]);
    let mut bytes = std::fs::read(path).expect("the image");
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a word"));
    // Group 0's descriptor is the first of block 1: its table's block is at 0x08.
    let slot = word(4096 + 0x08) as usize * 4096 + (900 - 1) * 256;
    bytes[4096 + 0x12] &= !0x04;
    bytes[slot..slot + 256].fill(0xa5);
    seal_first_descriptor(&mut bytes);
    std::fs::write(path, &bytes).expect("write");

    let report = ok(&["extract", "--stat-inode", "900", path]);
    assert_eq!(
        String::from_utf8(report).expect("text"),
        "Inode:                  900\nIn use:                 no\n"
    );
    let json = ok(&["extract", "--strict", "--stat-inode", "900", "--json", path]);
    let json = String::from_utf8(json).expect("text");
    assert!(
        json.contains(r#""entry":{"inode":900,"in_use":false}"#),
        "{json}"
    );
    for policy in [&["--strict"][..], &[]] {
        let mut argv = vec!["extract"];
        argv.extend(policy);
        argv.extend(["--cat-inode", "900", path]);
        let out = run(&argv);
        assert_eq!(code(&out), OPERATIONAL);
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn a_free_inodes_record_is_reported_without_what_no_longer_reads_of_it() {
    // A deleted link whose target is gone from its record, and a deleted file whose attribute
    // block is another's by now. Each record is there all the same.
    if !available("debugfs") {
        return;
    }
    let dir = scratch();
    let path = &ext_image(&dir, "fs.img", &[("link", b"x"), ("file", b"content\n")]);
    let (link, file) = (number_of(path, "/link"), number_of(path, "/file"));
    let script = at(&dir, "script");
    let mut lines = String::new();
    lines += &format!("sif <{link}> mode 0120777\nsif <{link}> size 0\n");
    lines += &format!("sif <{file}> file_acl 2000\n");
    lines += "set_current_time @1700000123\nrm /link\nrm /file\n";
    std::fs::write(&script, lines).expect("the script");
    let out = tool("debugfs")
        .args(["-w", "-f"])
        .arg(&script)
        .arg(path)
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");

    for (number, field, kind) in [(link, "target", "symlink"), (file, "xattrs", "file")] {
        for policy in [&["--strict"][..], &[]] {
            let mut argv = vec!["extract"];
            argv.extend(policy);
            argv.extend(["--stat-inode", &number, path]);
            let table = String::from_utf8(ok(&argv)).expect("text");
            for line in [
                "In use:                 no\n".to_string(),
                "Deleted:                2023-11-14T22:15:23Z\n".to_string(),
                format!("Type:                   {kind}\n"),
                format!("Not read:               {field}: "),
            ] {
                assert!(table.contains(&line), "{line}: {table}");
            }
        }
        let json = ok(&["extract", "--stat-inode", &number, "--json", path]);
        let json = String::from_utf8(json).expect("text");
        let entry = format!(r#""not_read":[{{"field":"{field}","reason":""#);
        assert!(json.contains(&entry), "{json}");
        assert_eq!(json.contains(r#""xattrs":["#), field != "xattrs", "{json}");
    }
}

#[test]
fn an_inode_in_a_bitmap_whose_checksum_does_not_hold_is_neither_in_use_nor_free() {
    let dir = scratch();
    let path = &ext_image(&dir, "fs.img", &[("file", b"content\n")]);
    let number = number_of(path, "/file");
    let mut bytes = std::fs::read(path).expect("the image");
    // Group 0's descriptor is the first of block 1: its inode bitmap's block is at 0x04.
    let block = u32::from_le_bytes(bytes[4100..4104].try_into().expect("a word"));
    bytes[block as usize * 4096 + 1] = 0;
    std::fs::write(path, &bytes).expect("write");
    for by in ["--stat-inode", "--cat-inode"] {
        let out = run(&["extract", "--strict", by, &number, path]);
        assert_eq!(code(&out), IMAGE_BAD, "{by}");
        assert!(out.stdout.is_empty(), "{by}");
        let out = run(&["extract", by, &number, path]);
        assert_eq!(code(&out), DEVIATED, "{by}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("inode bitmap 0 checksum mismatch"), "{said}");
        let given = String::from_utf8(out.stdout).expect("text");
        if by == "--cat-inode" {
            assert_eq!(given, "content\n");
        } else {
            assert!(given.contains("Size:                   8\n"), "{given}");
            assert!(!given.contains("In use:"), "{given}");
        }
    }
}

#[test]
fn a_file_read_by_its_inode_takes_no_more_than_a_read_by_its_path() {
    // An attribute block that does not read is nothing the content rests on, whichever way the
    // file is asked for.
    if !available("debugfs") {
        return;
    }
    let dir = scratch();
    let path = &ext_image(&dir, "fs.img", &[("file", b"content\n")]);
    let number = number_of(path, "/file");
    let out = tool("debugfs")
        .args(["-w", "-R", "sif /file file_acl 2000"])
        .arg(path)
        .output()
        .expect("spawn debugfs");
    assert!(out.status.success(), "debugfs did not run");
    for by in [["--cat", "/file"], ["--cat-inode", &number]] {
        let out = run(&["extract", "--strict", by[0], by[1], path]);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.stdout, b"content\n");
    }
    let out = run(&["extract", "--strict", "--stat-inode", &number, path]);
    assert_eq!(code(&out), IMAGE_BAD);
}

#[test]
fn a_read_without_the_replay_gives_the_blocks_as_the_image_holds_them() {
    // `debugfs` commits a new copy of one file's block to the journal and leaves the block's
    // home alone, which is what a crash between the commit and the write home leaves.
    if !available("debugfs") {
        return;
    }
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let path = image.to_str().expect("a text path");
    let home = ok(&["extract", "--strict", "--cat", "/etc/hostname", path]);
    let debugfs = |request: &[&str]| {
        let mut argv = vec!["-w"];
        argv.extend_from_slice(request);
        let out = tool("debugfs")
            .args(argv)
            .arg(&image)
            .output()
            .expect("spawn debugfs");
        assert!(out.status.success(), "debugfs did not run");
        String::from_utf8(out.stdout).expect("text")
    };
    let block = debugfs(&["-R", "bmap /etc/hostname 0"]).trim().to_string();
    let copy = at(&dir, "copy");
    std::fs::write(&copy, vec![b'j'; 4096]).expect("write the new copy");
    let requests = at(&dir, "requests");
    let copy = copy.to_str().expect("a text path");
    std::fs::write(&requests, format!("jo\njw -b {block} {copy}\njc\n")).expect("write");
    debugfs(&["-f", requests.to_str().expect("a text path")]);

    // Replayed, the file is what the journal holds, and the read is one no strict read refuses.
    let replayed = ok(&["extract", "--strict", "--cat", "/etc/hostname", path]);
    assert_eq!(replayed, vec![b'j'; home.len()]);
    let report = String::from_utf8(ok(&["inspect", path])).expect("text");
    assert!(
        report.contains("replayed 1 transactions, 1 blocks"),
        "{report}"
    );

    // Unreplayed, it is what its home holds, named as a read short of the journal.
    let out = run(&["extract", "--no-replay", "--cat", "/etc/hostname", path]);
    assert_eq!(code(&out), DEVIATED);
    assert_eq!(out.stdout, home);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("its journal is not replayed"), "{said}");
    let strict = ["extract", "--strict", "--no-replay", "--list", path];
    let out = run(&strict);
    assert_eq!(code(&out), IMAGE_BAD);
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ext image refused: the filesystem needs"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The report says so, passes the default line, and fails the one drawn below it.
    let report = String::from_utf8(ok(&["inspect", "--no-replay", path])).expect("text");
    let recovery = report
        .lines()
        .find(|line| line.starts_with("Journal recovery:"))
        .expect("the line");
    assert!(recovery.ends_with("not replayed"), "{recovery}");
    let below = ["inspect", "--no-replay", "--fail-on", "conformance", path];
    assert_eq!(code(&run(&below)), IMAGE_BAD);
    let json = String::from_utf8(ok(&["inspect", "--no-replay", "--json", path])).expect("text");
    assert!(
        json.contains(r#""journal_recovery":{"needed":true,"replayed":false,"#),
        "{json}"
    );

    // A manifest of one read held to the other names the one file the journal rewrites.
    let manifest = at(&dir, "manifest");
    let manifest = manifest.to_str().expect("a text path");
    ok(&["extract", "--manifest", manifest, path]);
    let out = run(&["extract", "--no-replay", "--check-manifest", manifest, path]);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    let entries: Vec<&str> = said.lines().filter(|l| l.contains(r#"{"entry""#)).collect();
    assert_eq!(entries.len(), 2, "{said}");
    assert!(
        entries.iter().all(|line| line.contains("/etc/hostname")),
        "{said}"
    );
}

/// An ext4 of 1 KiB blocks holding `archive`, whole and with its first 3 KiB lost: the first
/// superblock and the start of the descriptor table after it.
fn whole_and_without_its_superblock(dir: &tempfile::TempDir, archive: &Path) -> [PathBuf; 2] {
    let whole = at(dir, "whole.img");
    let path = whole.to_str().expect("a text path");
    let archive = archive.to_str().expect("a text path");
    ok(&[
        "format",
        "--size",
        "32M",
        "--block-size",
        "1024",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--from-tar",
        archive,
        path,
    ]);
    let mut bytes = std::fs::read(&whole).expect("read the image");
    bytes[..3072].fill(0xee);
    let lost = at(dir, "lost.img");
    std::fs::write(&lost, bytes).expect("write");
    [whole, lost]
}

#[test]
fn a_filesystem_without_its_first_superblock_is_read_by_the_copy_named() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let [whole, lost] = whole_and_without_its_superblock(&dir, &archive);
    let (whole, lost) = (
        whole.to_str().expect("a text path"),
        lost.to_str().expect("a text path"),
    );
    let as_it_is = run(&["extract", "--list", lost]);
    assert_eq!(code(&as_it_is), OPERATIONAL, "nothing at the start is ext");

    // What each read writes is what the whole filesystem's does, and each names the copy and
    // exits 1, a strict one too.
    let number = number_of(whole, "/etc/hostname");
    for mode in [
        &["--list"][..],
        &["--list", "--bodyfile"],
        &["--cat", "/etc/hostname"],
        &["--stat", "/etc/hostname"],
        &["--cat-inode", &number],
        &["--stat-inode", &number],
        &["--list-inode", &number],
        &["--to-tar", "-"],
    ] {
        let expected = ok(&[&["extract", "--strict"], mode, &[whole]].concat());
        for policy in [&[][..], &["--strict"], &["-t", "ext"]] {
            let argv = [
                &["extract", "--superblock", EXT_COPY],
                policy,
                mode,
                &[lost],
            ]
            .concat();
            let out = run(&argv);
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(code(&out), DEVIATED, "{argv:?}: {said}");
            assert!(out.stdout == expected, "{argv:?} wrote something else");
            assert!(
                said.contains("read by the superblock copy at byte 8389632, in block group 1"),
                "{argv:?}: {said}"
            );
            assert!(!said.contains("leniently"), "{argv:?}: {said}");
        }
    }

    // A manifest of the whole filesystem held to the read by a copy differs in the image and in
    // how it was read, and in no entry.
    let manifest = at(&dir, "manifest");
    let manifest = manifest.to_str().expect("a text path");
    ok(&["extract", "--manifest", manifest, whole]);
    let check = [
        "extract",
        "--superblock",
        EXT_COPY,
        "--check-manifest",
        manifest,
        lost,
    ];
    let out = run(&check);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), IMAGE_BAD, "{said}");
    assert!(said.contains(r#"+ {"image":"#), "{said}");
    assert!(!said.contains(r#"{"entry""#), "{said}");
    let stat = ["--stat", "/etc/hostname", "--json", lost];
    let stat = run(&[&["extract", "--superblock", EXT_COPY][..], &stat].concat());
    let stat = String::from_utf8(stat.stdout).expect("text");
    let tail = r#""superblock_copy":{"offset":8389632,"group":1},"lenient":false,"deviations":0"#;
    assert!(stat.contains(tail), "{stat}");
}

/// What `detect` says of an ext filesystem that lost its first superblock: the word is the same
/// and the exit status is, and the copies it can be opened by are beside them.
#[test]
fn detect_names_the_superblock_copies_an_ext_filesystem_left() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let [whole, lost] = whole_and_without_its_superblock(&dir, &archive);
    let (w, l) = (
        whole.to_str().expect("a text path"),
        lost.to_str().expect("a text path"),
    );
    let line = format!(
        "ext4 superblock copies at 8389632, 25166848: 33554432 bytes, made 2023-11-14T22:13:20Z, \
         uuid {UUID}, no label"
    );
    let object = format!(
        "\"superblock_copies\":{{\"filesystems\":[{{\"variant\":\"ext4\",\"uuid\":\"{UUID}\",\
         \"volume_name\":\"\",\"created\":1700000000,\"block_size\":1024,\"blocks\":32768,\
         \"copies\":[{{\"offset\":8389632,\"group\":1}},{{\"offset\":25166848,\"group\":3}}]}}],\
         \"unread\":[]}}"
    );
    let text = |out: &Output| String::from_utf8_lossy(&out.stdout).into_owned();
    let said = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
    for argv in [&["detect", l][..], &["detect", "-t", "ext", l]] {
        let out = run(argv);
        assert_eq!(code(&out), OPERATIONAL, "{argv:?}");
        assert_eq!(text(&out), format!("unrecognized\n{line}\n"), "{argv:?}");
        assert!(said(&out).contains("by --superblock and"), "{argv:?}");
    }
    // Each offset it gives is one the readers take.
    for offset in ["8389632", "25166848"] {
        let out = run(&["extract", "--superblock", offset, "--list", l]);
        assert_eq!(code(&out), DEVIATED, "{offset}");
        assert!(!out.stdout.is_empty(), "{offset}");
    }
    let json = text(&run(&["detect", "--json", l]));
    assert!(json.contains(&object), "{json}");
    // Another family asked for alone is not asked about ext's copies.
    let out = run(&["detect", "-t", "fat", l]);
    assert_eq!(text(&out), "unrecognized\n");
    assert!(!said(&out).contains("superblock"), "{}", said(&out));
    let json = text(&run(&["detect", "-t", "fat", "--json", l]));
    assert!(json.contains(r#""superblock_copies":null"#), "{json}");

    // A sound filesystem has copies too. Its answer is its name alone, and the document has them.
    let out = run(&["detect", w]);
    assert_eq!((code(&out), text(&out)), (OK, "ext4\n".to_string()));
    assert_eq!(said(&out), "");
    let json = text(&run(&["detect", "--json", w]));
    assert!(json.contains(&object), "{json}");

    // Under another family's filesystem the answer is that family's, and the standard error has
    // the copies.
    let fat = at(&dir, "fat.img");
    let f = fat.to_str().expect("a text path");
    let size = [
        "--size",
        "16M",
        "--volume-id",
        "1234-5678",
        "--time",
        TIME,
        f,
    ];
    ok(&[&["format", "-t", "fat16"][..], &size].concat());
    let mut bytes = std::fs::read(&lost).expect("read");
    bytes[..1 << 20].copy_from_slice(&std::fs::read(&fat).expect("read")[..1 << 20]);
    let both = at(&dir, "both.img");
    std::fs::write(&both, bytes).expect("write");
    let out = run(&["detect", both.to_str().expect("a text path")]);
    assert_eq!((code(&out), text(&out)), (OK, "fat16\n".to_string()));
    assert!(
        said(&out).contains(&format!("both.img: {line}\n")),
        "{}",
        said(&out)
    );
}

/// In a whole disk each partition's copies are named with its number, at offsets counted from
/// the partition's start, and the lines of the listing are what they are without them.
#[test]
fn detect_names_the_superblock_copies_in_each_partition() {
    let dir = scratch();
    let ext = at(&dir, "ext.img");
    let e = ext.to_str().expect("a text path");
    let known = ["--block-size", "1024", "--uuid", UUID, "--time", TIME, e];
    ok(&[&["format", "--size", "16M"][..], &known].concat());
    let mut fs = std::fs::read(&ext).expect("the ext");
    fs[..3072].fill(0xee);
    let image = at(&dir, "disk.img");
    std::fs::write(&image, disk_with_logical_partitions(&fs)).expect("write");
    let path = image.to_str().expect("a text path");
    let out = run(&["detect", path]);
    assert_eq!(code(&out), OPERATIONAL);
    let listed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(listed.lines().count(), 5, "{listed}");
    let said = String::from_utf8_lossy(&out.stderr);
    for (number, held) in [("1", true), ("2", false), ("5", false), ("6", true)] {
        let named = said.contains(&format!(
            "partition {number}: ext4 superblock copy at 8389632: 16777216 bytes"
        ));
        assert_eq!(named, held, "{number}: {said}");
    }
    assert!(said.contains("with --partition N"), "{said}");
    let named = [
        "--partition",
        "6",
        "--superblock",
        "8389632",
        "--list",
        path,
    ];
    let out = run(&[&["extract"][..], &named].concat());
    assert_eq!(code(&out), DEVIATED);
    let json = run(&["detect", "--json", path]).stdout;
    let json = String::from_utf8(json).expect("text");
    let copy = r#""copies":[{"offset":8389632,"group":1}]"#;
    assert_eq!(json.matches(copy).count(), 2, "{json}");
    assert_eq!(
        json.matches(r#""superblock_copies":{"#).count(),
        5,
        "{json}"
    );
}

/// No other family's filesystem has anything in it that reads as an ext superblock copy.
#[test]
fn no_other_family_holds_an_ext_superblock_copy() {
    let dir = scratch();
    for family in ["fat32", "exfat", "btrfs", "apfs"] {
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        let id: &[&str] = match family {
            "fat32" => &["--volume-id", "1234-5678", "--time", TIME],
            "exfat" => &["--volume-serial", EXFAT_SERIAL],
            "btrfs" => &["--fsid", UUID, "--time", TIME],
            _ => &[
                "--container-uuid",
                UUID,
                "--volume",
                APFS_VOLUME,
                "--time",
                TIME,
            ],
        };
        let sized = ["format", "-t", family, "--size", "512M"];
        ok(&[&sized[..], id, &[path]].concat());
        let out = run(&["detect", "--json", path]);
        let json = String::from_utf8(out.stdout).expect("text");
        let none = r#""superblock_copies":{"filesystems":[],"unread":[]}"#;
        assert!(json.contains(none), "{family}: {json}");
    }
}

#[test]
fn a_report_by_a_superblock_copy_says_which_and_what_it_does_not_record() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let images = whole_and_without_its_superblock(&dir, &archive);
    // The whole filesystem read by its copy has nothing wrong with it, and the report says how
    // it was read. The one that lost its first superblock is bad for that.
    for (image, status) in images.iter().zip([OK, IMAGE_BAD]) {
        let path = image.to_str().expect("a text path");
        let out = run(&["inspect", "--superblock", EXT_COPY, path]);
        assert_eq!(code(&out), status);
        let table = String::from_utf8(out.stdout).expect("text");
        for (row, value) in [
            (
                "Superblock read:",
                "the copy at byte 8389632, in block group 1",
            ),
            ("Counts and times as of:", "when the copy was written"),
            ("Filesystem state:", "not recorded in a superblock copy"),
            ("Filesystem UUID:", UUID),
        ] {
            let line = table.lines().find(|line| line.starts_with(row));
            assert!(line.is_some_and(|l| l.ends_with(value)), "{row}\n{table}");
        }
        assert!(table.contains("conformance"), "{table}");
        let below = ["--fail-on", "conformance", path];
        let below = [&["inspect", "--superblock", EXT_COPY][..], &below].concat();
        assert_eq!(code(&run(&below)), IMAGE_BAD);
        let json = run(&["inspect", "--json", "--superblock", EXT_COPY, path]).stdout;
        let json = String::from_utf8(json).expect("text");
        for holds in [
            r#""superblock_copy":{"offset":8389632,"group":1,"replaced":false}"#,
            r#""clean":null,"errors":null"#,
        ] {
            assert!(json.contains(holds), "{holds}\n{json}");
        }
    }
    // A report by the first superblock names no copy.
    let whole = images[0].to_str().expect("a text path");
    let json = String::from_utf8(ok(&["inspect", "--json", whole])).expect("text");
    assert!(!json.contains("superblock_copy"), "{json}");
}

#[test]
fn a_byte_that_holds_no_superblock_copy_is_named_and_nothing_is_read() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let [_, lost] = whole_and_without_its_superblock(&dir, &archive);
    let path = lost.to_str().expect("a text path");
    for (byte, reason) in [
        ("8388608", "bad magic"),
        ("16M", "bad magic"),
        ("1T", "the source ends before it"),
    ] {
        for verb in [
            &["inspect", "--superblock", byte, path][..],
            &["extract", "--superblock", byte, "--list", path],
            &["extract", "--superblock", byte, "--strict", "--list", path],
        ] {
            let out = run(verb);
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(code(&out), OPERATIONAL, "{verb:?}: {said}");
            assert!(out.stdout.is_empty(), "{verb:?}");
            assert_eq!(said.lines().count(), 1, "{verb:?}: {said}");
            assert!(
                said.contains("no copy of the filesystem's superblock is at byte")
                    && said.contains(reason),
                "{verb:?}: {said}"
            );
        }
    }
    // The option is ext's, so a family named beside it is ext or refused.
    for family in ["fat", "exfat", "btrfs", "apfs"] {
        let out = run(&["inspect", "-t", family, "--superblock", EXT_COPY, path]);
        assert_eq!(code(&out), OPERATIONAL, "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("--superblock"), "{said}");
    }
    // Another filesystem written over the start is what the image is without the option.
    let fat = at(&dir, "fat.img");
    let fat_path = fat.to_str().expect("a text path");
    ok(&[
        "format",
        "-t",
        "fat32",
        "--size",
        "64M",
        "--volume-id",
        "12345678",
        "--time",
        TIME,
        fat_path,
    ]);
    let mut bytes = std::fs::read(&lost).expect("read");
    bytes[..3072].copy_from_slice(&std::fs::read(&fat).expect("read")[..3072]);
    std::fs::write(&lost, bytes).expect("write");
    let out = run(&[
        "extract",
        "--superblock",
        EXT_COPY,
        "--strict",
        "--list",
        path,
    ]);
    assert_eq!(code(&out), DEVIATED);
    assert!(String::from_utf8_lossy(&out.stdout).contains("/etc/hostname"));
}

#[test]
fn a_read_without_the_replay_is_refused_for_a_family_that_replays_none() {
    let dir = scratch();
    for (family, options) in every_family() {
        if family == "ext4" {
            continue;
        }
        let image = at(&dir, &format!("{family}.img"));
        let path = image.to_str().expect("a text path");
        ok(&[&["format", "-t", family], &options[..], &[path]].concat());
        for verb in [
            &["inspect", "--no-replay", path][..],
            &["extract", "--no-replay", "--list", path],
        ] {
            let out = run(verb);
            assert_eq!(code(&out), OPERATIONAL, "{verb:?}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("--no-replay"), "{said}");
        }
    }
}

#[test]
fn a_lenient_read_that_cannot_reach_a_path_gives_the_strict_refusal() {
    // A FAT and an exFAT volume cut where `/sub`'s directory is gone. The lenient read gets past
    // the cut and finds no `/sub/f`, and the strict read refused the cut: that refusal is the
    // answer, word for word, and the lenient read's own is said beside it.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut entry = |name: &str, kind: tar::EntryType, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(body.len() as u64);
        h.set_mode(if kind == tar::EntryType::Directory {
            0o755
        } else {
            0o644
        });
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, body).expect("append");
    };
    entry("big", tar::EntryType::Regular, &vec![b'x'; 2 << 20]);
    entry("sub", tar::EntryType::Directory, b"");
    entry("sub/f", tar::EntryType::Regular, b"hello");
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");

    for (family, options) in every_family() {
        if !matches!(family, "fat32" | "exfat") {
            continue;
        }
        let image = at(&dir, &format!("{family}-cut.img"));
        let mut argv = vec!["format", "-t", family];
        argv.extend_from_slice(&options);
        argv.extend_from_slice(&[
            "--from-tar",
            archive.to_str().expect("a text path"),
            image.to_str().expect("a text path"),
        ]);
        ok(&argv);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&image)
            .expect("open the image")
            .set_len(300_000)
            .expect("cut the image");
        let path = image.to_str().expect("a text path");
        for mode in [&["--cat", "/sub/f"][..], &["--stat", "/sub/f"]] {
            let verb = |strict: bool| {
                let mut args = vec!["extract", path];
                if strict {
                    args.push("--strict");
                }
                args.extend_from_slice(mode);
                run(&args)
            };
            let (strict, lenient) = (verb(true), verb(false));
            let said = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
            assert_eq!(
                code(&strict),
                IMAGE_BAD,
                "{family} {mode:?}: {}",
                said(&strict)
            );
            assert_eq!(
                code(&lenient),
                IMAGE_BAD,
                "{family} {mode:?}: {}",
                said(&lenient)
            );
            assert_eq!(
                said(&lenient).lines().last(),
                said(&strict).lines().last(),
                "{family} {mode:?}"
            );
            assert!(
                said(&lenient).contains("stops as well: no such path"),
                "{family} {mode:?}: {}",
                said(&lenient)
            );
        }
    }
}

#[test]
fn an_ext_image_cut_short_is_one_verdict_under_every_verb() {
    // A filesystem whose source ends a byte before its last block is not all there. `inspect`
    // calls it bad, a strict extraction refuses it as bad, and a lenient one reads what the
    // source holds and says it went past it.
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = write_archive(&dir);
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let whole = std::fs::metadata(&image).expect("the image").len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&image)
        .and_then(|file| file.set_len(whole - 1))
        .expect("cut the image");
    let path = image.to_str().expect("a text path");
    assert_eq!(code(&run(&["inspect", path])), IMAGE_BAD);
    for mode in [
        &["--list"][..],
        &["--to-tar", "-"],
        &["--stat", "/etc/hostname"],
        &["--cat", "/etc/hostname"],
    ] {
        let mut strict = vec!["extract", path, "--strict"];
        strict.extend_from_slice(mode);
        assert_eq!(code(&run(&strict)), IMAGE_BAD, "{strict:?}");
        let mut lenient = vec!["extract", path];
        lenient.extend_from_slice(mode);
        let out = run(&lenient);
        assert_eq!(code(&out), DEVIATED, "{lenient:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("its source holds"), "{lenient:?}: {said}");
    }
}

#[test]
fn an_image_cut_short_is_the_images_fault_under_every_verb_and_policy() {
    // One tree in each family, its image cut at lengths from inside the first structures to a
    // byte short of whole. An image still recognized is a filesystem that is not all there, and
    // every verb says so: `inspect` and every strict read refuse it, and a lenient read goes on
    // past what is missing and says it did, or stops and gives the strict read's refusal. None
    // of them reports a failure of its own, which is what a disk returning an error is.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut entry = |name: &str, kind: tar::EntryType, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(body.len() as u64);
        h.set_mode(if kind == tar::EntryType::Directory {
            0o755
        } else {
            0o644
        });
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, body).expect("append");
    };
    for name in ["a", "b"] {
        entry(name, tar::EntryType::Regular, &vec![b'x'; 2 << 20]);
    }
    entry("sub", tar::EntryType::Directory, b"");
    entry("sub/f", tar::EntryType::Regular, b"hello");
    std::fs::write(&archive, b.into_inner().expect("archive")).expect("write");

    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}-whole.img"));
        let mut argv = vec!["format", "-t", family];
        argv.extend_from_slice(&options);
        argv.extend_from_slice(&[
            "--from-tar",
            archive.to_str().expect("a text path"),
            image.to_str().expect("a text path"),
        ]);
        ok(&argv);
        let whole = std::fs::metadata(&image).expect("the image").len();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&image)
            .expect("open the image");
        let path = image.to_str().expect("a text path");
        let mut recognized = 0;
        // Longest first, since a cut takes what is past it.
        for cut in [
            whole - 1,
            whole / 2,
            whole / 4,
            1_000_000,
            300_000,
            100_000,
            60_000,
            5_000,
            600,
        ] {
            file.set_len(cut).expect("cut the image");
            let held = code(&run(&["detect", path])) == OK;
            recognized += u32::from(held);
            let said = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
            let inspected = run(&["inspect", path]);
            assert_eq!(
                code(&inspected) == OPERATIONAL,
                !held,
                "{family} cut to {cut}, inspect: {}",
                said(&inspected)
            );
            if held {
                assert_eq!(code(&inspected), IMAGE_BAD, "{family} cut to {cut}");
            }
            for mode in [
                &["--list"][..],
                &["--to-tar", "-"],
                &["--cat", "/sub/f"],
                &["--stat", "/sub/f"],
            ] {
                let verb = |strict: bool| {
                    let mut args = vec!["extract", path];
                    if strict {
                        args.push("--strict");
                    }
                    args.extend_from_slice(mode);
                    run(&args)
                };
                let (strict, lenient) = (verb(true), verb(false));
                for out in [&strict, &lenient] {
                    assert!(
                        !said(out).contains("failed to fill"),
                        "{family} {cut} {mode:?}: {}",
                        said(out)
                    );
                }
                let (refused, read) = (code(&strict), code(&lenient));
                if !held {
                    assert_eq!(
                        (refused, read),
                        (OPERATIONAL, OPERATIONAL),
                        "{family} {cut}"
                    );
                    continue;
                }
                assert_eq!(
                    refused,
                    IMAGE_BAD,
                    "{family} cut to {cut}, --strict {mode:?}: {}",
                    said(&strict)
                );
                match read {
                    DEVIATED => {}
                    // A lenient read that stops gives the strict read's refusal, word for word.
                    IMAGE_BAD => assert_eq!(
                        said(&lenient).lines().last(),
                        said(&strict).lines().last(),
                        "{family} cut to {cut}, {mode:?}"
                    ),
                    other => panic!(
                        "{family} cut to {cut}, {mode:?} exits {other}: {}",
                        said(&lenient)
                    ),
                }
            }
        }
        assert!(recognized >= 5, "{family}: {recognized} cuts recognized");
    }
}

#[test]
fn a_listing_reads_no_file_and_so_is_held_to_no_file_size() {
    // A sparse file past the default cap, which an ordinary filesystem holding a disk image
    // has. A listing states its length and reads none of it. A mode that writes the file out
    // refuses it before writing anything, and says which option raises the cap.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let path = image.to_str().expect("a text path");
    build_unchecked_files(&dir, path, &["big", "small"]);
    let mut bytes = std::fs::read(&image).expect("read");
    const LENGTH: u32 = 1 << 30;
    let at = inode_offset(path, &bytes, "/big");
    bytes[at + 4..at + 8].copy_from_slice(&LENGTH.to_le_bytes());
    std::fs::write(&image, &bytes).expect("write");

    let listed = String::from_utf8(ok(&["extract", path, "--list"])).expect("text");
    assert!(
        listed.contains("1073741824") && listed.contains("/small"),
        "{listed}"
    );
    ok(&["extract", path, "--list", "--json"]);
    ok(&["extract", path, "--stat", "/big"]);

    for mode in [&["--to-tar", "-"][..], &["--cat", "/big"]] {
        let mut args = vec!["extract", path];
        args.extend_from_slice(mode);
        let out = run(&args);
        assert_eq!(code(&out), OPERATIONAL, "{mode:?}");
        assert!(out.stdout.is_empty(), "{mode:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("no --max-file-bytes was given"),
            "{mode:?}: {said}"
        );
        args.extend_from_slice(&["--max-file-bytes", "2M"]);
        let said = run(&args).stderr;
        assert!(!String::from_utf8_lossy(&said).contains("no --max-file-bytes"));
    }
}

#[test]
fn a_budget_holds_what_a_json_listing_writes_and_is_refused_where_nothing_is_summed() {
    // One kilobyte of attribute on a file of two names, which a JSON listing writes under
    // each and an archive once.
    use ferrosys::ext::{FormatOptions, Metadata, Timestamp, TreeBuilder, format};
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let time = Timestamp::from_secs(1_700_000_000);
    let meta = Metadata::new(0o644, time);
    let source = TreeBuilder::new()
        .file(b"/a".to_vec(), b"", meta)
        .xattr(b"user.note".to_vec(), vec![b'x'; 1_000])
        .hardlink(b"/b".to_vec(), b"/a".to_vec(), meta);
    let options = FormatOptions::new([7; 16], time, [0; 16]);
    let built = format(source, 16 << 20, options).expect("format");
    std::fs::write(&image, built.as_bytes()).expect("write");
    let path = image.to_str().expect("a text path");

    let with = |budget: &str, mode: &[&str]| {
        let mut args = vec!["extract", path, "--max-total-bytes", budget];
        args.extend_from_slice(mode);
        run(&args)
    };
    let json = &["--list", "--json"][..];
    let tar = &["--to-tar", "-"][..];
    // What the listing writes for the attribute under each name: the field, and the comma
    // before it. It counts until it passes the budget, so what it names is a floor.
    let field = format!(
        ",\"xattrs\":[{{\"name\":\"user.note\",\"value\":\"{}\"}}]",
        "x".repeat(1_000)
    )
    .len();
    for (mode, sum, said) in [
        (
            json,
            2 * field,
            format!("come to at least {} bytes", 2 * field),
        ),
        (tar, 1_000, "come to 1000 bytes".to_string()),
    ] {
        let out = with(&sum.to_string(), mode);
        assert_eq!(code(&out), OK, "{mode:?}");
        let out = with(&(sum - 1).to_string(), mode);
        assert_eq!(code(&out), OPERATIONAL, "{mode:?}");
        assert!(out.stdout.is_empty(), "{mode:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&said),
            "{mode:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for mode in [&["--list"][..], &["--cat", "/a"], &["--stat", "/a"]] {
        let out = with("1M", mode);
        assert_eq!(code(&out), USAGE, "{mode:?}");
    }
}

#[test]
fn a_json_listing_is_held_to_the_attribute_names_it_writes_under_every_name() {
    // Twelve attributes of long names and empty values on a file of fifty names. The values
    // hold nothing, and the listing writes every name and its framing fifty times over: the
    // budget holds that.
    use ferrosys::ext::{FormatOptions, Metadata, Timestamp, TreeBuilder, format};
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let time = Timestamp::from_secs(1_700_000_000);
    let meta = Metadata::new(0o644, time);
    let mut source = TreeBuilder::new().file(b"/f".to_vec(), b"", meta);
    for i in 0..12 {
        source = source.xattr(format!("user.{i:0>35}").into_bytes(), Vec::new());
    }
    for i in 0..49 {
        source = source.hardlink(format!("/link{i}").into_bytes(), b"/f".to_vec(), meta);
    }
    let options = FormatOptions::new([7; 16], time, [0; 16]);
    let built = format(source, 16 << 20, options).expect("format");
    std::fs::write(&image, built.as_bytes()).expect("write");
    let path = image.to_str().expect("a text path");

    let listed = ok(&["extract", path, "--list", "--json"]);
    assert!(listed.len() > 50 * 12 * 40, "{} bytes", listed.len());
    let out = run(&[
        "extract",
        path,
        "--max-total-bytes",
        "10000",
        "--list",
        "--json",
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("past the 10000 bytes"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_family_named_for_an_image_it_does_not_claim_is_no_verdict_on_the_image() {
    // A sound ext4 read as each other family. The image is not that filesystem, which is what
    // every verb says, and none of them calls it a bad one.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let path = image.to_str().expect("a text path");
    for family in ["fat", "exfat", "btrfs", "apfs"] {
        for verb in [
            &["detect", "-t", family, path][..],
            &["inspect", "-t", family, path],
            &["extract", "-t", family, path, "--list"],
            &["extract", "-t", family, "--strict", path, "--list"],
        ] {
            let out = run(verb);
            assert_eq!(code(&out), OPERATIONAL, "{verb:?}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(
                said.contains(&format!("no {family} filesystem claims this image")),
                "{verb:?}: {said}"
            );
        }
        let verb = ["identity", "-t", family, "--label", "x", path];
        assert_eq!(code(&run(&verb)), USAGE, "{verb:?}");
    }
    // A code page named beside the family is a question the image does not reach either.
    let verb = ["inspect", "-t", "fat", "--charset", "cp437", path];
    let out = run(&verb);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(String::from_utf8_lossy(&out.stderr).contains("no fat filesystem claims"));
}

#[test]
fn a_document_says_whether_a_strict_read_would_have_refused_it() {
    // The same question a run's status answers, for a consumer that reads the document.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let path = image.to_str().expect("a text path");
    build_unchecked_files(&dir, path, &["a"]);
    for mode in [&["--list", "--json"][..], &["--stat", "/a", "--json"]] {
        let mut args = vec!["extract", path];
        args.extend_from_slice(mode);
        let sound = String::from_utf8(ok(&args)).expect("text");
        assert!(
            sound.ends_with("\"lenient\":false,\"deviations\":0,\"more_deviations\":false}\n"),
            "{sound}"
        );
    }
    // An incompatible feature no revision defines: a strict read refuses the image, and a
    // lenient one reads it.
    amend_image(&image, 1024 + 0x60, 4, |word| word[3] |= 0x08);
    for mode in [&["--list", "--json"][..], &["--stat", "/a", "--json"]] {
        let mut args = vec!["extract", path];
        args.extend_from_slice(mode);
        let out = run(&args);
        assert_eq!(code(&out), DEVIATED, "{mode:?}");
        let text = String::from_utf8(out.stdout).expect("text");
        assert!(text.contains("\"lenient\":true"), "{text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_archive_whose_destination_refuses_a_write_names_the_destination() {
    // A filesystem larger than the buffer an archive is written through, so the write fails
    // while the tree is being read rather than when the last of it is flushed.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    use ferrosys::ext::{FormatOptions, Metadata, Timestamp, TreeBuilder, format};
    let time = Timestamp::from_secs(1_700_000_000);
    let source = TreeBuilder::new().file(
        b"/a".to_vec(),
        vec![1u8; 4 << 20],
        Metadata::new(0o644, time),
    );
    let options = FormatOptions::new([7; 16], time, [0; 16]);
    let built = format(source, 16 << 20, options).expect("format");
    std::fs::write(&image, built.as_bytes()).expect("write");
    let out = run(&[
        "extract",
        image.to_str().expect("a text path"),
        "--to-tar",
        "/dev/full",
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("/dev/full: No space left"), "{said}");
    assert!(!said.contains("reading archive"), "{said}");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn an_extraction_whose_files_declare_past_its_budget_writes_nothing() {
    // Two files of one block each in a 16 MiB ext4, each inode then recording 130 MiB: a
    // sparse file each, within the cap of sixteen times the image a file is held to, and
    // past the budget the same multiple gives the files together.
    let dir = scratch();
    let image = at(&dir, "ext.img");
    let path = image.to_str().expect("a text path");
    build_unchecked_files(&dir, path, &["a", "b"]);
    let mut bytes = std::fs::read(&image).expect("read");
    const CLAIM: u32 = 130 << 20;
    for name in ["/a", "/b"] {
        let at = inode_offset(path, &bytes, name);
        bytes[at + 4..at + 8].copy_from_slice(&CLAIM.to_le_bytes());
    }
    std::fs::write(&image, &bytes).expect("write");
    let declared = 2 * u64::from(CLAIM);
    let budget = 16 * (16u64 << 20);

    let tar = at(&dir, "out.tar");
    let into = at(&dir, "tree");
    for argv in [
        &["extract", path, "--to-tar", "-"][..],
        &["extract", path, "--to-tar", tar.to_str().unwrap()],
        &[
            "extract",
            path,
            "--to-dir",
            into.to_str().unwrap(),
            "--skip-privileged",
        ],
    ] {
        let out = run(argv);
        assert_eq!(code(&out), OPERATIONAL, "{argv:?}");
        assert!(out.stdout.is_empty(), "{argv:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains(&format!(
                "come to {declared} bytes between them, past the {budget}"
            )),
            "{argv:?}: {said}"
        );
        assert!(
            said.contains("no --max-total-bytes was given"),
            "{argv:?}: {said}"
        );
    }
    assert!(!tar.exists() && !into.exists(), "nothing was written");

    let out = run(&["extract", "--max-total-bytes", "1M", path, "--to-tar", "-"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(String::from_utf8_lossy(&out.stderr).contains("a larger --max-total-bytes"));

    // A budget that holds them writes them, their holes as holes.
    ok(&[
        "extract",
        "--max-total-bytes",
        "300M",
        path,
        "--to-dir",
        into.to_str().unwrap(),
        "--skip-privileged",
    ]);
    for name in ["a", "b"] {
        let written = std::fs::metadata(into.join(name)).expect("written");
        assert_eq!(written.len(), u64::from(CLAIM));
        // What it stores, to the grain of the window a sink copies through, and not what it
        // declares.
        assert!(
            std::os::unix::fs::MetadataExt::blocks(&written) * 512 <= 2 << 20,
            "{name} is written sparse"
        );
    }
}

// ---------------------------------------------------------------------------
// format --manifest and --check-manifest
// ---------------------------------------------------------------------------

/// An archive of a directory and a file holding `body`, root-owned with one time, which every
/// family holds without loss under [`every_family`]'s options.
fn manifest_archive(body: &[u8]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut entry = |name: &str, kind: tar::EntryType, mode: u32, body: &[u8]| {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_size(body.len() as u64);
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, body).expect("append");
    };
    entry("etc", tar::EntryType::Directory, 0o755, b"");
    entry("etc/hostname", tar::EntryType::Regular, 0o644, body);
    b.into_inner().expect("archive")
}

/// `format -t FAMILY` with `options`, from `archive`, into `image`, with `extra` before the
/// destination.
fn format_with(
    family: &str,
    options: &[&str],
    archive: &Path,
    extra: &[&str],
    image: &Path,
) -> Output {
    let mut argv = vec!["format", "-t", family];
    argv.extend_from_slice(options);
    argv.extend_from_slice(&["--from-tar", archive.to_str().expect("a text path")]);
    argv.extend_from_slice(extra);
    argv.push(image.to_str().expect("a text path"));
    run(&argv)
}

/// The SHA-256 of `bytes`, as lowercase hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn every_family_writes_a_manifest_a_second_run_is_held_to() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    for (family, options) in every_family() {
        let manifest = at(&dir, &format!("{family}.manifest"));
        let first = at(&dir, &format!("{family}.img"));
        let m = manifest.to_str().expect("a text path");
        let out = format_with(family, &options, &archive, &["--manifest", m], &first);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "{family}: the manifest is a file, not output"
        );

        // One JSON object a line: the shape, the arguments, the source's two entries, the image,
        // and the receipt `--json` prints.
        let text = std::fs::read_to_string(&manifest).expect("read the manifest");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "{{\"schema\":1,\"ferrosys\":\"{}\"}}",
                env!("CARGO_PKG_VERSION")
            ),
            "{family}"
        );
        assert!(
            lines[1].starts_with("{\"arguments\":[\"-t\","),
            "{family}: {}",
            lines[1]
        );
        let image = std::fs::read(&first).expect("read the image");
        assert_eq!(
            lines[4],
            format!(
                "{{\"image\":{{\"bytes\":{},\"sha256\":\"{}\"}}}}",
                image.len(),
                sha256_hex(&image)
            ),
            "{family}"
        );
        let receipt = ok(&{
            let mut argv = vec!["format", "-t", family];
            argv.extend_from_slice(&options);
            let archive = archive.to_str().expect("a text path");
            let again = at(&dir, &format!("{family}-receipt.img"));
            let again = again.to_str().expect("a text path").to_string();
            argv.extend_from_slice(&["--from-tar", archive, "--json"]);
            argv.push(Box::leak(again.into_boxed_str()));
            argv
        });
        assert_eq!(
            lines[5],
            format!(
                "{{\"receipt\":{}}}",
                String::from_utf8(receipt).expect("text").trim_end()
            ),
            "{family}: the receipt is the one --json prints"
        );
        assert_eq!(lines.len(), 6, "{family}:\n{text}");
        assert!(lines[2].starts_with("{\"entry\":{\"path\":\"/etc\",\"type\":\"directory\""));
        assert!(
            lines[3].contains(&format!("\"sha256\":\"{}\"", sha256_hex(b"box\n"))),
            "{family}: {}",
            lines[3]
        );

        // The same arguments and the same source are held to it, into another destination.
        let second = at(&dir, &format!("{family}-again.img"));
        let out = format_with(
            family,
            &options,
            &archive,
            &["--check-manifest", m],
            &second,
        );
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("are what it records"),
            "{family}"
        );
        assert_eq!(
            std::fs::read(&second).expect("read the image"),
            image,
            "{family}: the run held to the manifest wrote the image it records"
        );
    }
}

#[test]
fn a_check_names_each_line_the_run_differs_in() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let manifest = at(&dir, "fat.manifest");
    let m = manifest.to_str().expect("a text path");
    let out = format_with(
        family,
        &options,
        &archive,
        &["--manifest", m],
        &at(&dir, "a.img"),
    );
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let recorded = std::fs::read_to_string(&manifest).expect("read the manifest");

    // A file's content, in the archive the arguments name: its entry, the image, and nothing
    // else. The image is written all the same, and the verdict is the exit status.
    std::fs::write(&archive, manifest_archive(b"cat\n")).expect("write");
    let image = at(&dir, "b.img");
    let out = format_with(family, &options, &archive, &["--check-manifest", m], &image);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("in 4 lines"), "{said}");
    assert!(
        said.contains("\n- {\"entry\":{\"path\":\"/etc/hostname\""),
        "{said}"
    );
    assert!(
        said.contains("\n+ {\"entry\":{\"path\":\"/etc/hostname\""),
        "{said}"
    );
    assert!(said.contains("\n- {\"image\":"), "{said}");
    assert!(said.contains("\n+ {\"image\":"), "{said}");
    assert!(!said.contains("{\"arguments\""), "{said}");
    assert!(image.exists(), "the image is written either way");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");

    // An argument: the line recording them, and the image and receipt the change reached.
    let mut other = options.clone();
    let at_time = other.iter().position(|a| *a == TIME).expect("a time");
    other[at_time] = "1700000001";
    let again = ["--check-manifest", m, "--force"];
    let out = format_with(family, &other, &archive, &again, &image);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("\n- {\"arguments\":"), "{said}");
    assert!(said.contains("\"1700000001\""), "{said}");
    assert!(said.contains("\n+ {\"receipt\":"), "{said}");
    assert!(!said.contains("{\"entry\""), "{said}");

    // The tool's version: the first line, and that alone.
    let older = recorded.replacen(
        &format!("\"ferrosys\":\"{}\"", env!("CARGO_PKG_VERSION")),
        "\"ferrosys\":\"0.0.0\"",
        1,
    );
    let older_path = at(&dir, "older.manifest");
    std::fs::write(&older_path, older).expect("write");
    let o = older_path.to_str().expect("a text path");
    let again = ["--check-manifest", o, "--force"];
    let out = format_with(family, &options, &archive, &again, &image);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("in 2 lines"), "{said}");
    assert!(
        said.contains("\n- {\"schema\":1,\"ferrosys\":\"0.0.0\"}"),
        "{said}"
    );

    // A manifest whose line endings a checkout converted is held as written.
    let crlf = at(&dir, "crlf.manifest");
    std::fs::write(&crlf, recorded.replace('\n', "\r\n")).expect("write");
    let c = crlf.to_str().expect("a text path");
    let out = format_with(
        family,
        &options,
        &archive,
        &["--check-manifest", c, "--force"],
        &image,
    );
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_manifest_is_a_file_of_its_own_beside_the_image() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "ext4")
        .expect("the table holds ext4");
    let image = at(&dir, "fs.img");
    let i = image.to_str().expect("a text path");

    // Named as the destination, by its own name or another, for either option: refused, and
    // nothing written.
    let out = format_with(family, &options, &archive, &["--manifest", i], &image);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(String::from_utf8_lossy(&out.stderr).contains("is the destination"));
    assert!(!image.exists());
    std::fs::write(&image, b"recorded").expect("write");
    let other_name = dir.path().join(".").join("fs.img");
    let o = other_name.to_str().expect("a text path");
    let again = ["--check-manifest", o, "--force"];
    let out = format_with(family, &options, &archive, &again, &image);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(std::fs::read(&image).expect("read"), b"recorded");

    // A manifest to be held to that does not read is a run that never starts.
    let missing = at(&dir, "missing.manifest");
    let m = missing.to_str().expect("a text path");
    let fresh = at(&dir, "fresh.img");
    let out = format_with(family, &options, &archive, &["--check-manifest", m], &fresh);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(!fresh.exists());

    // The command line refuses the two together, and either with a dry run.
    let out = format_with(
        family,
        &options,
        &archive,
        &["--manifest", "a", "--check-manifest", "b"],
        &fresh,
    );
    assert_eq!(code(&out), USAGE);
    let out = format_with(
        family,
        &options,
        &archive,
        &["--manifest", "a", "--dry-run"],
        &fresh,
    );
    assert_eq!(code(&out), USAGE);
}

#[test]
fn a_format_manifest_is_never_written_over_a_file_the_run_reads() {
    let dir = scratch();
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "ext4")
        .expect("the table holds ext4");
    let refused = |out: &Output, why: &str, held: &Path, bytes: &[u8], image: &Path| {
        assert_eq!(
            code(out),
            OPERATIONAL,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(why),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read(held).expect("read"),
            bytes,
            "the source is as it was"
        );
        assert!(!image.exists(), "refused before the image is written");
    };

    // The archive the run reads, by its own name or another. It is a file already there, which
    // a manifest replaces under `--force` alone, and one the run reads, which it never replaces.
    let (there, read) = ("already exists", "is a file this run reads");
    let archive = at(&dir, "tree.tar");
    let bytes = manifest_archive(b"box\n");
    std::fs::write(&archive, &bytes).expect("write");
    let image = at(&dir, "fs.img");
    let other_name = dir.path().join(".").join("tree.tar");
    for name in [&archive, &other_name] {
        let n = name.to_str().expect("a text path");
        for (extra, why) in [
            (&["--manifest", n][..], there),
            (&["--manifest", n, "--force"], read),
        ] {
            let out = format_with(family, &options, &archive, extra, &image);
            refused(&out, why, &archive, &bytes, &image);
        }
    }

    // An archive of directories alone, whose entries read none of its bytes.
    let directories = at(&dir, "directories.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_entry_type(tar::EntryType::Directory);
    h.set_mode(0o755);
    h.set_mtime(1_700_000_000);
    h.set_size(0);
    b.append_data(&mut h, "etc", &[][..]).expect("append");
    let only = b.into_inner().expect("archive");
    std::fs::write(&directories, &only).expect("write");
    let d = directories.to_str().expect("a text path");
    let extra = ["--manifest", d, "--force"];
    let out = format_with(family, &options, &directories, &extra, &image);
    refused(&out, read, &directories, &only, &image);

    // A file of a walked tree.
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("etc")).expect("mkdir");
    let hostname = tree.join("etc/hostname");
    std::fs::write(&hostname, b"box\n").expect("write");
    let mut argv = vec!["format", "-t", family];
    argv.extend_from_slice(&options);
    argv.extend_from_slice(&[
        "--from-dir",
        tree.to_str().expect("a text path"),
        "--force",
        "--manifest",
        hostname.to_str().expect("a text path"),
        image.to_str().expect("a text path"),
    ]);
    refused(&run(&argv), read, &hostname, b"box\n", &image);
}

// ---------------------------------------------------------------------------
// extract --manifest and --check-manifest
// ---------------------------------------------------------------------------

/// A file's content only one file of [`manifest_archive`] holds, found in an image by searching.
const RECORDED_BODY: &[u8] = b"a body this file alone holds, recorded\n";

#[test]
fn every_family_records_what_an_image_holds_and_holds_a_second_read_to_it() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(RECORDED_BODY)).expect("write");
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let out = format_with(family, &options, &archive, &[], &image);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let i = image.to_str().expect("a text path");
        let manifest = at(&dir, &format!("{family}.manifest"));
        let m = manifest.to_str().expect("a text path");
        let out = run(&["extract", i, "--manifest", m]);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "{family}: the manifest is a file, not output"
        );

        // The shape, the arguments that asked for the read (none but the image and the
        // manifest, which are not recorded), the bytes read, the tree, and how it was read.
        let text = std::fs::read_to_string(&manifest).expect("read the manifest");
        let lines: Vec<&str> = text.lines().collect();
        let bytes = std::fs::read(&image).expect("read the image");
        assert_eq!(
            lines[..3],
            [
                format!(
                    "{{\"schema\":1,\"ferrosys\":\"{}\"}}",
                    env!("CARGO_PKG_VERSION")
                )
                .as_str(),
                "{\"arguments\":[]}",
                format!(
                    "{{\"image\":{{\"bytes\":{},\"sha256\":\"{}\"}}}}",
                    bytes.len(),
                    sha256_hex(&bytes)
                )
                .as_str(),
            ],
            "{family}"
        );
        // The root, the directory and the file, and on ext no empty `/lost+found`, which an
        // extraction does not write either.
        assert_eq!(lines.len(), 7, "{family}:\n{text}");
        assert!(lines[3].starts_with("{\"entry\":{\"path\":\"/\",\"type\":\"directory\""));
        assert!(lines[4].starts_with("{\"entry\":{\"path\":\"/etc\",\"type\":\"directory\""));
        assert!(
            lines[5].contains(&format!("\"sha256\":\"{}\"", sha256_hex(RECORDED_BODY))),
            "{family}: {}",
            lines[5]
        );
        assert_eq!(
            lines[6], "{\"read\":{\"lenient\":false,\"deviations\":0,\"more_deviations\":false}}",
            "{family}"
        );
        // What a family records nothing of is named, in the words --accept-loss takes.
        let synthesizes = matches!(family, "fat32" | "exfat");
        assert_eq!(
            lines[5].contains("\"synthesized\":[\"ownership\""),
            synthesizes,
            "{family}: {}",
            lines[5]
        );

        // Read again, it holds what it held.
        let out = run(&["extract", i, "--check-manifest", m]);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("the image and what it holds are what it records"),
            "{family}"
        );

        // A byte of the file changed: the image's line and the file's, and nothing else of the
        // tree. btrfs holds a file this small inside a tree block it keeps two copies of, so
        // there the file reads whole through the second, and every entry reached past the
        // first says so.
        let at_body = bytes
            .windows(RECORDED_BODY.len())
            .position(|w| w == RECORDED_BODY)
            .expect("the file's data") as u64;
        amend_image(&image, at_body, 1, |b| b[0] ^= 0x20);
        let out = run(&["extract", i, "--check-manifest", m]);
        assert_eq!(code(&out), IMAGE_BAD, "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("\n- {\"image\":"), "{family}: {said}");
        assert!(
            said.contains("\n- {\"entry\":{\"path\":\"/etc/hostname\""),
            "{family}: {said}"
        );
        assert!(
            said.contains("\n+ {\"entry\":{\"path\":\"/etc/hostname\""),
            "{family}: {said}"
        );
        let copied = family == "btrfs";
        assert_eq!(
            said.contains("\"read_past\":true"),
            copied,
            "{family}: {said}"
        );
        let now = said
            .lines()
            .find(|l| l.starts_with("+ {\"entry\":{\"path\":\"/etc/hostname\""))
            .expect("the file's line now");
        assert_eq!(
            now.contains(&format!("\"sha256\":\"{}\"", sha256_hex(RECORDED_BODY))),
            copied,
            "{family}: {now}"
        );
        assert_eq!(
            said.contains("{\"entry\":{\"path\":\"/etc\","),
            copied,
            "{family}: {said}"
        );
    }
}

#[test]
fn a_manifest_records_the_region_a_filesystem_is_read_from() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(RECORDED_BODY)).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "ext4")
        .expect("the table holds ext4");
    let image = at(&dir, "fs.img");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let filesystem = std::fs::read(&image).expect("read");
    // The filesystem a mebibyte into a disk, with a mebibyte after it.
    let mut disk = vec![0x5au8; 1 << 20];
    disk.extend_from_slice(&filesystem);
    disk.extend(std::iter::repeat_n(0xa5u8, 1 << 20));
    let disk_path = at(&dir, "disk.img");
    std::fs::write(&disk_path, &disk).expect("write");
    let d = disk_path.to_str().expect("a text path");
    let length = filesystem.len().to_string();
    let manifest = at(&dir, "disk.manifest");
    let m = manifest.to_str().expect("a text path");
    let out = run(&[
        "extract",
        "--offset",
        "1M",
        d,
        "--length",
        &length,
        "--manifest",
        m,
    ]);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&manifest).expect("read the manifest");
    let lines: Vec<&str> = text.lines().collect();
    // The arguments as given and in order, and the bytes they name, which are the
    // filesystem's.
    assert_eq!(
        lines[1],
        format!("{{\"arguments\":[\"--offset\",\"1M\",\"--length\",\"{length}\"]}}")
    );
    assert_eq!(
        lines[2],
        format!(
            "{{\"image\":{{\"bytes\":{},\"sha256\":\"{}\"}}}}",
            filesystem.len(),
            sha256_hex(&filesystem)
        )
    );
    // The same filesystem read where it stands alone holds the same tree.
    let alone = at(&dir, "alone.manifest");
    let a = alone.to_str().expect("a text path");
    let i = image.to_str().expect("a text path");
    assert_eq!(code(&run(&["extract", i, "--manifest", a])), OK);
    let alone = std::fs::read_to_string(&alone).expect("read the manifest");
    assert_eq!(
        text.lines().skip(2).collect::<Vec<_>>(),
        alone.lines().skip(2).collect::<Vec<_>>()
    );
}

#[test]
fn an_image_read_past_a_deviation_is_recorded_as_read_and_exits_so() {
    let dir = scratch();
    let image = btrfs_written(&dir, "damaged.img");
    change_a_byte_of_the_large_file(&image);
    let i = image.to_str().expect("a text path");
    let manifest = at(&dir, "damaged.manifest");
    let m = manifest.to_str().expect("a text path");
    // Strict, the file is refused and nothing is recorded.
    let out = run(&["extract", i, "--strict", "--manifest", m]);
    assert_eq!(
        code(&out),
        IMAGE_BAD,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!manifest.exists());
    // Lenient, the file is recorded as it reads, the run says so, and so does its status.
    let out = run(&["extract", i, "--manifest", m]);
    assert_eq!(
        code(&out),
        DEVIATED,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&manifest).expect("read the manifest");
    assert!(
        text.contains("{\"read\":{\"lenient\":true,\"deviations\":1,"),
        "{text}"
    );
    let damaged: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("\"read_past\":true"))
        .collect();
    assert_eq!(damaged.len(), 1, "{text}");
    // Its SHA-256 is of the file an extraction writes.
    let large = damaged[0]
        .strip_prefix("{\"entry\":{\"path\":\"")
        .and_then(|rest| rest.split('"').next())
        .expect("a path");
    let written = run(&["extract", i, "--cat", large]);
    assert_eq!(code(&written), DEVIATED);
    assert!(
        damaged[0].contains(&format!("\"sha256\":\"{}\"", sha256_hex(&written.stdout))),
        "{}",
        damaged[0]
    );
}

#[test]
fn an_extract_manifest_is_a_file_of_its_own_beside_the_image() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(RECORDED_BODY)).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "ext4")
        .expect("the table holds ext4");
    let image = at(&dir, "fs.img");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let held = std::fs::read(&image).expect("read");
    let i = image.to_str().expect("a text path");

    // The image named as the manifest, by its own name, another, or a link: refused, and the
    // image is as it was.
    let other_name = dir.path().join(".").join("fs.img");
    let link = at(&dir, "link.img");
    std::os::unix::fs::symlink(&image, &link).expect("a link");
    // `--force` replaces a file already there, and never one the run reads.
    for name in [image.clone(), other_name, link] {
        let n = name.to_str().expect("a text path");
        for argv in [
            &["extract", i, "--manifest", n][..],
            &["extract", i, "--manifest", n, "--force"],
        ] {
            let out = run(argv);
            assert_eq!(code(&out), OPERATIONAL, "{argv:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("is a file this run reads"),
                "{argv:?}"
            );
            assert_eq!(std::fs::read(&image).expect("read"), held, "{argv:?}");
        }
    }

    // A manifest to be held to that does not read is a run that never starts.
    let missing = at(&dir, "missing.manifest");
    let out = run(&[
        "extract",
        i,
        "--check-manifest",
        missing.to_str().expect("a text path"),
    ]);
    assert_eq!(code(&out), OPERATIONAL);

    // One of the two, and with no other mode; and the budget holds what it reads.
    for refused in [
        &["--manifest", "a", "--check-manifest", "b"][..],
        &["--manifest", "a", "--list"],
        &["--manifest", "a", "--to-tar", "-"],
        &["--manifest", "a", "--json"],
    ] {
        let mut argv = vec!["extract", i];
        argv.extend_from_slice(refused);
        assert_eq!(code(&run(&argv)), USAGE, "{refused:?}");
    }
    let small = at(&dir, "small.manifest");
    let s = small.to_str().expect("a text path");
    let out = run(&["extract", i, "--manifest", s, "--max-total-bytes", "8"]);
    assert_eq!(
        code(&out),
        OPERATIONAL,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("--max-total-bytes"));
}

/// `every_family`'s arguments for `family`, with the tree [`manifest_archive`] makes of `body`
/// written into `dir` for a format to read.
fn manifest_inputs(
    dir: &tempfile::TempDir,
    family: &str,
    body: &[u8],
) -> (&'static str, Vec<&'static str>, PathBuf) {
    let archive = at(dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(body)).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(name, _)| *name == family)
        .expect("the table holds the family");
    (family, options, archive)
}

/// The names in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("list")
        .map(|e| e.expect("entry").file_name().into_string().expect("text"))
        .collect();
    names.sort();
    names
}

#[cfg(target_os = "linux")]
#[test]
fn a_format_that_fails_at_its_manifest_or_its_receipt_leaves_the_image_there_was() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    std::fs::write(&image, b"the image there was").expect("write");
    let nowhere = at(&dir, "nodir").join("m");
    let nowhere = nowhere.to_str().expect("a text path");
    let beside = at(&dir, "m");
    let beside = beside.to_str().expect("a text path");
    // A manifest that cannot be made, one that cannot be written, and a receipt that cannot be,
    // with a manifest that can beside it.
    for (extra, full) in [
        (&["--manifest", nowhere][..], false),
        (&["--manifest", "/dev/full"], false),
        (&["--manifest", "-"], true),
        (&["--json"], true),
        (&["--json", "--manifest", beside], true),
    ] {
        let mut argv = vec!["format", "-t", family];
        argv.extend_from_slice(&options);
        argv.extend_from_slice(&["--from-tar", archive.to_str().expect("a text path")]);
        argv.extend_from_slice(extra);
        argv.extend_from_slice(&["--force", image.to_str().expect("a text path")]);
        let mut command = Command::new(FERROSYS);
        command.args(&argv);
        if full {
            command.stdout(std::fs::File::create("/dev/full").expect("open"));
        }
        let out = command.output().expect("the binary runs");
        assert_eq!(code(&out), OPERATIONAL, "{extra:?}");
        assert_eq!(
            std::fs::read(&image).expect("read"),
            b"the image there was",
            "{extra:?}"
        );
        assert_eq!(
            names_in(dir.path()),
            ["fs.img", "tree.tar"],
            "{extra:?}: nothing is left beside it"
        );
    }
}

#[test]
fn each_of_two_runs_at_one_destination_records_the_image_it_wrote() {
    let dir = scratch();
    let (family, _, archive) = manifest_inputs(&dir, "ext4", b"box\n");
    let options = ["--uuid", UUID, "--time", TIME, "--size", "8M"];
    let digest = |label: &str| {
        let alone = at(&dir, &format!("{label}.img"));
        let out = format_with(family, &options, &archive, &["--label", label], &alone);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        sha256_hex(&std::fs::read(&alone).expect("read"))
    };
    let alone = [digest("one"), digest("two")];
    let image = at(&dir, "shared.img");
    for _ in 0..4 {
        let runs: Vec<_> = ["one", "two"]
            .into_iter()
            .map(|label| {
                let mut argv = vec!["format", "-t", family];
                argv.extend_from_slice(&options);
                let manifest = at(&dir, &format!("{label}.manifest"));
                Command::new(FERROSYS)
                    .args(&argv)
                    .args(["--label", label, "--force", "--from-tar"])
                    .arg(&archive)
                    .arg("--manifest")
                    .arg(&manifest)
                    .arg(&image)
                    .stderr(Stdio::null())
                    .spawn()
                    .map(|child| (child, manifest))
                    .expect("the binary runs")
            })
            .collect();
        for ((mut child, manifest), digest) in runs.into_iter().zip(&alone) {
            assert!(child.wait().expect("the binary finishes").success());
            let text = std::fs::read_to_string(&manifest).expect("read the manifest");
            assert!(text.contains(digest), "{}: {text}", manifest.display());
        }
        let held = sha256_hex(&std::fs::read(&image).expect("read"));
        assert!(alone.contains(&held), "the image is one run's whole");
    }
}

#[test]
fn a_format_manifest_replaces_a_file_only_under_force() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let manifest = at(&dir, "m");
    let m = manifest.to_str().expect("a text path");
    std::fs::write(&manifest, b"notes").expect("write");
    let out = format_with(family, &options, &archive, &["--manifest", m], &image);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("already exists"), "{said}");
    assert!(said.contains("--force"), "{said}");
    assert_eq!(std::fs::read(&manifest).expect("read"), b"notes");
    assert!(!image.exists(), "refused before the image is written");

    let extra = ["--manifest", m, "--force"];
    let out = format_with(family, &options, &archive, &extra, &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let recorded = std::fs::read(&manifest).expect("read");
    assert!(recorded.starts_with(b"{\"schema\":1,"));
    assert_eq!(names_in(dir.path()), ["fs.img", "m", "tree.tar"]);

    // The destination under another spelling, where nothing is at it yet.
    let fresh = at(&dir, "fresh.img");
    let spelled = dir.path().join(".").join("fresh.img");
    let spelled = spelled.to_str().expect("a text path");
    let out = format_with(family, &options, &archive, &["--manifest", spelled], &fresh);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(String::from_utf8_lossy(&out.stderr).contains("is the destination"));
    assert!(!fresh.exists());
}

#[cfg(unix)]
#[test]
fn a_manifest_through_a_link_is_the_file_the_link_leads_to() {
    use std::os::unix::fs::symlink;
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let link = at(&dir, "link");
    let l = link.to_str().expect("a text path");
    let extra = ["--manifest", l, "--force"];

    // A link to the image is the image, whether or not the image is there yet, and however many
    // links lead to it.
    let second = at(&dir, "second");
    symlink("fs.img", &second).expect("a link");
    for target in ["fs.img", "second"] {
        symlink(target, &link).expect("a link");
        let out = format_with(family, &options, &archive, &extra, &image);
        assert_eq!(code(&out), OPERATIONAL);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("is the destination"), "{said}");
        assert!(!image.exists(), "refused before anything is written");
        std::fs::remove_file(&link).expect("remove");
    }
    std::fs::remove_file(&second).expect("remove");

    // A link to a file that is there, and one to a file that is not: the link stays, and the
    // file it leads to is the manifest.
    let kept = at(&dir, "kept");
    symlink("kept", &link).expect("a link");
    for there in [false, true] {
        assert_eq!(kept.exists(), there);
        let out = format_with(family, &options, &archive, &extra, &image);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        let recorded = std::fs::read(&kept).expect("read");
        assert!(recorded.starts_with(b"{\"schema\":1,"));
        assert!(link.is_symlink());
    }
    let recorded = std::fs::read(&kept).expect("read");

    // A run that fails leaves what the link leads to, for a format and for an extract.
    std::fs::write(&kept, b"notes").expect("write");
    #[cfg(target_os = "linux")]
    {
        let out = Command::new(FERROSYS)
            .args(["format", "-t", family])
            .args(&options)
            .args(["--json", "--from-tar"])
            .arg(&archive)
            .args(extra)
            .arg(&image)
            .stdout(std::fs::File::create("/dev/full").expect("open"))
            .output()
            .expect("the binary runs");
        assert_eq!(code(&out), OPERATIONAL);
        assert_eq!(std::fs::read(&kept).expect("read"), b"notes");
    }
    let i = image.to_str().expect("a text path");
    let bounded = ["extract", i, "--manifest", l, "--force"];
    let out = run(&[&bounded[..], &["--max-file-bytes", "1"]].concat());
    assert_ne!(code(&out), OK);
    assert_eq!(std::fs::read(&kept).expect("read"), b"notes");
    ok(&bounded);
    assert_ne!(std::fs::read(&kept).expect("read"), recorded);

    // Links that lead round to themselves are no destination.
    std::fs::remove_file(&link).expect("remove");
    symlink("link", &link).expect("a link");
    assert_eq!(code(&run(&bounded)), OPERATIONAL);
    assert_eq!(
        names_in(dir.path()),
        ["fs.img", "kept", "link", "tree.tar"],
        "nothing is left beside them"
    );
}

#[cfg(unix)]
#[test]
fn a_format_that_cannot_name_its_image_leaves_the_manifest_there_was() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let manifest = at(&dir, "m");
    let m = manifest.to_str().expect("a text path");
    let extra = ["--manifest", m, "--force"];
    let image = at(&dir, "fs.img");
    std::fs::write(&image, b"the image there was").expect("write");
    // A file named as a directory is, a name nothing takes, and one that is refused as it is
    // taken: the last is the image's own name with nothing at it.
    let slashed = dir.path().join("fs.img/");
    let longer = dir.path().join("x".repeat(256));
    let late = dir.path().join("late.img/");
    for out_path in [&slashed, &longer, &late] {
        for there in [true, false] {
            if there {
                std::fs::write(&manifest, b"notes").expect("write");
            }
            let out = format_with(family, &options, &archive, &extra, out_path);
            assert_eq!(code(&out), OPERATIONAL, "{}", out_path.display());
            if there {
                assert_eq!(std::fs::read(&manifest).expect("read"), b"notes");
                std::fs::remove_file(&manifest).expect("remove");
            }
            assert_eq!(names_in(dir.path()), ["fs.img", "tree.tar"]);
        }
    }
    assert_eq!(std::fs::read(&image).expect("read"), b"the image there was");
}

#[cfg(target_os = "linux")]
#[test]
fn a_manifest_named_as_the_standard_output_is_written_to_it() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let to = at(&dir, "out");
    let written = |extra: &[&str]| {
        let out = Command::new(FERROSYS)
            .args(["format", "-t", family])
            .args(&options)
            .arg("--from-tar")
            .arg(&archive)
            .args(extra)
            .arg(&image)
            .stdout(std::fs::File::create(&to).expect("create"))
            .output()
            .expect("the binary runs");
        (code(&out), std::fs::read(&to).expect("read"))
    };
    let (status, dash) = written(&["--manifest", "-"]);
    assert_eq!(status, OK);
    std::fs::remove_file(&image).expect("remove");
    let (status, named) = written(&["--manifest", "/dev/stdout"]);
    assert_eq!(status, OK);
    assert_eq!(named, dash);
    std::fs::remove_file(&image).expect("remove");
    // Its receipt is written there too, and the two would be one text.
    let (status, held) = written(&["--manifest", "/dev/stdout", "--json"]);
    assert_eq!((status, held.len()), (USAGE, 0));
    assert!(!image.exists());
}

#[test]
fn an_extract_manifest_replaces_a_file_only_under_force() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let i = image.to_str().expect("a text path");
    let manifest = at(&dir, "m");
    let m = manifest.to_str().expect("a text path");
    ok(&["extract", i, "--manifest", m]);
    let baseline = std::fs::read(&manifest).expect("read");

    // The recorded manifest a check was meant to be held to, named to the option that writes.
    std::fs::write(&manifest, [&baseline[..], b"kept\n"].concat()).expect("write");
    let link = at(&dir, "link");
    std::os::unix::fs::symlink(&manifest, &link).expect("a link");
    for name in [&manifest, &link] {
        let out = run(&[
            "extract",
            i,
            "--manifest",
            name.to_str().expect("a text path"),
        ]);
        assert_eq!(code(&out), OPERATIONAL);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("already exists"), "{said}");
        assert!(said.contains("--force"), "{said}");
        let kept = std::fs::read(&manifest).expect("read");
        assert!(kept.ends_with(b"kept\n"), "the file is as it was");
    }

    // Asked for, it is replaced by the manifest a first run writes: the arguments a manifest
    // records leave `--force` out, so a check of it needs none.
    ok(&["extract", i, "--manifest", m, "--force"]);
    assert_eq!(std::fs::read(&manifest).expect("read"), baseline);
    ok(&["extract", i, "--check-manifest", m]);
    assert_eq!(
        names_in(dir.path()),
        ["fs.img", "link", "m", "tree.tar"],
        "nothing is left beside it"
    );
}

#[test]
fn a_manifest_written_to_the_standard_output_is_the_one_a_file_holds() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let (i, m) = (image.to_str().expect("a text path"), at(&dir, "m"));
    let m = m.to_str().expect("a text path");
    let out = format_with(family, &options, &archive, &["--manifest", m], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let extra = ["--manifest", "-", "--force"];
    let out = format_with(family, &options, &archive, &extra, &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, std::fs::read(m).expect("read"));

    ok(&["extract", i, "--manifest", m, "--force"]);
    assert_eq!(
        ok(&["extract", i, "--manifest", "-"]),
        std::fs::read(m).expect("read")
    );

    // The receipt is the standard output's already, and what reads a file takes one alone.
    let out = format_with(
        family,
        &options,
        &archive,
        &["--manifest", "-", "--json", "--force"],
        &image,
    );
    assert_eq!(code(&out), USAGE);
    let out = format_with(family, &options, &archive, &[], Path::new("-"));
    assert_eq!(code(&out), USAGE);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("./- names a file"), "{said}");
    for argv in [
        &["extract", i, "--check-manifest", "-"][..],
        &["format", "--check-manifest", "-", i],
    ] {
        let out = run(argv);
        assert_eq!(code(&out), USAGE, "{argv:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("./- names a file"), "{argv:?}: {said}");
    }
}

#[test]
fn a_read_is_held_to_a_manifest_another_version_recorded_and_a_format_is_not() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let i = image.to_str().expect("a text path");
    let made = at(&dir, "made");
    let read = at(&dir, "read");
    let (made, read) = (made.to_str().unwrap(), read.to_str().unwrap());
    let out = format_with(family, &options, &archive, &["--manifest", made], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    ok(&["extract", i, "--manifest", read]);
    let amended = |path: &str, from: &str, to: &str| {
        let text = std::fs::read_to_string(path).expect("read the manifest");
        assert!(text.contains(from), "{text}");
        std::fs::write(path, text.replacen(from, to, 1)).expect("write");
    };
    let version = format!("\"ferrosys\":\"{}\"", env!("CARGO_PKG_VERSION"));
    for path in [made, read] {
        amended(path, &version, "\"ferrosys\":\"0.0.0\"");
    }

    let out = run(&["extract", i, "--check-manifest", read]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OK, "{said}");
    assert!(said.contains("recorded by ferrosys 0.0.0"), "{said}");
    let extra = ["--check-manifest", made, "--force"];
    let out = format_with(family, &options, &archive, &extra, &image);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("in 2 lines"), "{said}");

    // The shape is compared either way, and an entry that differs is one still.
    amended(read, "{\"schema\":1,", "{\"schema\":2,");
    let out = run(&["extract", i, "--check-manifest", read]);
    assert_eq!(code(&out), IMAGE_BAD);
    amended(read, "{\"schema\":2,", "{\"schema\":1,");
    amended(read, "\"size\":4", "\"size\":5");
    let out = run(&["extract", i, "--check-manifest", read]);
    assert_eq!(code(&out), IMAGE_BAD);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("in 2 lines"), "{said}");
    assert!(said.contains("recorded by ferrosys 0.0.0"), "{said}");
}

#[test]
fn what_a_recorded_manifest_holds_reaches_a_terminal_escaped() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let i = image.to_str().expect("a text path");
    let made = at(&dir, "made");
    let read = at(&dir, "read");
    let (m, r) = (made.to_str().unwrap(), read.to_str().unwrap());
    let out = format_with(family, &options, &archive, &["--manifest", m], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    ok(&["extract", i, "--manifest", r]);
    // An escape sequence, a C1 control, one that turns the line around, a byte that is no
    // text, and an escape of JSON's own, which reads as the file has it.
    for path in [&made, &read] {
        let mut bytes = std::fs::read(path).expect("read");
        bytes.extend_from_slice("{\"x\":\"\x1b[2J \u{9b}1m \u{202e} \\u001b\\\\ ".as_bytes());
        bytes.extend_from_slice(b"\xff\"}\n");
        std::fs::write(path, bytes).expect("write");
    }
    let extra = ["--check-manifest", m, "--force"];
    for out in [
        format_with(family, &options, &archive, &extra, &image),
        run(&["extract", i, "--check-manifest", r]),
    ] {
        assert_eq!(code(&out), IMAGE_BAD);
        let said = String::from_utf8(out.stderr).expect("text");
        let line = said
            .lines()
            .find(|l| l.starts_with("- {\"x\""))
            .expect("the line is named");
        assert!(
            !line
                .chars()
                .any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)),
            "{line:?}"
        );
        assert!(line.contains("[2J"), "{line:?}");
        assert!(line.contains("\\u001b\\\\ "), "{line:?}");
    }
}

#[test]
fn a_file_that_is_no_manifest_is_refused_before_the_run_begins() {
    let dir = scratch();
    let (family, options, archive) = manifest_inputs(&dir, "fat32", b"box\n");
    let image = at(&dir, "fs.img");
    let i = image.to_str().expect("a text path");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let empty = at(&dir, "empty");
    std::fs::write(&empty, b"").expect("write");
    let fresh = at(&dir, "fresh.img");
    for file in [&empty, &archive, &image] {
        let f = file.to_str().expect("a text path");
        for out in [
            format_with(family, &options, &archive, &["--check-manifest", f], &fresh),
            run(&["extract", i, "--check-manifest", f]),
        ] {
            assert_eq!(code(&out), OPERATIONAL, "{f}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("not a manifest"), "{f}: {said}");
        }
        assert!(!fresh.exists());
    }
}

/// An archive of fifteen directories, each in the one before it, and `links` names of one file
/// in the last. Each name is some 4000 bytes from the root, and its own is a few.
#[cfg(target_os = "linux")]
fn many_long_names_archive(links: usize) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let header = |kind: tar::EntryType, mode: u32| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(0);
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h
    };
    let mut path = PathBuf::new();
    for _ in 0..15 {
        path.push("d".repeat(255));
        let mut h = header(tar::EntryType::Directory, 0o755);
        b.append_data(&mut h, &path, &[][..]).expect("append");
    }
    let file = path.join("0");
    let mut h = header(tar::EntryType::Regular, 0o644);
    b.append_data(&mut h, &file, &[][..]).expect("append");
    for n in 1..links {
        let mut h = header(tar::EntryType::Link, 0o644);
        b.append_link(&mut h, path.join(n.to_string()), &file)
            .expect("append");
    }
    b.into_inner().expect("archive")
}

#[cfg(target_os = "linux")]
#[test]
fn a_manifest_of_any_length_is_recorded_and_checked_in_one_amount_of_memory() {
    // Ten thousand names of one file, each some 4000 bytes from the root, in an image of a few
    // mebibytes: a manifest gives each name and what it links to, eighty megabytes of lines.
    let dir = scratch();
    let archive = at(&dir, "names.tar");
    std::fs::write(&archive, many_long_names_archive(10_000)).expect("write");
    let image = at(&dir, "names.img");
    let i = image.to_str().expect("a text path");
    ok(&[
        "format",
        "-t",
        "ext2",
        "--uuid",
        UUID,
        "--time",
        TIME,
        "--size",
        "4M",
        "--from-tar",
        archive.to_str().expect("a text path"),
        i,
    ]);
    std::fs::remove_file(&archive).expect("remove");
    let held = |argv: &[&str]| {
        Command::new("sh")
            .args(["-c", "ulimit -v 65536 && exec \"$@\"", "sh", FERROSYS])
            .args(argv)
            .output()
            .expect("the shell runs")
    };
    let manifest = at(&dir, "m");
    let m = manifest.to_str().expect("a text path");

    // Held to the budget, which counts the lines: sixteen times the image is less than they
    // take, and the run is refused before a line is written.
    let out = held(&["extract", i, "--manifest", m]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OPERATIONAL, "{said}");
    assert!(said.contains("--max-total-bytes"), "{said}");
    assert!(!manifest.exists());

    let budget = ["--max-total-bytes", "1G"];
    let out = held(&[&["extract", i, "--manifest", m][..], &budget].concat());
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let length = std::fs::metadata(&manifest).expect("the manifest").len();
    assert!(length > 70 << 20, "{length}");
    let out = held(&[&["extract", i, "--check-manifest", m][..], &budget].concat());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OK, "{said}");

    // Held to a manifest that shares no line with it but the first, it names what there is
    // room for and counts the rest.
    std::fs::write(
        &manifest,
        format!("{{\"schema\":1,\"ferrosys\":\"{}\"}}\n", "0.0.0"),
    )
    .expect("write");
    let out = held(&[&["extract", i, "--check-manifest", m][..], &budget].concat());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), IMAGE_BAD, "{said}");
    assert!(said.contains("more of this run's"));
    assert!(out.stderr.len() < 2 << 20, "{}", out.stderr.len());
}

// ---------------------------------------------------------------------------
// extract --list --bodyfile
// ---------------------------------------------------------------------------

/// An archive whose names hold the body file's separator, a newline, and a byte that is not
/// UTF-8, beside a set-user-ID file and a link, each with its own times.
fn bodyfile_archive() -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |path: &[u8], kind: tar::EntryType, mode: u32, body: &[u8], link: &str| {
        let mut records: Vec<(&str, &[u8])> = vec![
            ("path", path),
            ("atime", b"1700000001"),
            ("ctime", b"1700000003"),
        ];
        if !path.is_ascii() {
            records.insert(0, ("hdrcharset", b"BINARY"));
        }
        b.append_pax_extensions(records).expect("pax records");
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(1000);
        h.set_gid(100);
        h.set_mtime(1_700_000_002);
        h.set_size(body.len() as u64);
        if !link.is_empty() {
            h.set_link_name(link).expect("a link name");
        }
        h.set_path(std::ffi::OsStr::from_bytes(b"placeholder"))
            .expect("a name");
        h.set_cksum();
        b.append(&h, body).expect("append");
    };
    add(b"a|b", tar::EntryType::Regular, 0o4755, b"pipe\n", "");
    add(
        b"new\nline",
        tar::EntryType::Regular,
        0o644,
        b"newline\n",
        "",
    );
    add(
        b"bad\xffname",
        tar::EntryType::Regular,
        0o600,
        b"byte\n",
        "",
    );
    add(b"to-a", tar::EntryType::Symlink, 0o777, b"", "a|b");
    drop(add);
    b.into_inner().expect("finish the archive")
}

#[test]
fn a_bodyfile_lists_each_name_as_a_timeline_reads_it() {
    let dir = scratch();
    let archive = at(&dir, "names.tar");
    std::fs::write(&archive, bodyfile_archive()).expect("write");
    let image = at(&dir, "fs.img");
    let out = format_with(
        "ext4",
        &["--uuid", UUID, "--time", TIME, "--size", "64M"],
        &archive,
        &[],
        &image,
    );
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let i = image.to_str().expect("a text path");
    let listed = String::from_utf8(ok(&["extract", i, "--list", "--bodyfile"])).expect("text");
    let lines: Vec<&str> = listed.lines().collect();
    // Every name is one line of eleven fields, its times are the archive's, the change time
    // among them, and the birth time is the one the format took.
    for line in &lines {
        assert_eq!(line.split('|').count(), 11, "{line}");
        assert!(line.starts_with("0|/"), "{line}");
    }
    let named = |name: &str| {
        lines
            .iter()
            .find(|l| l.split('|').nth(1) == Some(name))
            .unwrap_or_else(|| panic!("no {name} in\n{listed}"))
    };
    let pipe = named("/a\\x7cb");
    let fields: Vec<&str> = pipe.split('|').collect();
    assert_eq!(fields[3], "-/-rwsr-xr-x");
    assert_eq!(
        fields[4..10],
        ["1000", "100", "5", "1700000001", "1700000002", "1700000003"]
    );
    assert_ne!(fields[10], "0", "ext4 keeps a birth time: {pipe}");
    named("/new\\x0aline");
    named("/bad\\xffname");
    assert!(named("/to-a").contains("|l/lrwxrwxrwx|"));
    // And `/lost+found`, which a listing names as the format made it.
    named("/lost+found");
    assert_eq!(lines.len(), 5, "{listed}");

    // A FAT volume records no change time, and its column is the format's zero.
    let fat_archive = at(&dir, "tree.tar");
    std::fs::write(&fat_archive, manifest_archive(RECORDED_BODY)).expect("write");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let fat = at(&dir, "fat.img");
    let out = format_with(family, &options, &fat_archive, &[], &fat);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let f = fat.to_str().expect("a text path");
    let listed = String::from_utf8(ok(&["extract", f, "--list", "--bodyfile"])).expect("text");
    let file = listed
        .lines()
        .find(|l| l.starts_with("0|/etc/hostname|"))
        .unwrap_or_else(|| panic!("{listed}"));
    let fields: Vec<&str> = file.split('|').collect();
    assert_eq!(fields[2], "0", "FAT numbers no node: {file}");
    assert_eq!(fields[9], "0", "FAT records no change time: {file}");
    assert_eq!(fields[8], TIME, "{file}");

    // The help names the escape a `|` is written as.
    let help = String::from_utf8(ok(&["extract", "--help"])).expect("text");
    assert!(help.contains("a `|` in one as \\x7c"), "{help}");

    // A form of a listing, and one of its forms.
    assert_eq!(code(&run(&["extract", i, "--bodyfile"])), USAGE);
    assert_eq!(
        code(&run(&["extract", i, "--list", "--json", "--bodyfile"])),
        USAGE
    );
    assert_eq!(
        code(&run(&["extract", i, "--stat", "/a|b", "--bodyfile"])),
        USAGE
    );
}

#[test]
fn a_bodyfile_names_each_entry_with_a_time_before_1970() {
    let dir = scratch();
    // Twenty files with every time before the epoch, one with its modification time alone, one at
    // the epoch itself and one after it.
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |name: &str, mtime: &[u8], others: &[u8]| {
        b.append_pax_extensions([("mtime", mtime), ("atime", others), ("ctime", others)])
            .expect("pax records");
        let mut h = tar::Header::new_ustar();
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_mode(0o644);
        h.set_size(0);
        h.set_path(name).expect("a name");
        h.set_cksum();
        b.append(&h, &b""[..]).expect("append");
    };
    add("a|forged", b"-86400", TIME.as_bytes());
    add("at-the-epoch", b"0", b"0");
    for n in 10..30 {
        add(&format!("early-{n}"), b"-86400", b"-1");
    }
    add("sound", TIME.as_bytes(), TIME.as_bytes());
    let archive = at(&dir, "early.tar");
    std::fs::write(&archive, b.into_inner().expect("finish")).expect("write");
    let image = at(&dir, "fs.img");
    let options = ["--uuid", UUID, "--time", TIME, "--size", "64M"];
    let out = format_with("ext4", &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let i = image.to_str().expect("a text path");

    let out = run(&["extract", i, "--list", "--bodyfile"]);
    // What a timeline tool leaves out is nothing wrong with the image or the read.
    assert_eq!(code(&out), OK);
    let listed = String::from_utf8(out.stdout).expect("text");
    assert!(
        listed.contains(&format!("|{TIME}|-86400|{TIME}|")),
        "{listed}"
    );
    assert_eq!(listed.matches("|-1|-86400|-1|").count(), 20, "{listed}");
    let said = String::from_utf8(out.stderr).expect("text");
    let named: Vec<&str> = said.lines().filter(|l| l.contains("before 1970")).collect();
    assert_eq!(
        named[0],
        "ferrosys: /a|forged: mtime, crtime before 1970, which mactime leaves out of a timeline"
    );
    assert_eq!(
        named[1],
        "ferrosys: /early-10: atime, mtime, ctime, crtime before 1970, which mactime leaves out of a \
         timeline"
    );
    // Sixteen are named, and the rest are counted.
    assert_eq!(named.len(), 17, "{said}");
    assert_eq!(
        named[16],
        "ferrosys: and 5 more entries with a time before 1970"
    );

    // The other forms of a listing give every time, and nothing reads them short.
    for form in [&["--list"][..], &["--list", "--json"]] {
        let out = run(&[&["extract", i], form].concat());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("1970"));
    }
}

// ---------------------------------------------------------------------------
// --digest
// ---------------------------------------------------------------------------

/// The digest of `bytes` by `algorithm`, as lowercase hex.
fn digest_hex(algorithm: ferrosys::DigestAlgorithm, bytes: &[u8]) -> String {
    let mut digest = ferrosys::Digest::new(algorithm);
    digest.write_all(bytes).expect("a digest takes every write");
    ferrosys::hex(&digest.finish())
}

/// The MD5 of `bytes`, as lowercase hex.
fn md5_hex(bytes: &[u8]) -> String {
    digest_hex(ferrosys::DigestAlgorithm::Md5, bytes)
}

/// The first field of the body file line in `listed` naming `name`.
fn body_sum<'a>(listed: &'a str, name: &str) -> &'a str {
    listed
        .lines()
        .map(|line| line.split('|').collect::<Vec<_>>())
        .find(|fields| fields[1] == name)
        .unwrap_or_else(|| panic!("no {name} in\n{listed}"))[0]
}

#[test]
fn a_manifest_and_an_image_are_the_same_on_any_number_of_threads() {
    // A file long enough to be digested on several threads, whose image is too.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let long: Vec<u8> = (0..3_000_001u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(&archive, manifest_archive(&long)).expect("write");
    let sha256 = (
        "btrfs",
        vec!["--fsid", UUID, "--time", TIME, "--size", "256M"],
    );
    let summed = [("btrfs", [&sha256.1[..], &["--checksum", "sha256"]].concat())];
    for (family, options) in every_family().into_iter().chain(summed) {
        let (made, read) = (at(&dir, "made"), at(&dir, "read"));
        let m = made.to_str().expect("a text path");
        let r = read.to_str().expect("a text path");
        let image = at(&dir, "fs.img");
        let i = image.to_str().expect("a text path");
        for (threads, manifest) in [("1", "--manifest"), ("4", "--check-manifest")] {
            let extra = [
                "--force",
                "--digest",
                "md5",
                "--threads",
                threads,
                manifest,
                m,
            ];
            let extra = match manifest {
                "--manifest" => &extra[..],
                _ => &extra[1..],
            };
            let _ = std::fs::remove_file(&image);
            let out = format_with(family, &options, &archive, extra, &image);
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(code(&out), OK, "{family}, {threads} threads: {said}");
        }
        let digest = ["--digest", "md5", "--threads"];
        ok(&[
            &["extract", i, "--force", "--manifest", r][..],
            &digest,
            &["4"],
        ]
        .concat());
        ok(&[&["extract", i, "--check-manifest", r][..], &digest, &["1"]].concat());
        // How many there were decides nothing of either, so neither records it.
        for manifest in [&made, &read] {
            let text = std::fs::read_to_string(manifest).expect("read the manifest");
            assert!(!text.contains("--threads"), "{family}: {text}");
        }
    }
}

#[test]
fn a_manifest_records_each_digest_asked_for_beside_the_sha256() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    // What CPython's `hashlib` gives for the file.
    let content = "\"sha256\":\"9d8f48dbb150f0403fe850ddeace30e2844a311d05e9bd232c7a0e99388773d1\",\
                   \"sha1\":\"b62a974035b128f4005ffc66a8d62d585725378d\",\
                   \"md5\":\"19a86833023ec6d40d08fad62097ae5b\"";
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let i = image.to_str().expect("a text path");
        let made = at(&dir, &format!("{family}.made"));
        let m = made.to_str().expect("a text path");
        let read = at(&dir, &format!("{family}.read"));
        let r = read.to_str().expect("a text path");
        let digests = ["--digest", "md5,sha1"];
        let extra = [&digests[..], &["--manifest", m]].concat();
        let out = format_with(family, &options, &archive, &extra, &image);
        assert_eq!(
            code(&out),
            OK,
            "{family}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        ok(&["extract", i, "--digest", "md5,sha1", "--manifest", r]);

        // Both ends record the image and the file by all three.
        let bytes = std::fs::read(&image).expect("read the image");
        let whole = format!(
            "{{\"image\":{{\"bytes\":{},\"sha256\":\"{}\",\"sha1\":\"{}\",\"md5\":\"{}\"}}}}",
            bytes.len(),
            sha256_hex(&bytes),
            digest_hex(ferrosys::DigestAlgorithm::Sha1, &bytes),
            md5_hex(&bytes),
        );
        for path in [&made, &read] {
            let text = std::fs::read_to_string(path).expect("read the manifest");
            assert!(text.lines().any(|line| line == whole), "{family}:\n{text}");
            assert!(text.contains(content), "{family}:\n{text}");
            assert!(
                text.lines()
                    .nth(1)
                    .expect("a line")
                    .contains("\"--digest\",\"md5,sha1\""),
                "{family}: the request is recorded:\n{text}"
            );
        }

        // A later read taking the same digests is held to it, and one taking none differs in
        // every line that records a digest and in no other but the arguments.
        ok(&["extract", i, "--digest", "md5,sha1", "--check-manifest", r]);
        let out = run(&["extract", i, "--check-manifest", r]);
        assert_eq!(code(&out), IMAGE_BAD, "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("in 6 lines"), "{family}: {said}");
    }
}

#[test]
fn a_bodyfile_holds_the_md5_of_each_file_where_one_is_asked_for() {
    let dir = scratch();
    let archive = write_archive(&dir);
    for (family, options) in every_family() {
        if matches!(family, "fat32" | "exfat") {
            continue;
        }
        let image = at(&dir, &format!("{family}.img"));
        let out = format_with(family, &options, &archive, &[], &image);
        assert_eq!(code(&out), OK, "{family}");
        let i = image.to_str().expect("a text path");
        let list = ["extract", i, "--list", "--bodyfile"];
        let plain = String::from_utf8(ok(&list)).expect("text");
        let summed = [&list[..], &["--digest", "md5"]].concat();
        let summed = String::from_utf8(ok(&summed)).expect("text");
        assert_eq!(plain.lines().count(), summed.lines().count(), "{family}");
        let mut files = 0;
        for (without, with) in plain.lines().zip(summed.lines()) {
            // The first field is the one that differs, and it holds the MD5 of what the name
            // reads as: a file under each of its names, and nothing else.
            let (_, rest) = without.split_once('|').expect("a field");
            let (sum, same) = with.split_once('|').expect("a field");
            assert_eq!(rest, same, "{family}");
            let fields: Vec<&str> = with.split('|').collect();
            if fields[3].starts_with("-/") {
                files += 1;
                let content = ok(&["extract", i, "--cat", fields[1]]);
                assert_eq!(sum, md5_hex(&content), "{family}: {with}");
            } else {
                assert_eq!(sum, "0", "{family}: {with}");
            }
        }
        assert!(files > 1, "{family}: the tree holds files\n{summed}");

        // The names of one inode alone read the one file.
        let number = number_of(i, "/etc/hostname");
        let listed = String::from_utf8(ok(&[
            "extract",
            "--list-inode",
            &number,
            "--bodyfile",
            "--digest=md5",
            i,
        ]))
        .expect("text");
        assert_eq!(listed.lines().count(), 2, "{family}: {listed}");
        for line in listed.lines() {
            assert!(summed.lines().any(|l| l == line), "{family}: {line}");
        }
    }
}

#[test]
fn a_bodyfile_holding_md5s_is_held_to_the_bounds_on_what_a_run_reads() {
    // One file of five bytes under two names is read once, so it is five bytes of the budget.
    let dir = scratch();
    let archive = at(&dir, "linked.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |name: &str, kind: tar::EntryType, body: &[u8], link: &str| {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(body.len() as u64);
        if !link.is_empty() {
            h.set_link_name(link).expect("a link name");
        }
        h.set_path(name).expect("a name");
        h.set_cksum();
        b.append(&h, body).expect("append");
    };
    add("one", tar::EntryType::Regular, b"five\n", "");
    add("two", tar::EntryType::Link, b"", "one");
    std::fs::write(&archive, b.into_inner().expect("finish")).expect("write");
    let image = at(&dir, "fs.img");
    let out = format_with(
        "ext4",
        &["--uuid", UUID, "--time", TIME, "--size", "64M"],
        &archive,
        &[],
        &image,
    );
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let i = image.to_str().expect("a text path");
    let list = ["extract", i, "--list", "--bodyfile", "--digest", "md5"];
    let listed =
        String::from_utf8(ok(&[&list[..], &["--max-total-bytes", "5"]].concat())).expect("text");
    let sum = md5_hex(b"five\n");
    assert_eq!(body_sum(&listed, "/one"), sum);
    assert_eq!(body_sum(&listed, "/two"), sum);
    for bound in ["--max-total-bytes", "--max-file-bytes"] {
        let out = run(&[&list[..], &[bound, "4"]].concat());
        assert_eq!(code(&out), OPERATIONAL, "{bound}");
        assert!(out.stdout.is_empty(), "{bound}: nothing is listed");
    }
    // A listing that reads no file has no such sum.
    assert_eq!(
        code(&run(&[&list[..4], &["--max-total-bytes", "5"]].concat())),
        USAGE
    );
}

#[test]
fn a_bodyfile_names_a_file_whose_md5_was_taken_past_a_deviation() {
    let dir = scratch();
    let image = btrfs_written(&dir, "damaged.img");
    change_a_byte_of_the_large_file(&image);
    let i = image.to_str().expect("a text path");
    let list = ["extract", i, "--list", "--bodyfile", "--digest", "md5"];
    let out = run(&[&list[..], &["--strict"]].concat());
    assert_eq!(code(&out), IMAGE_BAD);
    // Without the MD5s no file is read, so there is nothing to go past.
    ok(&list[..4]);
    let out = run(&list);
    assert_eq!(code(&out), DEVIATED);
    let said = String::from_utf8_lossy(&out.stderr);
    let past = ": read on past what --strict refuses";
    let named: Vec<&str> = said
        .lines()
        .filter_map(|line| line.strip_prefix("ferrosys: ")?.strip_suffix(past))
        .collect();
    assert_eq!(named.len(), 1, "{said}");
    // It is the MD5 of the bytes an extraction writes.
    let written = run(&["extract", i, "--cat", named[0]]);
    assert_eq!(code(&written), DEVIATED);
    let listed = String::from_utf8(out.stdout).expect("text");
    assert_eq!(body_sum(&listed, named[0]), md5_hex(&written.stdout));
}

#[test]
fn a_digest_is_asked_of_a_run_that_records_one() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let i = image.to_str().expect("a text path");
    let make = ["format", "--size", "16M", "--uuid", UUID, "--time", TIME];
    let refused = |argv: &[&str], says: &str| {
        let out = run(argv);
        assert_eq!(code(&out), USAGE, "{argv:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains(says), "{argv:?}: {said}");
    };
    refused(
        &[&make[..], &["--digest", "md5", i]].concat(),
        "--digest names what --manifest or --check-manifest records",
    );
    for mode in [&["--list"][..], &["--list", "--json"], &["--cat", "/f"]] {
        refused(
            &[&["extract", i, "--digest", "md5"], mode].concat(),
            "--digest names what --manifest, --check-manifest or --list --bodyfile records",
        );
    }
    for digests in ["sha256", "md5,sha1"] {
        refused(
            &["extract", i, "--list", "--bodyfile", "--digest", digests],
            "--bodyfile takes --digest md5",
        );
    }
    for digests in ["", "md5,", "crc32", "MD5"] {
        refused(
            &["extract", i, "--manifest", "m", "--digest", digests],
            "sha256, sha1, md5",
        );
    }
}

// ---------------------------------------------------------------------------
// extract --deleted
// ---------------------------------------------------------------------------

/// The populator's `write` fill: the little-endian 32-bit counter `j + seed` at offset `4 * j`,
/// a trailing partial word truncated.
fn populated_bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32 / 4 + seed) >> (8 * (i % 4))) as u8)
        .collect()
}

/// Run the exFAT populator over `image` with `script` on its standard input.
fn populate_exfat(image: &Path, script: &str) {
    let mut child = tool("exfat-populate")
        .arg(image)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn exfat-populate");
    child
        .stdin
        .as_mut()
        .expect("the populator's standard input")
        .write_all(script.as_bytes())
        .expect("write the script");
    let filled = child.wait_with_output().expect("wait for exfat-populate");
    assert!(
        filled.status.success(),
        "the populator failed: {}",
        String::from_utf8_lossy(&filled.stderr)
    );
}

#[test]
fn extract_deleted_reads_back_what_an_exfat_volume_deleted() {
    // Every form `--deleted` takes, over a volume a foreign implementation wrote and deleted
    // from: a file in the root, and a directory with a file in it.
    if !available("mkfs.exfat") || !available("exfat-populate") {
        return;
    }
    let dir = scratch();
    let image = at(&dir, "deleted.img");
    std::fs::File::create(&image)
        .and_then(|f| f.set_len(32 << 20))
        .expect("size the image");
    let out = tool("mkfs.exfat").arg(&image).output().expect("spawn");
    assert!(out.status.success(), "mkfs.exfat failed");
    populate_exfat(
        &image,
        "write /keep.txt 100 1\nmkdir /Gone_Dir\nwrite /Gone_Dir/inside.bin 5000 2\n\
         write /gone.txt 3000 3\nunlink /gone.txt\nunlink /Gone_Dir/inside.bin\n\
         rmdir /Gone_Dir\n",
    );
    let i = image.to_str().expect("a text path");

    let listed = String::from_utf8(ok(&["extract", i, "--list", "--deleted"])).expect("text");
    for name in ["/gone.txt ", "/Gone_Dir ", "/Gone_Dir/inside.bin "] {
        let line = listed
            .lines()
            .find(|l| l.contains(name))
            .unwrap_or_else(|| panic!("no {name} in\n{listed}"));
        assert!(line.contains("(deleted: slot "), "{line}");
        assert!(line.contains(", declared, "), "{line}");
    }
    assert!(
        !listed.contains("/keep.txt"),
        "a live file is no deleted one:\n{listed}"
    );
    assert_eq!(listed.lines().count(), 3, "{listed}");

    let json =
        String::from_utf8(ok(&["extract", i, "--list", "--json", "--deleted"])).expect("text");
    assert_eq!(json.matches("\"deleted\":{\"slot\":").count(), 3, "{json}");
    assert_eq!(json.matches("\"intact\":true").count(), 3, "{json}");
    assert_eq!(json.matches("\"deleted_directory\":").count(), 1, "{json}");

    let body =
        String::from_utf8(ok(&["extract", i, "--list", "--bodyfile", "--deleted"])).expect("text");
    for line in body.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields.len(), 11, "{line}");
        assert!(fields[1].ends_with(" (deleted)"), "{line}");
    }
    // Each deleted file by the MD5 of what its clusters hold, which is what an extraction writes.
    let list = ["extract", i, "--list", "--bodyfile", "--deleted"];
    let summed = String::from_utf8(ok(&[&list[..], &["--digest", "md5"]].concat())).expect("text");
    for (name, sum) in [
        ("/gone.txt (deleted)", md5_hex(&populated_bytes(3000, 3))),
        (
            "/Gone_Dir/inside.bin (deleted)",
            md5_hex(&populated_bytes(5000, 2)),
        ),
        ("/Gone_Dir (deleted)", "0".to_string()),
    ] {
        assert_eq!(body_sum(&summed, name), sum, "{name}");
    }

    let archive = ok(&["extract", i, "--to-tar", "-", "--deleted"]);
    let mut members = std::collections::BTreeMap::new();
    for entry in tar::Archive::new(&archive[..]).entries().expect("entries") {
        let mut entry = entry.expect("an entry");
        let path = entry.path().expect("a path").display().to_string();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut body).expect("read a member");
        members.insert(path, body);
    }
    assert_eq!(
        members.keys().map(String::as_str).collect::<Vec<_>>(),
        ["./", "./Gone_Dir/", "./Gone_Dir/inside.bin", "./gone.txt"],
        "the archive holds what was deleted and nothing live"
    );
    assert!(members["./gone.txt"] == populated_bytes(3000, 3));
    assert!(members["./Gone_Dir/inside.bin"] == populated_bytes(5000, 2));

    let manifest = at(&dir, "deleted.jsonl");
    let m = manifest.to_str().expect("a text path");
    ok(&["extract", i, "--deleted", "--manifest", m]);
    ok(&["extract", i, "--deleted", "--check-manifest", m]);
    let recorded = std::fs::read_to_string(&manifest).expect("read the manifest");
    assert!(
        recorded.contains("\"arguments\":[\"--deleted\"]"),
        "{recorded}"
    );
}

#[test]
fn a_fat_name_whose_first_byte_is_lost_is_written_under_one_its_directory_does_not_hold() {
    // Two 8.3 names that differ only in their first byte are one name once a deletion mark is
    // over both, and an extraction writes the second under its slot. The mark alone is
    // written here, as a deleting driver writes it: the chains stay allocated, so each run is
    // read as it is and reported as not free.
    let dir = scratch();
    let archive = at(&dir, "two.tar");
    let mut b = tar::Builder::new(Vec::new());
    for (name, body) in [
        ("AB.TXT", &b"first file\n"[..]),
        ("XB.TXT", b"second file, longer\n"),
    ] {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(body.len() as u64);
        h.set_path(name).expect("a name");
        h.set_cksum();
        b.append(&h, body).expect("append");
    }
    std::fs::write(&archive, b.into_inner().expect("finish")).expect("write");
    let image = at(&dir, "fat.img");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let mut bytes = std::fs::read(&image).expect("read the image");
    for field in [b"AB      TXT", b"XB      TXT"] {
        let at = bytes
            .windows(11)
            .position(|w| w == field)
            .expect("the short entry");
        bytes[at] = 0xE5;
    }
    std::fs::write(&image, &bytes).expect("write the image");
    let i = image.to_str().expect("a text path");

    let listed = String::from_utf8(ok(&["extract", i, "--list", "--deleted"])).expect("text");
    assert_eq!(
        listed.matches("/?B.TXT (deleted: slot ").count(),
        2,
        "{listed}"
    );
    assert_eq!(listed.matches("first byte lost").count(), 2, "{listed}");
    assert_eq!(listed.matches(", 0 of 1 free").count(), 2, "{listed}");

    let out = run(&["extract", i, "--to-tar", "-", "--deleted"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        code(&out),
        DEVIATED,
        "neither file's cluster is free: {said}"
    );
    assert!(said.contains("/?B.TXT is written as /?B.TXT~"), "{said}");
    assert!(
        said.contains("another deleted entry of that name"),
        "{said}"
    );
    assert_eq!(said.matches("1 of its 1 clusters").count(), 2, "{said}");
    let mut members = Vec::new();
    for entry in tar::Archive::new(&out.stdout[..])
        .entries()
        .expect("entries")
    {
        let mut entry = entry.expect("an entry");
        let path = entry.path().expect("a path").display().to_string();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut body).expect("read a member");
        members.push((path, body));
    }
    assert_eq!(members.len(), 3, "the root and two files: {members:?}");
    assert_eq!(
        members[1],
        ("./?B.TXT".to_string(), b"first file\n".to_vec())
    );
    assert!(members[2].0.starts_with("./?B.TXT~"), "{members:?}");
    assert_eq!(members[2].1, b"second file, longer\n");

    // `--deleted` reads every deleted entry and names no path, and is a question of the two
    // families whose directory entry is a file's whole record.
    assert_eq!(
        code(&run(&["extract", i, "--deleted", "--cat", "/x"])),
        USAGE
    );
    let ext = at(&dir, "ext.img");
    let out = format(&ext, "16M", None);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&[
        "extract",
        ext.to_str().expect("a text path"),
        "--list",
        "--deleted",
    ]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--deleted does not apply to an ext"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn extract_unreached_reads_what_a_lost_directory_held() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "whole.img");
    assert_eq!(code(&format(&image, "32M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");

    // On a sound filesystem there is nothing to read, and that is said.
    let out = run(&["extract", i, "--unreached", "--to-tar", "-"]);
    assert_eq!(code(&out), OK);
    let said = String::from_utf8_lossy(&out.stderr);
    // The root, and each inode a path leads to, a hard link's names leading to one.
    let whole = String::from_utf8(ok(&["extract", i, "--list", "--json"])).expect("text");
    let numbers: std::collections::HashSet<&str> = whole
        .split(r#""inode":"#)
        .skip(1)
        .filter_map(|rest| rest.split(',').next())
        .collect();
    let inodes = 1 + numbers.len();
    assert!(
        said.contains(&format!(
            "each of the {inodes} inodes in use whose record holds has a path that reaches it"
        )),
        "{said}"
    );

    // With every inode lost there is nothing to read either, and that is said as what it is.
    let mut bytes = std::fs::read(&image).expect("read the image");
    let table = inode_table_offset(&bytes);
    let count = u32::from_le_bytes(bytes[1024..1028].try_into().expect("four bytes"));
    bytes[table..table + count as usize * 256].fill(0xee);
    let none = at(&dir, "none.img");
    std::fs::write(&none, bytes).expect("write");
    let n = none.to_str().expect("a text path");
    let out = run(&["extract", n, "--unreached", "--list"]);
    assert_eq!(code(&out), DEVIATED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("no inode in use has a record that holds, so no file can be found this way"),
        "{said}"
    );
    assert!(!said.contains("has a path"), "{said}");
    let out = run(&["extract", n, "--unreached", "--list", "--json"]);
    let json = String::from_utf8(out.stdout).expect("text");
    assert!(json.contains(r#""held":0,"unread":"#), "{json}");

    // What the whole filesystem says is in it, each by its path and by its number.
    let whole = String::from_utf8(ok(&["extract", i, "--list"])).expect("text");
    let whole: Vec<&str> = whole.lines().collect();
    let mut numbers = std::collections::HashMap::new();
    let mut number = |path: &str| {
        if let Some(number) = numbers.get(path) {
            return String::clone(number);
        }
        let json = ok(&["extract", i, "--stat", path, "--json"]);
        let json = String::from_utf8(json).expect("text");
        let (_, rest) = json.split_once(r#""inode":"#).expect("a number");
        let (number, _) = rest.split_once(',').expect("a field after it");
        numbers.insert(path.to_string(), number.to_string());
        number.to_string()
    };
    let path_of = |row: &str| {
        let at = row.find(" /").expect("a path") + 1;
        let end = row[at..].find(" -> ").map_or(row.len(), |to| at + to);
        row[at..end].to_string()
    };

    // The root's inode lost: every name is still there, below the number of the first one.
    let mut bytes = std::fs::read(&image).expect("read the image");
    let root = inode_table_offset(&bytes) + 256;
    bytes[root..root + 256].fill(0xee);
    let lost = at(&dir, "lost.img");
    std::fs::write(&lost, bytes).expect("write");
    let l = lost.to_str().expect("a text path");
    let out = run(&["extract", l, "--unreached", "--list"]);
    assert_eq!(code(&out), DEVIATED);
    let listed = String::from_utf8(out.stdout).expect("text");
    let mut expected = Vec::new();
    for row in &whole {
        let path = path_of(row);
        let top = path[1..].split('/').next().expect("a name");
        let numbered = format!("/#{}{}", number(&format!("/{top}")), &path[1 + top.len()..]);
        let mut row = row.replacen(&path, &numbered, 1);
        if path[1..] == *top {
            row += " (unreached";
            if row.starts_with('d') {
                row += "; was in the root";
            }
            row.push(')');
        }
        expected.push(row);
    }
    let mut rows: Vec<&str> = listed.lines().collect();
    rows.sort_unstable();
    expected.sort_unstable();
    assert_eq!(rows, expected);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("1 inode may have been in use"), "{said}");
    assert!(
        !said.contains("was not checked"),
        "a listing reads none: {said}"
    );

    // One file by its path in the tree, and its record, as the whole filesystem gives them.
    let file = whole
        .iter()
        .filter(|row| row.starts_with('-'))
        .map(|row| path_of(row))
        .find(|path| path[1..].contains('/'))
        .expect("a file in a directory");
    let top = file[1..].split('/').next().expect("a name");
    let there = format!("/#{}{}", number(&format!("/{top}")), &file[1 + top.len()..]);
    let out = run(&["extract", l, "--unreached", "--cat", &there]);
    assert_eq!(code(&out), DEVIATED);
    assert!(out.stdout == ok(&["extract", i, "--cat", &file]));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("whether these files' blocks were overwritten was not checked"),
        "{said}"
    );
    let out = run(&["extract", l, "--unreached", "--stat", &there, "--json"]);
    let stat = String::from_utf8(out.stdout).expect("text");
    assert!(
        stat.contains(&format!(r#""inode":{},"#, number(&file))),
        "{stat}"
    );

    // The root is this tree's own, and is recorded as the caller says.
    let assumed = ["--assume-owner", "7:8", "--assume-modes", "600:711"];
    let root = ["extract", l, "--unreached", "--stat", "/", "--json"];
    let out = run(&[&root[..], &assumed].concat());
    let stat = String::from_utf8(out.stdout).expect("text");
    for field in [r#""mode_octal":"0711""#, r#""uid":7,"#, r#""gid":8,"#] {
        assert!(stat.contains(field), "{field}: {stat}");
    }

    // A manifest of the tree, held to by a second run, and the document's own account.
    let manifest = at(&dir, "unreached.jsonl");
    let m = manifest.to_str().expect("a text path");
    assert_eq!(
        code(&run(&["extract", l, "--unreached", "--manifest", m])),
        DEVIATED
    );
    assert_eq!(
        code(&run(&["extract", l, "--unreached", "--check-manifest", m])),
        DEVIATED
    );
    let recorded = std::fs::read_to_string(&manifest).expect("read the manifest");
    assert!(
        recorded.contains(r#""arguments":["--unreached"]"#),
        "{recorded}"
    );
    assert!(
        recorded.contains(r#""unreached":{"parent":2,"marked_in_use":true}"#),
        "{recorded}"
    );
    let out = run(&["extract", l, "--unreached", "--list", "--json"]);
    let json = String::from_utf8(out.stdout).expect("text");
    assert!(json.contains(r#""unread":1,"unlinked":0"#), "{json}");

    // `--strict` refuses the damage, and what the option does not go with is refused.
    let out = run(&["extract", l, "--unreached", "--list", "--strict"]);
    assert_eq!(code(&out), IMAGE_BAD);
    for argv in [
        &["--unreached", "--deleted", "--list"][..],
        &["--unreached", "--cat-inode", "12"],
        &["--unreached", "--stat-inode", "12"],
        &["--unreached", "--list-inode", "12"],
    ] {
        assert_eq!(
            code(&run(&[&["extract", l], argv].concat())),
            USAGE,
            "{argv:?}"
        );
    }
    let fat = at(&dir, "fat.img");
    let f = fat.to_str().expect("a text path");
    ok(&[
        "format",
        "-t",
        "fat16",
        "--size",
        "16M",
        "--volume-id",
        "1234-5678",
        "--time",
        TIME,
        f,
    ]);
    let out = run(&["extract", f, "--unreached", "--list"]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--unreached does not apply to a fat"),
        "{said}"
    );
}

#[test]
fn extract_lost_names_lists_what_directories_held_where_every_inode_is_lost() {
    let dir = scratch();
    let archive = write_archive(&dir);
    let image = at(&dir, "whole.img");
    assert_eq!(code(&format(&image, "32M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");

    // On a sound filesystem there is nothing to find, under either policy, and that is said.
    for strict in [&[][..], &["--strict"]] {
        let out = run(&[&["extract", i, "--lost-names"], strict].concat());
        assert_eq!(code(&out), OK);
        assert!(out.stdout.is_empty());
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("which no inode in use leads to, holds a directory's names"),
            "{said}"
        );
    }

    // Each path of the whole filesystem, as its name, its inode, and its directory's.
    let listed = String::from_utf8(ok(&["extract", i, "--list", "--json"])).expect("text");
    let listed: serde_json::Value = serde_json::from_str(&listed).expect("a document");
    let listed = listed["entries"].as_array().expect("entries");
    let mut numbers = std::collections::HashMap::from([("", 2)]);
    for entry in listed {
        let path = entry["path"].as_str().expect("a path");
        numbers.insert(path, entry["inode"].as_u64().expect("a number"));
    }
    let up = |path: &str| {
        path.rsplit_once('/')
            .expect("an absolute path")
            .0
            .to_string()
    };
    let mut expected: Vec<(String, u64, String, u64, u64)> = listed
        .iter()
        .map(|entry| {
            let path = entry["path"].as_str().expect("a path");
            let (above, name) = path.rsplit_once('/').expect("an absolute path");
            let parent = if above.is_empty() {
                2
            } else {
                numbers[&*up(above)]
            };
            (
                name.to_string(),
                numbers[path],
                entry["type"].as_str().expect("a type").to_string(),
                numbers[above],
                parent,
            )
        })
        .collect();
    expected.sort_unstable();

    let mut bytes = std::fs::read(&image).expect("read the image");
    let table = inode_table_offset(&bytes);
    let count = u32::from_le_bytes(bytes[1024..1028].try_into().expect("four bytes"));
    bytes[table..table + count as usize * 256].fill(0xee);
    let lost = at(&dir, "lost.img");
    std::fs::write(&lost, bytes).expect("write");
    let l = lost.to_str().expect("a text path");
    let out = run(&["extract", l, "--lost-names", "--json"]);
    assert_eq!(code(&out), DEVIATED);
    let found: serde_json::Value = serde_json::from_slice(&out.stdout).expect("a document");
    let names = found["names"].as_array().expect("names");
    let mut said: Vec<(String, u64, String, u64, u64)> = names
        .iter()
        .map(|name| {
            assert_eq!(name["inode_holds"], false);
            assert_eq!(name["marked_in_use"], true);
            (
                name["name"].as_str().expect("a name").to_string(),
                name["inode"].as_u64().expect("a number"),
                name["type"].as_str().expect("a type").to_string(),
                name["directory"].as_u64().expect("a number"),
                name["parent"].as_u64().expect("a number"),
            )
        })
        .collect();
    said.sort_unstable();
    assert_eq!(said, expected);
    assert_eq!(found["lenient"], true);
    assert_eq!(found["unsearched"], 0);
    assert!(found["searched"].as_u64().expect("a count") > 0);

    // The same by lines, and what is said of them all.
    let out = run(&["extract", l, "--lost-names"]);
    assert_eq!(code(&out), DEVIATED);
    let rows = String::from_utf8(out.stdout).expect("text");
    assert_eq!(rows.lines().count(), expected.len());
    let row = |name: &str| {
        let at = names.iter().find(|n| n["name"] == name).expect("the name");
        let place = match (at["directory"].as_u64(), at["parent"].as_u64()) {
            (Some(2), _) => "in the root".to_string(),
            (Some(own), Some(2)) => format!("in inode {own}, which was in the root"),
            (Some(own), Some(up)) => format!("in inode {own}, which was in inode {up}"),
            other => panic!("{other:?}"),
        };
        format!(
            "{:>10} {:<12} {name} ({place}; block {})",
            at["inode"].as_u64().expect("a number"),
            at["type"].as_str().expect("a type"),
            at["block"]
        )
    };
    for (name, ..) in &expected {
        let row = row(name);
        assert!(rows.lines().any(|line| line == row), "{row} in {rows}");
    }
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(&format!("{} names in ", expected.len())),
        "{said}"
    );
    assert!(said.contains("the names were not checked"), "{said}");

    // Every block in the list, and none is searched.
    let list = at(&dir, "bad.txt");
    std::fs::write(&list, format!("0 {} unread\n", u64::MAX)).expect("write");
    let list = list.to_str().expect("a text path");
    let out = run(&["extract", l, "--lost-names", "--bad-ranges", list]);
    assert_eq!(code(&out), DEVIATED);
    assert!(out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("blocks were not searched"), "{said}");

    // `--strict` refuses the damage, and another family has no such blocks.
    let out = run(&["extract", l, "--lost-names", "--strict"]);
    assert_eq!(code(&out), IMAGE_BAD);
    let fat = at(&dir, "fat.img");
    let f = fat.to_str().expect("a text path");
    let id = ["--volume-id", "1234-5678", "--time", TIME, f];
    ok(&[&["format", "-t", "fat16", "--size", "16M"][..], &id].concat());
    let out = run(&["extract", f, "--lost-names"]);
    assert_eq!(code(&out), OPERATIONAL);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("--lost-names does not apply to a fat"),
        "{said}"
    );
}

/// A FAT32 volume, with where its tables and its clusters are, for a case that marks entries
/// deleted and moves what they name.
struct Fat32 {
    bytes: Vec<u8>,
    /// Where each copy of the table begins.
    tables: Vec<usize>,
    /// The volume's last cluster.
    last: u32,
}

impl Fat32 {
    /// The volume `image` holds, its geometry read from its boot sector.
    fn read(image: &Path) -> Self {
        let bytes = std::fs::read(image).expect("read the image");
        let u16_at = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
        let u32_at = |at: usize| {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes")) as usize
        };
        let (sector, per_cluster) = (u16_at(11), usize::from(bytes[13]));
        let (reserved, copies) = (u16_at(14), usize::from(bytes[16]));
        let (sectors, table) = (u32_at(32), u32_at(36));
        let clusters = (sectors - reserved - copies * table) / per_cluster;
        Self {
            tables: (0..copies)
                .map(|copy| (reserved + copy * table) * sector)
                .collect(),
            last: clusters as u32 + 1,
            bytes,
        }
    }

    /// Where the entry of the short name field `name` is.
    fn entry(&self, name: &[u8; 11]) -> usize {
        self.bytes
            .windows(11)
            .position(|w| w == name)
            .expect("the short entry")
    }

    /// The first cluster the entry at `at` names.
    fn first(&self, at: usize) -> u32 {
        let half = |at: usize| u32::from(u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]]));
        half(at + 20) << 16 | half(at + 26)
    }

    /// Name `first` as the first cluster of the entry at `at`.
    fn begin(&mut self, at: usize, first: u32) {
        let [a, b, c, d] = first.to_le_bytes();
        self.bytes[at + 20..at + 22].copy_from_slice(&[c, d]);
        self.bytes[at + 26..at + 28].copy_from_slice(&[a, b]);
    }

    /// Mark the entry at `at` deleted, and free the `clusters` clusters from `first`.
    fn delete(&mut self, at: usize, first: u32, clusters: u32) {
        self.bytes[at] = 0xE5;
        for table in &self.tables {
            let from = table + first as usize * 4;
            self.bytes[from..from + clusters as usize * 4].fill(0);
        }
    }
}

/// An archive of `files`, each a name and its bytes, or a directory where the name ends in `/`.
fn archive_of(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, body) in files {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(body.len() as u64);
        if name.ends_with('/') {
            h.set_mode(0o755);
            h.set_entry_type(tar::EntryType::Directory);
        }
        h.set_path(name).expect("a name");
        h.set_cksum();
        b.append(&h, &body[..]).expect("append");
    }
    b.into_inner().expect("finish")
}

#[test]
fn a_deleted_file_its_clusters_do_not_hold_is_named_and_the_run_says_so() {
    // One file whose clusters are all free, one whose run the end of the volume cuts, one
    // whose first cluster the volume does not have, and one whose clusters are a live file's.
    let dir = scratch();
    let archive = at(&dir, "four.tar");
    let long = |byte: u8| vec![byte; 9_000];
    let files = [
        ("WHOLE.BIN", long(1)),
        ("ACROSS.BIN", long(2)),
        ("PAST.BIN", long(3)),
        ("TAKEN.BIN", long(4)),
        ("LIVE.BIN", long(5)),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    let image = at(&dir, "fat.img");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    let mut fat = Fat32::read(&image);
    let per = usize::from(fat.bytes[13]) * 512;
    let clusters = 9_000usize.div_ceil(per) as u32;
    assert!(clusters > 1, "a file of one cluster is not cut by the end");
    let live = fat.first(fat.entry(b"LIVE    BIN"));
    for (name, first) in [
        (b"WHOLE   BIN", None),
        (b"ACROSS  BIN", Some(fat.last)),
        (b"PAST    BIN", Some(fat.last + 1)),
        (b"TAKEN   BIN", Some(live)),
    ] {
        let at = fat.entry(name);
        let own = fat.first(at);
        fat.delete(at, own, clusters);
        if let Some(first) = first {
            fat.begin(at, first);
        }
    }
    std::fs::write(&image, &fat.bytes).expect("write the image");
    let i = image.to_str().expect("a text path");

    // The listing reads no file, so it says what it knows and the run is a sound one.
    let listed = String::from_utf8(ok(&["extract", i, "--list", "--deleted"])).expect("text");
    let row = |name: &str| {
        listed
            .lines()
            .find(|line| line.contains(name))
            .unwrap_or_else(|| panic!("no {name} in\n{listed}"))
    };
    assert!(!row("/?HOLE.BIN").contains("held"), "{listed}");
    assert!(row("/?CROSS.BIN").contains(&format!("; {per} of 9000 bytes held")));
    assert!(row("/?AST.BIN").contains("; no clusters; 0 of 9000 bytes held"));
    assert!(row("/?AKEN.BIN").contains(&format!(", 0 of {clusters} free; /LIVE.BIN begins there")));
    let json =
        String::from_utf8(ok(&["extract", i, "--list", "--json", "--deleted"])).expect("text");
    assert!(
        json.contains("\"live\":\"/LIVE.BIN\"},\"recorded\":9000,\"bytes\":9000,\"partial\":true"),
        "{json}"
    );
    assert!(json.contains(&format!("\"bytes\":{per},")), "{json}");
    assert!(json.ends_with("\"unlisted\":0}\n"), "{json}");

    // Every mode that reads the files names the three and exits 1, strict or not.
    let tar = at(&dir, "out.tar");
    let to_tar = ["--to-tar", tar.to_str().expect("a text path")];
    let modes: [&[&str]; 3] = [
        &to_tar,
        &["--to-tar", tar.to_str().expect("a text path"), "--strict"],
        &["--list", "--bodyfile", "--digest", "md5"],
    ];
    for mode in modes {
        let out = run(&[&["extract", i, "--deleted"], mode].concat());
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), DEVIATED, "{mode:?}: {said}");
        for line in [
            format!("/?CROSS.BIN: {per} of its 9000 bytes are read"),
            "/?AST.BIN: none of its 9000 bytes are read".to_string(),
            format!("{clusters} of its {clusters} clusters; /LIVE.BIN begins at the first"),
        ] {
            assert!(said.contains(&line), "{mode:?}: no {line:?} in {said}");
        }
        assert!(!said.contains("/?HOLE.BIN"), "{mode:?}: {said}");
        if mode[0] == "--list" {
            // A digest is of a file whole, and `0` says that none was taken.
            let body = String::from_utf8(out.stdout).expect("text");
            let sum = |name: &str| body_sum(&body, &format!("{name} (deleted)"));
            assert_eq!(sum("/?HOLE.BIN"), md5_hex(&long(1)));
            assert_eq!(sum("/?CROSS.BIN"), "0");
            assert_eq!(sum("/?AST.BIN"), "0");
            assert_eq!(sum("/?AKEN.BIN"), md5_hex(&long(5)));
        }
    }

    // And a manifest marks the three in their own lines, so what it holds of each is known for
    // what it is where the manifest is all there is.
    let manifest = at(&dir, "deleted.jsonl");
    let m = manifest.to_str().expect("a text path");
    for option in ["--manifest", "--check-manifest"] {
        let out = run(&["extract", i, "--deleted", option, m]);
        assert_eq!(code(&out), DEVIATED, "{option}: {out:?}");
    }
    let recorded = std::fs::read_to_string(&manifest).expect("read the manifest");
    let line = |name: &str| {
        recorded
            .lines()
            .find(|line| line.contains(&format!("\"path\":\"{name}\"")))
            .unwrap_or_else(|| panic!("no {name} in\n{recorded}"))
    };
    for (name, bytes, partial) in [
        ("/?HOLE.BIN", 9000, false),
        ("/?CROSS.BIN", per, true),
        ("/?AST.BIN", 0, true),
        ("/?AKEN.BIN", 9000, true),
    ] {
        let line = line(name);
        let end = if partial { ",\"partial\":true" } else { "" };
        assert!(line.contains(&format!("\"size\":{bytes},")), "{line}");
        assert!(line.contains("\"deleted\":{\"slot\":"), "{line}");
        assert!(
            line.contains(&format!(
                "\"recorded\":9000,\"bytes\":{bytes}{end},\"first_byte"
            )),
            "{line}"
        );
    }
    // The root holds them and was not deleted.
    assert!(!line("/").contains("\"deleted\""), "{recorded}");
}

#[test]
fn what_a_deleted_entry_shares_or_does_not_show_is_said_and_the_run_is_a_sound_one() {
    // Two files, since deleted, of which the second was written where the first had been, and a
    // directory whose cluster a live file has.
    let dir = scratch();
    let archive = at(&dir, "three.tar");
    let files = [
        ("FIRST.BIN", vec![1; 9_000]),
        ("SECOND.BIN", vec![2; 9_000]),
        ("SUB/", Vec::new()),
        ("LIVE.BIN", vec![3; 9_000]),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    let image = at(&dir, "fat.img");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    let mut fat = Fat32::read(&image);
    let per = usize::from(fat.bytes[13]) * 512;
    let clusters = 9_000usize.div_ceil(per) as u32;
    let second = fat.first(fat.entry(b"SECOND  BIN"));
    let live = fat.first(fat.entry(b"LIVE    BIN"));
    for (name, clusters, first) in [
        (b"FIRST   BIN", clusters, second),
        (b"SECOND  BIN", clusters, second),
        (b"SUB        ", 1, live),
    ] {
        let at = fat.entry(name);
        let own = fat.first(at);
        fat.delete(at, own, clusters);
        fat.begin(at, first);
    }
    std::fs::write(&image, &fat.bytes).expect("write the image");
    let i = image.to_str().expect("a text path");

    let listed = String::from_utf8(ok(&["extract", i, "--list", "--deleted"])).expect("text");
    let json =
        String::from_utf8(ok(&["extract", i, "--list", "--json", "--deleted"])).expect("text");
    let manifest =
        String::from_utf8(ok(&["extract", i, "--deleted", "--manifest", "-"])).expect("text");
    let tar = at(&dir, "out.tar");
    let out = run(&["extract", i, "--deleted", "--to-tar", tar.to_str().unwrap()]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), OK, "{said}");
    for (one, other) in [("/?IRST.BIN", "/?ECOND.BIN"), ("/?ECOND.BIN", "/?IRST.BIN")] {
        let row = listed
            .lines()
            .find(|line| line.contains(&format!("{one} (")));
        let row = row.expect("a row");
        assert!(
            row.contains(&format!("; {other} names some of these")),
            "{row}"
        );
        for document in [&json, &manifest] {
            let field = format!("\"shared_with\":\"{other}\"");
            assert_eq!(document.matches(&field).count(), 1, "{document}");
        }
        let line = format!("{one} names some of the clusters {other} names");
        assert!(said.contains(&line), "{said}");
    }
    assert!(
        listed.contains("not read: its clusters are not all known to be free"),
        "{listed}"
    );
    for document in [&json, &manifest] {
        assert!(document.contains("\"unread\":\"not free\""), "{document}");
    }
    assert!(
        said.contains("/?UB was not read, so it is written with nothing in it: its clusters"),
        "{said}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_deleted_entries_of_a_deep_directory_cost_their_names_and_not_their_paths() {
    // Twenty thousand deleted sets in a directory whose path is almost as long as a walk
    // builds. Their paths come to eighty megabytes, and each mode, with the strict read that
    // goes before it, runs in 120 megabytes of address space with the program itself in it.
    const FILES: usize = 20_000;
    let dir = scratch();
    let archive = at(&dir, "deep.tar");
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |path: &str, kind: tar::EntryType| {
        let mut h = tar::Header::new_gnu();
        h.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(0);
        h.set_entry_type(kind);
        b.append_data(&mut h, path, std::io::empty())
            .expect("append");
    };
    let mut deep = String::new();
    for level in 0..16 {
        deep.push_str(&format!("{level:0>250}/"));
        add(&deep, tar::EntryType::Directory);
    }
    for file in 0..FILES {
        add(&format!("{deep}z{file:05}"), tar::EntryType::Regular);
    }
    std::fs::write(&archive, b.into_inner().expect("finish")).expect("write");
    let image = at(&dir, "deep.img");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "exfat")
        .expect("the table holds exfat");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));

    // Each file's set is a file entry, a stream and one name entry, and its name begins `z`.
    let mut bytes = std::fs::read(&image).expect("read the image");
    let mut marked = 0;
    for at in (0..bytes.len() - 96).step_by(32) {
        if bytes[at..at + 2] == [0x85, 2]
            && bytes[at + 32] == 0xC0
            && bytes[at + 64] == 0xC1
            && bytes[at + 66..at + 68] == [b'z', 0]
        {
            for slot in 0..3 {
                bytes[at + slot * 32] &= 0x7F;
            }
            marked += 1;
        }
    }
    assert_eq!(marked, FILES, "every file's set is marked deleted");
    std::fs::write(&image, &bytes).expect("write the image");
    drop(bytes);

    let i = image.to_str().expect("a text path");
    for mode in ["--list", "--list --json", "--to-tar /dev/null"] {
        let script = format!("ulimit -v 120000; exec {FERROSYS:?} extract {i:?} --deleted {mode}");
        let out = Command::new("sh")
            .args(["-c", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn sh");
        assert_eq!(
            out.status.code(),
            Some(OK),
            "{mode}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// A read leaves its image as it was
// ---------------------------------------------------------------------------

/// What a write to a file changes, whatever it writes: its length and its times, and which
/// file the name leads to. The change time is among them, which no call sets back.
#[derive(PartialEq, Eq, Debug)]
struct AsItWas {
    len: u64,
    modified: std::time::SystemTime,
    /// The device, the inode, and the change time in seconds and nanoseconds.
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl AsItWas {
    fn of(image: &Path) -> Self {
        let meta = std::fs::metadata(image).expect("stat the image");
        Self {
            len: meta.len(),
            modified: meta.modified().expect("a modification time"),
            #[cfg(unix)]
            inode: {
                use std::os::unix::fs::MetadataExt as _;
                (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
            },
        }
    }
}

/// Where an ext filesystem of 1 KiB blocks has the first copy of its superblock: in the first
/// block of group 1, after the boot block and one group of 8192.
const EXT_COPY: &str = "8389632";

/// The list of bad ranges [`every_read`] names: every byte there can be, so that each read says
/// what it took of them.
const EVERY_BYTE_BAD: &str = "bad";

/// The list of paths [`every_read`] names: one the image holds and one it does not.
const CHOSEN_PATHS: &str = "chosen";

/// The entries of a listing's lines, each by its path alone.
fn paths_of(listing: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(listing).expect("text");
    let path = |line: &str| {
        let from = line.find(" /").map_or(0, |at| at + 1);
        line[from..]
            .split(" -> ")
            .next()
            .expect("a path")
            .to_string()
    };
    text.lines().map(path).collect()
}

#[test]
fn a_list_of_every_path_reads_what_no_list_reads() {
    let dir = scratch();
    let list = at(&dir, "list");
    let l = list.to_str().expect("a text path");
    let archive = at(&dir, "tree.tar");
    let files = [
        ("a/", Vec::new()),
        ("a/one word.txt", b"one".to_vec()),
        ("a/b/", Vec::new()),
        ("a/b/two.txt", b"two".to_vec()),
        ("top.txt", b"top".to_vec()),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    for (family, options) in every_family() {
        let image = at(&dir, &format!("{family}.img"));
        let lost = [
            "--accept-loss",
            "ownership,permissions,change-time,time-precision",
        ];
        let lost = if matches!(family, "fat32" | "exfat") {
            &lost[..]
        } else {
            &[]
        };
        let out = format_with(family, &options, &archive, lost, &image);
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        let i = image.to_str().expect("a text path");

        // The list is a listing's own paths, and each mode gives what it gives without one.
        let whole = ok(&["extract", i, "--list"]);
        std::fs::write(&list, paths_of(&whole).join("\n")).expect("write");
        for mode in [
            &["--list"][..],
            &["--list", "--bodyfile"],
            &["--to-tar", "-"],
        ] {
            let out = run(&[&["extract", i, "--strict", "--paths-from", l], mode].concat());
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(code(&out), OK, "{family}: {said}");
            assert!(!said.contains("not in the image"), "{family}: {said}");
            let want = ok(&[&["extract", i, "--strict"], mode].concat());
            assert!(out.stdout == want, "{family}: {mode:?}");
        }

        // One path, by the standard input: it and what is above it, in each mode.
        let one = |mode: &[&str]| {
            let argv = [&["extract", i, "--paths-from", "-"], mode].concat();
            let out = run_with_stdin(&argv, b"\n/a/b/two.txt\r\n");
            assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
            out.stdout
        };
        assert_eq!(paths_of(&one(&["--list"])), ["/a", "/a/b", "/a/b/two.txt"]);
        let tar = one(&["--to-tar", "-"]);
        let names: Vec<_> = tar::Archive::new(&tar[..])
            .entries()
            .expect("members")
            .map(|e| e.expect("a member").path().expect("a path").into_owned())
            .collect();
        let want = ["./", "./a/", "./a/b/", "./a/b/two.txt"].map(PathBuf::from);
        assert_eq!(names, want, "{family}");
        let json = String::from_utf8(one(&["--list", "--json"])).expect("text");
        assert!(json.ends_with(",\"chosen\":[]}\n"), "{family}: {json}");
        let whole = String::from_utf8(ok(&["extract", i, "--list", "--json"])).expect("text");
        assert!(!whole.contains("\"chosen\""), "{family}: {whole}");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let tree = at(&dir, &format!("{family}.tree"));
            one(&[
                "--to-dir",
                tree.to_str().expect("a text path"),
                "--skip-privileged",
                "--skip-unsupported",
            ]);
            assert_eq!(
                std::fs::read(tree.join("a/b/two.txt")).expect("read"),
                b"two"
            );
            assert!(!tree.join("top.txt").exists() && !tree.join("a/one word.txt").exists());
        }
    }
}

#[test]
fn a_manifest_records_the_list_and_what_each_path_came_to() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = at(&dir, "tree.tar");
    let mut b = tar::Builder::new(Vec::new());
    for (path, kind, link) in [
        ("usr/", tar::EntryType::Directory, None),
        ("usr/sh", tar::EntryType::Fifo, None),
        ("bin", tar::EntryType::Symlink, Some("usr")),
        ("gone", tar::EntryType::Symlink, Some("no/where")),
    ] {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(0o755);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1_700_000_000);
        h.set_size(0);
        h.set_path(path).expect("a path");
        if let Some(link) = link {
            h.set_link_name(link).expect("a link");
        }
        h.set_cksum();
        b.append(&h, &[][..]).expect("append");
    }
    std::fs::write(&archive, b.into_inner().expect("finish")).expect("write");
    let out = format(&image, "16M", Some(&archive));
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let i = image.to_str().expect("a text path");
    let (list, manifest) = (at(&dir, "list"), at(&dir, "manifest"));
    let (l, m) = (
        list.to_str().expect("a text path"),
        manifest.to_str().expect("a text path"),
    );
    std::fs::write(&list, "/usr\n/bin/sh\n/gone\n/absent\n").expect("write");

    let out = run(&["extract", i, "--strict", "--paths-from", l, "--manifest", m]);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(code(&out), OK, "{said}");
    for line in [
        "ferrosys: /absent: not in the image\n",
        "ferrosys: /gone: a symbolic link that leads to nothing in the image, and the link alone \
         is given\n",
    ] {
        assert_eq!(said.matches(line).count(), 1, "{said}");
    }
    let recorded = std::fs::read_to_string(&manifest).expect("read");
    let chosen = [
        r#"{"path":"/bin/sh","at":[{"path":"/usr/sh"}],"links":[{"path":"/bin"}]}"#,
        r#"{"path":"/gone","links":[{"path":"/gone"}],"dangling":true}"#,
        r#"{"path":"/absent","absent":true}"#,
    ];
    let digest = sha256_hex(&std::fs::read(&list).expect("read"));
    let want: Vec<String> = std::iter::once(format!(
        r#"{{"paths_from":{{"bytes":27,"sha256":"{digest}"}}}}"#
    ))
    .chain(chosen.map(|object| format!(r#"{{"chosen":{object}}}"#)))
    .collect();
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(lines[2..6], want, "{recorded}");
    let entries = lines.iter().filter(|line| line.starts_with(r#"{"entry""#));
    assert_eq!(
        entries.count(),
        5,
        "the root, two links and two of /usr: {recorded}"
    );
    // The same objects end a JSON listing.
    let json = ok(&["extract", i, "--paths-from", l, "--list", "--json"]);
    let json = String::from_utf8(json).expect("text");
    let tail = format!(",\"chosen\":[{}]}}\n", chosen.join(","));
    assert!(json.ends_with(&tail), "{json}");

    // Held to the same list the image is what the manifest records. Held to another it is not,
    // and held to none.
    let check = |list: &[&str]| {
        let out = run(&[&["extract", i, "--strict", "--check-manifest", m], list].concat());
        (
            code(&out),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    assert_eq!(check(&["--paths-from", l]).0, OK);
    std::fs::write(&list, "/usr\n/bin/sh\n/gone\n/absent\n\n").expect("write");
    let (exit, said) = check(&["--paths-from", l]);
    assert_eq!(exit, IMAGE_BAD, "{said}");
    assert!(said.contains(r#"+ {"paths_from":{"bytes":28,"#), "{said}");
    assert_eq!(check(&[]).0, IMAGE_BAD);

    // The list is one of the files the run reads, so it is never one the run writes.
    let kept = std::fs::read(&list).expect("read");
    for argv in [&["--manifest", l, "--force"][..], &["--to-tar", l]] {
        let out = run(&[&["extract", i, "--paths-from", l], argv].concat());
        assert_ne!(code(&out), OK, "{argv:?}");
        assert_eq!(std::fs::read(&list).expect("read"), kept, "{argv:?}");
    }
}

#[test]
fn a_list_that_is_no_list_of_paths_is_refused_before_anything_is_written() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = write_archive(&dir);
    assert_eq!(code(&format(&image, "32M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");
    let tar = at(&dir, "out.tar");
    let t = tar.to_str().expect("a text path");
    for (list, said) in [
        (
            &b"/etc\netc/hostname\n"[..],
            "standard input: line 2: a path here begins with /",
        ),
        (b"/a\\q\n", "standard input: line 1: "),
        (b"/etc\n\n  /etc\n", "standard input: line 3: "),
    ] {
        let out = run_with_stdin(&["extract", i, "--paths-from", "-", "--to-tar", t], list);
        assert_eq!(code(&out), OPERATIONAL);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(said), "{stderr}");
        assert!(!tar.exists(), "{said}");
    }
    let missing = at(&dir, "missing");
    let missing = missing.to_str().expect("a text path");
    let out = run(&["extract", i, "--paths-from", missing, "--list"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));

    // A list of nothing gives the root, and says that is all it gives.
    let out = run_with_stdin(&["extract", i, "--paths-from", "-", "--to-tar", "-"], b"\n");
    assert_eq!(code(&out), OK);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("--paths-from lists no path"), "{said}");
    let mut members = tar::Archive::new(&out.stdout[..]);
    assert_eq!(members.entries().expect("members").count(), 1);
}

#[test]
fn a_chosen_part_is_read_past_the_damage_it_holds_and_no_other() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = at(&dir, "tree.tar");
    let files = [
        ("bad/", Vec::new()),
        ("bad/inside.txt", b"inside".to_vec()),
        ("good/", Vec::new()),
        ("good/kept.txt", b"kept".to_vec()),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");
    let good = ["extract", i, "--paths-from", "-", "--to-tar", "-"];
    let want = run_with_stdin(&good, b"/good\n");

    // The checksum that ends the block the names of `/bad` are in.
    let mut bytes = std::fs::read(&image).expect("read");
    let at = bytes
        .windows(10)
        .position(|w| w == b"inside.txt")
        .expect("the name");
    bytes[at / 4096 * 4096 + 4095] ^= 0xff;
    std::fs::write(&image, &bytes).expect("write");
    for strict in [&[][..], &["--strict"]] {
        let out = run_with_stdin(&[&good[..], strict].concat(), b"/good\n");
        assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout == want.stdout && out.stderr == want.stderr);
        // The whole tree meets it, and so does a path in it.
        let whole = run(&[&["extract", i, "--list"], strict].concat());
        assert_ne!(code(&whole), OK);
    }

    // In the damaged directory, a lenient run gives what there is and says a name it does not
    // find may have been lost. A strict one refuses the image.
    let list = ["extract", i, "--paths-from", "-", "--list", "--json"];
    let named = b"/bad/inside.txt\n/bad/none\n/good/none\n";
    let out = run_with_stdin(&list, named);
    assert_eq!(code(&out), DEVIATED);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("ferrosys: /bad/none: not found, and the directories"),
        "{said}"
    );
    assert!(
        said.contains("ferrosys: /good/none: not in the image\n"),
        "{said}"
    );
    assert_eq!(
        said.matches("ferrosys: read past ").count(),
        1,
        "one deviation, named once: {said}"
    );
    let json = String::from_utf8(out.stdout).expect("text");
    let tail = r#""chosen":[{"path":"/bad/none","absent":true,"read_past":true},{"path":"/good/none","absent":true}]}"#;
    assert!(json.trim_end().ends_with(tail), "{json}");
    let out = run_with_stdin(&[&list[..], &["--strict"]].concat(), named);
    assert_eq!(code(&out), IMAGE_BAD);
    assert!(out.stdout.is_empty());
}

#[test]
fn a_path_that_cannot_be_looked_for_is_named_and_the_rest_is_read() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = at(&dir, "tree.tar");
    let files = [
        ("lost/", Vec::new()),
        ("lost/inside.txt", b"inside".to_vec()),
        ("top.txt", b"top".to_vec()),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");
    let number = |path: &str| {
        let json = String::from_utf8(ok(&["extract", i, "--stat", path, "--json"])).expect("text");
        let rest = json.split("\"inode\":").nth(1).expect("a number");
        let digits = rest.split(',').next().expect("its digits");
        digits.parse::<usize>().expect("a number")
    };
    // The directory's inode, with a mode of no file type.
    let mut bytes = std::fs::read(&image).expect("read");
    let inode = inode_table_offset(&bytes) + (number("/lost") - 1) * 256;
    bytes[inode + 1] = 0xf1;
    std::fs::write(&image, &bytes).expect("write");

    let argv = ["extract", i, "--paths-from", "-", "--list"];
    let list = b"/lost/inside.txt\n/top.txt\n";
    let out = run_with_stdin(&argv, list);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), DEVIATED, "{said}");
    assert!(paths_of(&out.stdout).contains(&"/top.txt".to_string()));
    assert!(said.contains("ferrosys: /lost/inside.txt: "), "{said}");
    let out = run_with_stdin(&[&argv[..], &["--strict"]].concat(), list);
    assert_eq!(code(&out), IMAGE_BAD);
    assert!(out.stdout.is_empty());
}

#[test]
fn a_list_goes_with_a_run_of_a_tree_and_no_other() {
    for mode in [
        &["--cat", "/a"][..],
        &["--stat", "/a"],
        &["--cat-inode", "2"],
        &["--stat-inode", "2"],
        &["--list-inode", "2"],
    ] {
        let out = run(&[&["extract", "fs.img", "--paths-from", "list"], mode].concat());
        assert_eq!(code(&out), USAGE, "{mode:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("--paths-from"), "{said}");
    }
}

#[test]
fn a_list_chooses_among_what_was_deleted() {
    // Two files of one name deleted from one directory, which is a name taken twice, another
    // beside them, and one whose clusters are a live file's, so a run that reads it exits 1.
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    let files = [
        ("AONE.TXT", b"first".to_vec()),
        ("BONE.TXT", b"second".to_vec()),
        ("CTWO.TXT", b"third".to_vec()),
        ("DTAKEN.TXT", b"fourth".to_vec()),
        ("LIVE.TXT", b"live!!".to_vec()),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    let image = at(&dir, "fat.img");
    let (family, options) = every_family()
        .into_iter()
        .find(|(family, _)| *family == "fat32")
        .expect("the table holds fat32");
    let out = format_with(family, &options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let mut fat = Fat32::read(&image);
    let live = fat.first(fat.entry(b"LIVE    TXT"));
    for name in [
        b"AONE    TXT",
        b"BONE    TXT",
        b"CTWO    TXT",
        b"DTAKEN  TXT",
    ] {
        let at = fat.entry(name);
        let own = fat.first(at);
        fat.delete(at, own, 1);
        if name == b"DTAKEN  TXT" {
            fat.begin(at, live);
        }
    }
    std::fs::write(&image, &fat.bytes).expect("write the image");
    let i = image.to_str().expect("a text path");
    let read = |list: &str, mode: &[&str]| {
        let argv = [&["extract", i, "--deleted", "--paths-from", "-"], mode].concat();
        let out = run_with_stdin(&argv, list.as_bytes());
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (code(&out), out.stdout, said)
    };
    let members = |tar: &[u8]| -> Vec<(String, String)> {
        use std::io::Read as _;
        let mut archive = tar::Archive::new(tar);
        let mut members = Vec::new();
        for member in archive.entries().expect("members") {
            let mut member = member.expect("a member");
            if !member.header().entry_type().is_file() {
                continue;
            }
            let path = member.path().expect("a path").display().to_string();
            let mut content = String::new();
            member.read_to_string(&mut content).expect("its content");
            members.push((path, content));
        }
        members
    };

    // The whole reads the taken file, and exits 1 for it. A part without it does not.
    let whole = run(&["extract", i, "--deleted", "--to-tar", "-"]);
    assert_eq!(code(&whole), DEVIATED);
    let every = members(&whole.stdout);
    assert_eq!(every.len(), 4, "{every:?}");
    let (exit, tar, said) = read("/?TWO.TXT\n", &["--to-tar", "-"]);
    assert_eq!(exit, OK, "{said}");
    assert!(!said.contains("TAKEN"), "{said}");
    // The second of the name is written under another, and only a run that writes it says so.
    let renamed = " is written as ";
    assert!(String::from_utf8_lossy(&whole.stderr).contains(renamed));
    assert!(!said.contains(renamed), "{said}");
    let two = |(_, content): &&(String, String)| content == "third";
    assert_eq!(
        members(&tar),
        every.iter().filter(two).cloned().collect::<Vec<_>>()
    );

    // The path both were found at brings both, and the one an entry is written at brings it.
    let (exit, tar, said) = read("/?ONE.TXT\n", &["--to-tar", "-"]);
    assert_eq!(exit, OK, "{said}");
    let ones = members(&tar);
    assert_eq!(ones.len(), 2, "{ones:?}");
    assert!(said.contains(renamed), "{said}");
    // A lookup takes a slash after the last name, and so does a list.
    assert_eq!(read("/?ONE.TXT/\n", &["--to-tar", "-"]), (OK, tar, said));
    let (slotted, content) = ones
        .iter()
        .find(|(path, _)| path.contains('~'))
        .expect("a slot beside the second");
    let (exit, tar, said) = read(
        &format!("/{}\n", slotted.trim_start_matches("./")),
        &["--to-tar", "-"],
    );
    assert_eq!(exit, OK, "{said}");
    assert_eq!(members(&tar), [(slotted.clone(), content.clone())]);

    // The listing is of the chosen, and a path nothing was found at is named.
    let (exit, listed, said) = read("/?TWO.TXT\n/LIVE.TXT\n", &["--list"]);
    assert_eq!(exit, OK, "{said}");
    let listed = String::from_utf8(listed).expect("text");
    assert_eq!(listed.lines().count(), 1, "{listed}");
    assert!(listed.contains("/?TWO.TXT (deleted: "), "{listed}");
    assert!(
        said.contains("ferrosys: /LIVE.TXT: not in the image\n"),
        "{said}"
    );
    let (_, json, _) = read("/?ONE.TXT\n", &["--list", "--json"]);
    let json = String::from_utf8(json).expect("text");
    assert_eq!(json.matches("\"deleted\":{").count(), 2, "{json}");
}

#[test]
fn a_list_chooses_among_what_no_path_reaches() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    let archive = at(&dir, "tree.tar");
    let files = [
        ("d/", Vec::new()),
        ("d/one.txt", b"one".to_vec()),
        ("d/two.txt", b"two".to_vec()),
    ];
    std::fs::write(&archive, archive_of(&files)).expect("write");
    assert_eq!(code(&format(&image, "16M", Some(&archive))), OK);
    let i = image.to_str().expect("a text path");
    // The root's block, so that `/d` is a directory nothing names.
    let mut bytes = std::fs::read(&image).expect("read");
    let name = b"lost+found";
    let root = bytes
        .windows(name.len())
        .position(|w| w == name)
        .expect("the root's block");
    bytes[root / 4096 * 4096..][..4096].fill(0);
    std::fs::write(&image, &bytes).expect("write");
    let out = run(&["extract", i, "--unreached", "--list"]);
    let listed = String::from_utf8(out.stdout).expect("text");
    let one = listed
        .lines()
        .find_map(|line| {
            line.split_whitespace()
                .find(|word| word.ends_with("/one.txt"))
        })
        .expect("the file");
    let argv = [
        "extract",
        i,
        "--unreached",
        "--paths-from",
        "-",
        "--to-tar",
        "-",
    ];
    let out = run_with_stdin(&argv, format!("{one}\n").as_bytes());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code(&out), DEVIATED, "{said}");
    let files: Vec<_> = tar::Archive::new(&out.stdout[..])
        .entries()
        .expect("members")
        .map(|e| {
            e.expect("a member")
                .path()
                .expect("a path")
                .display()
                .to_string()
        })
        .filter(|path| path.ends_with(".txt"))
        .collect();
    assert_eq!(files, [format!(".{one}")], "{listed}");

    // The content of a file is said to be unchecked, and a list that names none of them hands
    // out no content.
    let unchecked = "was not checked";
    assert!(said.contains(unchecked), "{said}");
    let out = run_with_stdin(&argv, b"/absent\n");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("ferrosys: /absent: not in the image\n"),
        "{said}"
    );
    assert!(!said.contains(unchecked), "{said}");
}

/// Every way the three reading commands read an image, as the arguments beside it. `out` is
/// where a mode that writes a file or a tree writes it, `family` the image's own, and `file` a
/// file it holds.
fn every_read(family: &str, file: &str, out: &Path) -> Vec<Vec<String>> {
    let named = |name: &str| out.join(name).to_str().expect("a text path").to_string();
    let len = "--length=1M";
    let mut reads: Vec<Vec<String>> = Vec::new();
    let mut read = |argv: &[&str]| reads.push(argv.iter().map(|a| a.to_string()).collect());

    for shape in [&[][..], &["--json"], &["-t", family], &["--offset", "0"]] {
        read(&[&["detect"], shape].concat());
    }
    read(&["detect", "--block-size", "512", len]);
    for shape in [
        &[][..],
        &["--json"],
        &["--sarif"],
        &["--quick"],
        &["--data"],
        &["--data", "--threads", "2"],
        &["--fail-on", "cosmetic"],
        &["-t", family],
    ] {
        read(&[&["inspect"], shape].concat());
    }

    match family {
        "ext" => {
            read(&["inspect", "--groups"]);
            read(&["inspect", "--no-replay"]);
            read(&["inspect", "--superblock", EXT_COPY]);
        }
        "fat" => read(&["inspect", "--charset", "cp437"]),
        // The generation before the newest of the filesystem a kernel left.
        "btrfs" => read(&["inspect", "--generation", "9"]),
        "apfs" => {
            read(&["inspect", "--volume", "0", "--snapshot", "before"]);
            read(&["inspect", "--newest-checkpoint"]);
            read(&["inspect", "--checkpoint", "2"]);
        }
        _ => {}
    }

    let (tar, manifest) = (named("tree.tar"), named("manifest"));
    let bad = named(EVERY_BYTE_BAD);
    let chosen = named(CHOSEN_PATHS);
    for strict in [&[][..], &["--strict"]] {
        let mut extract = |argv: &[&str]| read(&[&["extract"], strict, argv].concat());
        extract(&["--list"]);
        extract(&["--list", "--json"]);
        extract(&["--list", "--bodyfile", "-t", family]);
        extract(&["--stat", "/", "--json", "--assume-owner", "1:1"]);
        extract(&["--cat", file, "--max-file-bytes", "16M"]);
        extract(&["--to-tar", "-", "--max-total-bytes", "64M"]);
        extract(&["--to-tar", &tar, "--assume-modes", "600:700"]);
        extract(&["--to-tar", &tar, "--atomic"]);
        // Each writes where the one before it did.
        extract(&["--manifest", &manifest, "--force"]);
        extract(&["--check-manifest", &manifest]);
        extract(&["--check-manifest", &manifest, "--threads", "1"]);
        extract(&["--digest", "md5,sha1", "--manifest", &manifest, "--force"]);
        extract(&["--digest", "md5", "--list", "--bodyfile"]);
        extract(&["--bad-ranges", &bad, "--to-tar", &tar]);
        extract(&["--bad-ranges", &bad, "--manifest", &manifest, "--force"]);
        extract(&["--paths-from", &chosen, "--list", "--json"]);
        extract(&["--paths-from", &chosen, "--to-tar", &tar]);
        extract(&["--paths-from", &chosen, "--manifest", &manifest, "--force"]);
        extract(&["--paths-from", &chosen, "--check-manifest", &manifest]);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        extract(&[
            "--to-dir",
            &named(if strict.is_empty() { "tree" } else { "strict" }),
            "--skip-privileged",
            "--skip-unsupported",
        ]);
        match family {
            "fat" | "exfat" => {
                extract(&["--deleted", "--list"]);
                extract(&["--deleted", "--list", "--json"]);
                extract(&["--deleted", "--list", "--bodyfile"]);
                extract(&["--deleted", "--to-tar", &tar]);
                extract(&["--deleted", "--manifest", &manifest, "--force"]);
                extract(&[
                    "--clock-zone",
                    "+01:00",
                    "--clock-error=9",
                    "--to-tar",
                    &tar,
                ]);
            }
            "apfs" => {
                extract(&["--volume", "0", "--list"]);
                extract(&["--snapshot", "before", "--list"]);
                extract(&["--newest-checkpoint", "--to-tar", &tar]);
                extract(&["--checkpoint", "2", "--to-tar", &tar]);
            }
            "btrfs" => extract(&["--generation", "9", "--to-tar", &tar]),
            _ => {}
        }
        match family {
            "fat" => extract(&["--charset", "cp437", "--list"]),
            "ext" => {
                extract(&["--no-replay", "--to-tar", &tar]);
                extract(&["--superblock", EXT_COPY, "--to-tar", &tar]);
                extract(&["--unreached", "--list", "--json"]);
                extract(&["--unreached", "--to-tar", &tar]);
                extract(&["--unreached", "--manifest", &manifest, "--force"]);
                extract(&["--lost-names"]);
                extract(&["--superblock", EXT_COPY, "--lost-names", "--json"]);
            }
            _ => {}
        }
        // The root, which every family that numbers its nodes has, and `file` where the
        // listing would show it. A family that numbers none refuses the option.
        extract(&["--cat-inode", "2"]);
        extract(&["--stat-inode", "2", "--json"]);
        extract(&["--list-inode", "2"]);
    }
    reads
}

/// Run every read of `image`, and hold it after each to the length, the times and the inode
/// it had before the first, and after the last to its bytes.
fn read_every_way(name: &str, family: &str, image: &Path) {
    // Old enough that a time any write leaves is another one.
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    std::fs::File::options()
        .write(true)
        .open(image)
        .and_then(|f| f.set_modified(old))
        .expect("set the image's time");
    let out = tempfile::tempdir().expect("a scratch directory");
    let before = AsItWas::of(image);
    let bytes = std::fs::read(image).expect("read the image");
    // The first regular file of the listing, whose line begins with the hyphen of its mode.
    let path = image.to_str().expect("a text path");
    let listing = run(&["extract", "--list", path]).stdout;
    let listing = String::from_utf8(listing).expect("text");
    let file = listing
        .lines()
        .find(|line| line.starts_with('-'))
        .and_then(|line| line.split_whitespace().last())
        .unwrap_or_else(|| panic!("{name}: no file in\n{listing}"));
    std::fs::write(
        out.path().join(EVERY_BYTE_BAD),
        format!("0 {} failed\n", u64::MAX),
    )
    .expect("write the list");
    std::fs::write(
        out.path().join(CHOSEN_PATHS),
        format!("{file}\n/not-there\n"),
    )
    .expect("write the list");
    for argv in every_read(family, file, out.path()) {
        let mut argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        argv.push(path);
        let ran = run(&argv);
        // A read, whatever it found: a command line no command takes reads nothing.
        assert_ne!(
            code(&ran),
            USAGE,
            "{name}: {argv:?}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert_eq!(AsItWas::of(image), before, "{name}: {argv:?} changed it");
    }
    assert!(
        std::fs::read(image).expect("read the image") == bytes,
        "{name}: a read changed the image's bytes"
    );
}

/// A filesystem a kernel left as a crash does, from the library crate's committed fixtures:
/// each non-zero block of the image after its index.
fn kernel_left(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    use std::io::{Seek as _, SeekFrom};
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ferrosys/tests/fixtures")
        .join(format!("{name}.sparse"));
    let stored = std::fs::read(fixture).expect("read the fixture");
    let (head, blocks) = stored.split_at(28);
    let image = at(dir, &format!("{name}.img"));
    let mut file = std::fs::File::create(&image).expect("create the image");
    file.set_len(u64::from_le_bytes(head[16..24].try_into().expect("eight")))
        .expect("size the image");
    let block = u32::from_le_bytes(head[24..28].try_into().expect("four"));
    for stored in blocks.chunks_exact(4 + block as usize) {
        let (index, bytes) = stored.split_at(4);
        let index = u32::from_le_bytes(index.try_into().expect("four"));
        file.seek(SeekFrom::Start(u64::from(index) * u64::from(block)))
            .expect("seek");
        file.write_all(bytes).expect("write a block");
    }
    image
}

#[test]
fn every_read_of_a_sound_volume_leaves_the_image_as_it_was() {
    let dir = scratch();
    let archive = at(&dir, "tree.tar");
    std::fs::write(&archive, manifest_archive(b"box\n")).expect("write");
    std::thread::scope(|s| {
        for (variant, options) in every_family() {
            let image = at(&dir, &format!("{variant}.img"));
            let out = format_with(variant, &options, &archive, &[], &image);
            assert_eq!(code(&out), OK, "{variant}");
            let family = match variant {
                "ext4" => "ext",
                "fat32" => "fat",
                same => same,
            };
            s.spawn(move || read_every_way(variant, family, &image));
        }
    });
}

#[test]
fn every_read_of_a_volume_left_in_use_leaves_the_image_as_it_was() {
    // The images that ask something of whoever writes them next: a journal to replay, a log
    // tree to apply, a mark that says a volume was in use. A mount acts on each, and a read
    // that did would be changing what it reads.
    let dir = scratch();
    let snapshotted = apfs_fixture(&dir);
    let left = |name| kernel_left(&dir, name);
    let images = [
        ("ext", left("ext4-kernel-unclean-journal")),
        ("ext", left("ext4-kernel-unclean")),
        ("ext", left("ext4-kernel-errors")),
        ("fat", left("fat12-kernel-unclean")),
        ("fat", left("fat16-kernel-unclean")),
        ("fat", left("fat32-kernel-unclean")),
        ("exfat", left("exfat-kernel-unclean")),
        ("btrfs", left("btrfs-kernel-unclean")),
        ("apfs", snapshotted),
    ];
    std::thread::scope(|s| {
        for (family, image) in &images {
            let name = image.file_name().expect("a name").to_string_lossy();
            s.spawn(move || read_every_way(&name, family, image));
        }
    });
}

#[test]
fn every_read_of_a_partition_leaves_the_disk_as_it_was() {
    let dir = scratch();
    let image = at(&dir, "fs.img");
    assert_eq!(code(&format(&image, "16M", None)), OK);
    let disk = at(&dir, "disk.img");
    let mut bytes = vec![0u8; 1 << 20];
    put_mbr(&mut bytes[..512], 2048, (16 << 20) / 512);
    bytes.extend_from_slice(&std::fs::read(&image).expect("read"));
    std::fs::write(&disk, &bytes).expect("write the disk");
    let before = AsItWas::of(&disk);
    let path = disk.to_str().expect("a text path");
    assert_eq!(code(&run(&["detect", path])), OPERATIONAL);
    for command in [&["detect"][..], &["inspect"], &["extract", "--list"]] {
        for block in [&[][..], &["--block-size", "512"]] {
            ok(&[command, &["--partition", "1"], block, &[path]].concat());
        }
    }
    assert_eq!(AsItWas::of(&disk), before);
    assert!(std::fs::read(&disk).expect("read") == bytes);
}

#[test]
fn every_option_of_a_reading_command_is_among_the_reads_held_to_leave_the_image() {
    // The list above is held to the commands' own help, so an option added to one is added to
    // the reads that are run.
    let mut covered: std::collections::BTreeSet<String> = ["ext", "fat", "exfat", "btrfs", "apfs"]
        .into_iter()
        .flat_map(|family| every_read(family, "/file", Path::new("out")))
        .flatten()
        .filter(|a| a.starts_with("--"))
        .map(|a| a.split('=').next().expect("a first part").to_string())
        .collect();
    // The partition case's own.
    covered.insert("--partition".to_string());
    // What the help names of another command, and the one that asks for the help itself.
    let elsewhere = ["--from-tar", "--from-dir", "--accept-loss", "--help"];
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    covered.extend(["--to-dir", "--skip-privileged", "--skip-unsupported"].map(String::from));
    for command in ["detect", "inspect", "extract"] {
        let help = String::from_utf8(ok(&["help", command])).expect("text");
        let options: Vec<&str> = help
            .split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
            .filter(|w| w.len() > 2 && w.starts_with("--"))
            .collect();
        assert!(options.len() > 5, "{command}: its help names its options");
        for option in options {
            assert!(
                covered.contains(option) || elsewhere.contains(&option),
                "{command} {option}: no read of an image is run with it"
            );
        }
    }
}

/// The bytes of two files of [`with_bad_ranges`], each unlike the other everywhere.
fn listed_files() -> [(&'static str, Vec<u8>); 2] {
    let of = |salt: u32| {
        (0..20_000u32)
            .flat_map(|n| (n.wrapping_mul(2_654_435_761) ^ salt).to_le_bytes())
            .collect()
    };
    [("a.bin", of(1)), ("b.bin", of(2))]
}

/// The place in `image` of the 512 bytes of `content` from `from` on, which it holds once.
fn stored_at(image: &[u8], content: &[u8], from: usize) -> usize {
    let mut found = (0..image.len() - 511)
        .step_by(512)
        .filter(|&at| image[at..at + 512] == content[from..from + 512]);
    let at = found.next().expect("the image holds the sector");
    assert_eq!(found.next(), None, "once");
    at
}

/// `family` of [`every_family`] holding [`listed_files`], and a list of four ranges: the sector
/// 1024 bytes into the first file, the halves of the one 8192 bytes into it, and one no file has.
fn with_bad_ranges(dir: &tempfile::TempDir, family: &str, options: &[&str]) -> (PathBuf, PathBuf) {
    let archive = at(dir, &format!("{family}.tar"));
    std::fs::write(&archive, archive_of(&listed_files())).expect("write");
    let image = at(dir, &format!("{family}.img"));
    let out = format_with(family, options, &archive, &[], &image);
    assert_eq!(code(&out), OK, "{}", String::from_utf8_lossy(&out.stderr));
    let bytes = std::fs::read(&image).expect("read the image");
    let content = &listed_files()[0].1;
    let (one, two) = (
        stored_at(&bytes, content, 1024),
        stored_at(&bytes, content, 8192),
    );
    let list = at(dir, &format!("{family}.bad"));
    let text = format!(
        "# what the imager could not read\n{} 512 unused\n{one} 512 failed\n\
         {} 256 failed\n{two} 256 not-tried\n",
        bytes.len() - 512 * 40,
        two + 256,
    );
    std::fs::write(&list, text).expect("write the list");
    (image, list)
}

#[test]
fn a_file_read_from_bad_ranges_is_named_with_its_parts_in_every_family() {
    let dir = scratch();
    let parts = "read from bad ranges: 512 bytes at 1024 (failed), 256 bytes at 8448 (failed), \
                 256 bytes at 8192 (not-tried)";
    for (family, options) in every_family() {
        let (image, list) = with_bad_ranges(&dir, family, &options);
        let i = image.to_str().expect("a text path");
        let l = list.to_str().expect("a text path");
        let run = |argv: &[&str]| {
            let out = run(&[&["extract", i, "--bad-ranges", l], argv].concat());
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            (code(&out), out.stdout, said)
        };
        let closing =
            |read: u64| format!("{l} lists 4 ranges: {read} of the bytes listed were read\n");
        let named = |said: &str, path: &str| {
            assert!(
                said.contains(&format!("{path}: {parts}\n")),
                "{family}: {said}"
            );
            assert!(said.contains(&closing(1024)), "{family}: {said}");
            assert!(!said.contains("b.bin"), "{family}: {said}");
        };

        // The bytes come out as the image has them, whichever way they do.
        let (status, stdout, said) = run(&["--to-tar", "-"]);
        assert_eq!(status, DEVIATED, "{family}: {said}");
        named(&said, "/a.bin");
        let mut members = 0;
        for entry in tar::Archive::new(&stdout[..]).entries().expect("entries") {
            let mut entry = entry.expect("an entry");
            let path = entry.path().expect("a path").display().to_string();
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut body).expect("read a member");
            for (name, content) in listed_files() {
                if path.ends_with(name) {
                    assert!(body == content, "{family}: {name}");
                    members += 1;
                }
            }
        }
        assert_eq!(members, 2, "{family}");
        let (status, stdout, said) = run(&["--cat", "/a.bin"]);
        assert_eq!(status, DEVIATED, "{family}: {said}");
        assert!(stdout == listed_files()[0].1, "{family}");
        named(&said, "/a.bin");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let tree = at(&dir, &format!("{family}.tree"));
            let (status, _, said) = run(&[
                "--to-dir",
                tree.to_str().expect("a text path"),
                "--skip-privileged",
                "--skip-unsupported",
            ]);
            assert_eq!(status, DEVIATED, "{family}: {said}");
            named(&said, "/a.bin");
        }
        let (status, _, said) = run(&["--list", "--bodyfile", "--digest", "md5"]);
        assert_eq!(status, DEVIATED, "{family}: {said}");
        named(&said, "/a.bin");

        // A file with no part listed, and a listing, read none of them.
        for argv in [&["--cat", "/b.bin"][..], &["--list"]] {
            let (status, _, said) = run(argv);
            assert_eq!(status, OK, "{family}: {said}");
            assert!(!said.contains("bad ranges: "), "{family}: {said}");
            assert!(said.contains(&closing(0)), "{family}: {said}");
        }

        // `--strict` refuses the file, naming the first of the bytes, and gives the other.
        let (status, _, said) = run(&["--strict", "--to-tar", "-"]);
        assert_eq!(status, IMAGE_BAD, "{family}: {said}");
        assert!(said.contains("listed as bad: failed"), "{family}: {said}");
        assert_eq!(run(&["--strict", "--cat", "/b.bin"]).0, OK, "{family}");

        // The manifest holds the parts of the one file, the list by its digest, and the count.
        let manifest = at(&dir, &format!("{family}.jsonl"));
        let m = manifest.to_str().expect("a text path");
        let (status, _, said) = run(&["--manifest", m]);
        assert_eq!(status, DEVIATED, "{family}: {said}");
        named(&said, "/a.bin");
        let text = std::fs::read_to_string(&manifest).expect("read the manifest");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("bad_ranges\":["))
            .collect();
        assert_eq!(lines.len(), 1, "{family}: {text}");
        assert!(
            lines[0].contains(
                "\"bad_ranges\":[{\"offset\":1024,\"length\":512,\"why\":\"failed\"},\
                 {\"offset\":8448,\"length\":256,\"why\":\"failed\"},\
                 {\"offset\":8192,\"length\":256,\"why\":\"not-tried\"}]"
            ) && lines[0].contains("a.bin")
                && lines[0].contains("\"read_past\":true"),
            "{family}: {}",
            lines[0]
        );
        let held = std::fs::read(&list).expect("read the list");
        let digest = format!(
            "{{\"bad_ranges\":{{\"bytes\":{},\"sha256\":\"{}\"}}}}",
            held.len(),
            sha256_hex(&held)
        );
        assert!(text.lines().any(|l| l == digest), "{family}: {text}");
        assert!(text.contains("\"bad_bytes\":1024"), "{family}: {text}");
        let (status, _, said) = run(&["--check-manifest", m]);
        assert_eq!(status, DEVIATED, "{family}: {said}");
        assert!(!said.contains("differs"), "{family}: {said}");
    }
}

#[test]
fn every_directory_a_bad_range_is_in_is_named_however_many_there_are() {
    // More than a run names of what an image itself holds, for which it points at `inspect`.
    let dir = scratch();
    let mut tree = Vec::new();
    for n in 0..40 {
        tree.push((format!("dir{n:02}/"), Vec::new()));
        tree.push((format!("dir{n:02}/within-{n:02}"), b"text".to_vec()));
    }
    let tree: Vec<(&str, Vec<u8>)> = tree.iter().map(|(n, b)| (&n[..], b.clone())).collect();
    let archive = at(&dir, "dirs.tar");
    std::fs::write(&archive, archive_of(&tree)).expect("write");
    let (family, options) = &every_family()[0];
    let image = at(&dir, "dirs.img");
    assert_eq!(
        code(&format_with(family, options, &archive, &[], &image)),
        OK
    );
    let bytes = std::fs::read(&image).expect("read");
    let mut list = String::new();
    for n in 0..40 {
        let name = format!("within-{n:02}");
        let found = bytes.windows(name.len()).position(|w| w == name.as_bytes());
        list += &format!("{} 9 failed\n", found.expect("the directory's block"));
    }
    let bad = at(&dir, "dirs.bad");
    std::fs::write(&bad, list).expect("write");
    let (i, l) = (image.to_str().expect("text"), bad.to_str().expect("text"));
    let out = run(&["extract", i, "--bad-ranges", l, "--list"]);
    assert_eq!(code(&out), DEVIATED);
    let said = String::from_utf8_lossy(&out.stderr);
    for n in 0..40 {
        assert!(said.contains(&format!("/dir{n:02}: ")), "{n}: {said}");
    }
    assert!(!said.contains("inspect"), "{said}");
}

#[test]
fn a_file_of_more_bad_ranges_than_a_run_holds_is_named_and_recorded_whole() {
    let dir = scratch();
    let body = |salt: u32| -> Vec<u8> {
        (0..60_000u32)
            .flat_map(|n| (n.wrapping_mul(2_654_435_761) ^ salt).to_le_bytes())
            .collect()
    };
    let files = [("a.bin", body(1)), ("b.bin", body(2))];
    let archive = at(&dir, "two.tar");
    std::fs::write(&archive, archive_of(&files)).expect("write");
    let (family, options) = &every_family()[1];
    let image = at(&dir, "two.img");
    assert_eq!(
        code(&format_with(family, options, &archive, &[], &image)),
        OK
    );
    // As many ranges in the first file as a run holds of all of them, and one in the second.
    let bytes = std::fs::read(&image).expect("read");
    let [first, second] = [0, 1].map(|n: usize| stored_at(&bytes, &files[n].1, 1024) - 1024);
    let mut list = format!("{second} 1 failed\n");
    for n in 0..100_000 {
        list += &format!("{} 1 failed\n", first + 2 * n);
    }
    let bad = at(&dir, "two.bad");
    std::fs::write(&bad, list).expect("write");
    let (i, l) = (image.to_str().expect("text"), bad.to_str().expect("text"));

    // The bound is on what the files declare, and the ranges are found by reading them: a run
    // that begins under it ends under it.
    let manifest = at(&dir, "two.manifest");
    let m = manifest.to_str().expect("text");
    let held = ["--max-total-bytes", "1000000", "--manifest", m];
    for how in [&["--to-tar", "-"][..], &held] {
        let out = run(&[&["extract", i, "--bad-ranges", l][..], how].concat());
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(code(&out), DEVIATED, "{said}");
        assert!(said.contains("and 99996 more parts"), "{said}");
        let other = "/b.bin: read from bad ranges: parts that a manifest names";
        assert!(said.contains(other), "{said}");
    }
    let recorded = std::fs::read_to_string(&manifest).expect("read");
    assert_eq!(recorded.matches(r#""why":"failed""#).count(), 100_001);
}

#[test]
fn a_list_of_bad_ranges_counts_from_the_start_of_the_image_file() {
    let dir = scratch();
    let (family, options) = every_family()[0].clone();
    let (image, _) = with_bad_ranges(&dir, family, &options);
    let content = &listed_files()[0].1;
    let fs = std::fs::read(&image).expect("read the image");
    let mut disk = vec![0u8; 1 << 20];
    put_mbr(&mut disk[..512], 2048, (fs.len() / 512) as u32);
    disk.extend_from_slice(&fs);
    let path = at(&dir, "disk.img");
    std::fs::write(&path, &disk).expect("write the disk");
    let list = at(&dir, "disk.bad");
    // More parts than a line names, one of them the file's last bytes.
    let mut text = String::new();
    for from in (0..6 * 4096).step_by(4096) {
        text += &format!("{} 100 failed\n", stored_at(&disk, content, from));
    }
    let end = stored_at(&disk, content, content.len() - 128 - 512 - 512) + 1024;
    text += &format!("{end} 512 failed\n");
    std::fs::write(&list, text).expect("write the list");
    let (d, l) = (path.to_str().expect("text"), list.to_str().expect("text"));
    for span in [&["--partition", "1"][..], &["--offset", "1048576"]] {
        let argv = [&["extract", d, "--bad-ranges", l, "--cat", "/a.bin"], span].concat();
        let out = run(&argv);
        assert_eq!(code(&out), DEVIATED);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains(
                "/a.bin: read from bad ranges: 100 bytes at 0 (failed), 100 bytes at 4096 \
                 (failed), 100 bytes at 8192 (failed), 100 bytes at 12288 (failed), and 3 more \
                 parts\n"
            ),
            "{said}"
        );
        assert!(
            said.contains("lists 7 ranges: 728 of the bytes listed were read"),
            "{said}"
        );
    }
}

#[test]
fn a_file_no_path_leads_to_is_named_by_its_bad_ranges_too() {
    let dir = scratch();
    let content = &listed_files()[0].1;
    // An ext4 whose root directory's inode is lost, and a FAT32 with the file deleted.
    let families = every_family();
    let (image, list) = with_bad_ranges(&dir, families[0].0, &families[0].1);
    let mut bytes = std::fs::read(&image).expect("read the image");
    let root = inode_table_offset(&bytes) + 256;
    bytes[root..root + 256].fill(0xee);
    std::fs::write(&image, bytes).expect("write the image");
    let (fat, fat_list) = with_bad_ranges(&dir, families[1].0, &families[1].1);
    let mut volume = Fat32::read(&fat);
    let entry = volume.entry(b"A       BIN");
    let clusters = content.len().div_ceil(usize::from(volume.bytes[13]) * 512);
    let first = volume.first(entry);
    volume.delete(entry, first, clusters as u32);
    std::fs::write(&fat, &volume.bytes).expect("write the image");
    for (image, list, how) in [(image, list, "--unreached"), (fat, fat_list, "--deleted")] {
        let (i, l) = (image.to_str().expect("text"), list.to_str().expect("text"));
        let out = run(&["extract", i, how, "--bad-ranges", l, "--to-tar", "-"]);
        assert_eq!(code(&out), DEVIATED);
        let said = String::from_utf8_lossy(&out.stderr);
        let named: Vec<&str> = said
            .lines()
            .filter(|l| l.contains("read from bad ranges: "))
            .collect();
        assert_eq!(named.len(), 1, "{how}: {said}");
        assert!(
            named[0].contains("512 bytes at 1024 (failed), 256 bytes at 8448 (failed)"),
            "{how}: {said}"
        );
        assert!(
            said.contains("1024 of the bytes listed were read"),
            "{said}"
        );
    }
}

/// A sector of a FAT volume's first table that is lost and listed costs no file. The run says that
/// another copy was read and exits 0, and one whose second table is not the first's says that.
#[test]
fn a_fat_volumes_second_table_is_read_where_the_first_is_in_a_bad_range() {
    let dir = scratch();
    let families = every_family();
    let (image, list) = with_bad_ranges(&dir, families[1].0, &families[1].1);
    let mut volume = Fat32::read(&image);
    let tables = volume.tables.clone();
    let first = volume.first(volume.entry(b"A       BIN"));
    volume.bytes[tables[0]..tables[0] + 512].fill(0);
    std::fs::write(&image, &volume.bytes).expect("write the image");
    std::fs::write(&list, format!("{} 512 failed\n", tables[0])).expect("write the list");
    let (i, l) = (image.to_str().expect("text"), list.to_str().expect("text"));
    let manifest = at(&dir, "second.jsonl");
    let m = manifest.to_str().expect("a text path");
    let run = |argv: &[&str]| {
        let out = run(&[&["extract", i, "--bad-ranges", l], argv].concat());
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (code(&out), out.stdout, said)
    };
    for how in [&[][..], &["--strict"]] {
        let (status, stdout, said) = run(&[&["--cat", "/a.bin"], how].concat());
        assert_eq!(status, OK, "{said}");
        assert!(stdout == listed_files()[0].1, "the file whole");
        assert!(
            said.contains(
                "0 of the bytes listed were read, and another copy was read in place of "
            ),
            "{said}"
        );
        assert!(!said.contains("bad ranges: "), "{said}");
        let (status, _, said) = run(&[&["--manifest", m, "--force"], how].concat());
        assert_eq!(status, OK, "{said}");
        let text = std::fs::read_to_string(&manifest).expect("read the manifest");
        assert!(text.contains("\"spared_bytes\":"), "{text}");
        assert!(!text.contains("\"bad_bytes\""), "{text}");
    }

    // An entry of the second table's next sector, which is listed in neither.
    volume.bytes[tables[1] + 512] ^= 1;
    std::fs::write(&image, &volume.bytes).expect("write the image");
    let (status, stdout, said) = run(&["--cat", "/a.bin"]);
    assert_eq!(status, DEVIATED, "{said}");
    assert!(
        stdout == listed_files()[0].1 && first < 128,
        "the file whole"
    );
    assert!(
        said.contains("table 1 is read where bad ranges take in table 0, so what is read by it may be out of date"),
        "{said}"
    );
    assert_eq!(run(&["--strict", "--cat", "/a.bin"]).0, IMAGE_BAD);
}

/// A directory whose block is in the list is named by every run that reads its names, and a
/// strict one refuses it.
#[test]
fn a_directory_in_a_bad_range_is_named_with_what_may_be_missing() {
    let dir = scratch();
    let families = every_family();
    // The bytes of each file's name as its directory holds them, and what the directory is
    // called there. A directory of a FAT or exFAT volume is read as far as the slot that ends it.
    let forms: [(&str, [&[u8]; 2], &str); 5] = [
        ("ext4", [b"a.bin", b"b.bin"], "block is read from the 512"),
        (
            "fat32",
            [b"A       BIN", b"B       BIN"],
            "storage is read from the ",
        ),
        (
            "exfat",
            [b"a\0.\0b\0i\0n\0", b"b\0.\0b\0i\0n\0"],
            "storage is read from the ",
        ),
        ("btrfs", [b"a.bin", b"b.bin"], "storage is read from the "),
        ("apfs", [b"a.bin", b"b.bin"], "storage is read from the "),
    ];
    for (family, names, what) in forms {
        let (_, options) = families
            .iter()
            .find(|(held, _)| *held == family)
            .expect("a family");
        let (image, list) = with_bad_ranges(&dir, family, options);
        let bytes = std::fs::read(&image).expect("read the image");
        // The sector that holds both names, and in a btrfs, which keeps its metadata twice, each
        // copy of it.
        let holds = |sector: &[u8], name: &[u8]| sector.windows(name.len()).any(|at| at == name);
        let places: Vec<usize> = (0..bytes.len() / 512)
            .filter(|n| {
                names
                    .iter()
                    .all(|name| holds(&bytes[n * 512..][..512], name))
            })
            .map(|n| n * 512)
            .collect();
        let copies = if family == "btrfs" { 2 } else { 1 };
        assert_eq!(places.len(), copies, "{family}: the root's storage");
        let text: String = places
            .iter()
            .map(|at| format!("{at} 512 failed\n"))
            .collect();
        std::fs::write(&list, text).expect("write the list");
        let (i, l) = (
            image.to_str().expect("a text path"),
            list.to_str().expect("a text path"),
        );
        let begins = format!("/: the directory's {what}");
        let ends = " of the image, which are listed as bad: failed, so files may be missing from \
                    this directory";
        // The bytes a line names are in the first sector listed, and those of a btrfs are the
        // record's own.
        let names_it = |line: &str| {
            let at = line.split_once(&begins).and_then(|(_, rest)| {
                let (_, at) = rest.strip_suffix(ends)?.split_once(" at ")?;
                at.parse::<usize>().ok()
            });
            at.is_some_and(|at| (places[0]..places[0] + 512).contains(&at))
        };
        for argv in [&["--list"][..], &["--to-tar", "-"], &["--manifest", "-"]] {
            let run =
                |more: &[&str]| run(&[&["extract", i, "--bad-ranges", l], argv, more].concat());
            let out = run(&[]);
            let text = String::from_utf8_lossy(&out.stderr);
            assert_eq!(code(&out), DEVIATED, "{family}: {argv:?}: {text}");
            assert!(text.lines().any(names_it), "{family}: {argv:?}: {text}");
            // The entry that places a FAT or exFAT file is in its directory, and a small btrfs
            // keeps a file's inode beside its name, so its content is in doubt where a run reads
            // any.
            let whole = text.contains("/a.bin: read from bad ranges: ");
            let reads = argv[0] != "--list" && family != "ext4";
            assert_eq!(whole, reads, "{family}: {argv:?}: {text}");
            let refused = run(&["--strict"]);
            let text = String::from_utf8_lossy(&refused.stderr);
            assert_ne!(code(&refused), OK, "{family}: {argv:?}: {text}");
            assert!(
                text.contains("over a bad range"),
                "{family}: {argv:?}: {text}"
            );
        }
    }
}

#[test]
fn a_list_that_is_no_list_of_ranges_is_refused_before_anything_is_written() {
    let dir = scratch();
    let (family, options) = every_family()[0].clone();
    let (image, list) = with_bad_ranges(&dir, family, &options);
    let i = image.to_str().expect("text");
    let wrong = at(&dir, "wrong.bad");
    std::fs::write(&wrong, "0 512 failed\n512 x failed\n").expect("write");
    let tar = at(&dir, "out.tar");
    let t = tar.to_str().expect("text");
    let extract = |list: &Path, to: &str| {
        let list = list.to_str().expect("text");
        let out = run(&["extract", i, "--bad-ranges", list, "--to-tar", to]);
        (
            code(&out),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (status, said) = extract(&wrong, t);
    assert_eq!(status, OPERATIONAL, "{said}");
    assert!(
        said.contains("wrong.bad: line 2: the length is not"),
        "{said}"
    );
    let (status, said) = extract(&at(&dir, "none.bad"), t);
    assert_eq!(status, OPERATIONAL, "{said}");
    assert!(said.contains("none.bad"), "{said}");
    assert!(!tar.exists(), "nothing is written");
    // The list is read, so it is no place to write, whatever `--force` says.
    let held = std::fs::read(&list).expect("read the list");
    let l = list.to_str().expect("text");
    let (status, said) = extract(&list, l);
    assert_eq!(status, OPERATIONAL, "{said}");
    let out = run(&["extract", i, "--bad-ranges", l, "--manifest", l, "--force"]);
    assert_eq!(code(&out), OPERATIONAL);
    assert_eq!(std::fs::read(&list).expect("read the list"), held);
    // The option is a way of reading files out, and no other command takes it.
    for command in ["inspect", "detect"] {
        assert_eq!(
            code(&run(&[command, i, "--bad-ranges", l])),
            USAGE,
            "{command}"
        );
    }
}

/// A tar archive of directories enough that the records of most are in tree blocks of their
/// own, each file under a name no other has.
fn directories_archive() -> Vec<u8> {
    use tar::{Builder, EntryType, Header};
    let mut b = Builder::new(Vec::new());
    let mut add = |path: String, kind: EntryType, data: &[u8]| {
        let mut h = Header::new_ustar();
        h.set_path(&path).expect("a path");
        h.set_entry_type(kind);
        h.set_mode(if kind == EntryType::Directory {
            0o755
        } else {
            0o644
        });
        h.set_mtime(1_700_000_000);
        h.set_uid(1000);
        h.set_gid(1000);
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append(&h, data).expect("append");
    };
    for d in 0..16 {
        add(format!("dir{d:02}/"), EntryType::Directory, b"");
        for f in 0..12 {
            let name = format!("dir{d:02}/the file {f:02} of directory {d:02}");
            add(
                name,
                EntryType::Regular,
                format!("content {d} {f}\n").as_bytes(),
            );
        }
    }
    b.into_inner().expect("an archive")
}

#[test]
fn extract_unreached_reads_what_a_lost_tree_block_cut_off() {
    let dir = scratch();
    let archive = at(&dir, "directories.tar");
    std::fs::write(&archive, directories_archive()).expect("write the archive");
    let a = archive.to_str().expect("a text path");
    let word = |block: &[u8], at: usize| {
        u32::from_le_bytes(block[at..at + 4].try_into().expect("four bytes"))
    };
    // A leaf of the tree of files: a btrfs block owned by tree 5 at level 0, and an APFS node
    // of the file-system tree that is a leaf.
    let btrfs_leaf = |block: &[u8]| {
        block[88..96] == 5u64.to_le_bytes() && block[100] == 0 && word(block, 96) > 0
    };
    let apfs_leaf = |block: &[u8]| {
        matches!(word(block, 24) & 0xffff, 2 | 3) && word(block, 28) == 14 && block[32] & 2 != 0
    };
    type Leaf<'a> = &'a dyn Fn(&[u8]) -> bool;
    let families: [(&str, &[&str], Leaf<'_>, bool); 2] = [
        (
            "btrfs",
            &[
                "--fsid",
                FSID,
                "--node-size",
                "4096",
                "--metadata-profile",
                "single",
            ],
            &btrfs_leaf,
            false,
        ),
        (
            "apfs",
            &["--container-uuid", CONTAINER_UUID, "--volume", APFS_VOLUME],
            &apfs_leaf,
            true,
        ),
    ];
    for (family, options, is_leaf, unchecked) in families {
        let image = at(&dir, &format!("{family}.img"));
        let i = image.to_str().expect("a text path");
        let mut args = vec!["format", "-t", family, "--size", "256M", "--time", TIME];
        args.extend_from_slice(options);
        args.extend_from_slice(&["--from-tar", a, i]);
        ok(&args);

        // On a sound filesystem a path reaches every inode, and that is said.
        let out = run(&["extract", i, "--unreached", "--to-tar", "-"]);
        assert_eq!(code(&out), OK, "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("inodes whose record reads has a path that reaches it"),
            "{family}: {said}"
        );

        // The first leaf whose loss leaves a directory of files with no inode that reads. The
        // root directory's own loss is another, met in a test of the library.
        let sound = std::fs::read(&image).expect("read the image");
        let damaged = at(&dir, &format!("{family}-damaged.img"));
        let d = damaged.to_str().expect("a text path");
        let leaves = (0..sound.len())
            .step_by(4096)
            .filter(|at| is_leaf(&sound[*at..*at + 4096]));
        let note =
            " (unreached; stands for the directory of that number, whose inode does not read)";
        let mut found = None;
        std::fs::write(&damaged, &sound).expect("write");
        // One byte of the copy is changed at a time, and put back.
        let set = |at: usize, byte: u8| {
            use std::os::unix::fs::FileExt;
            let file = std::fs::OpenOptions::new().write(true).open(&damaged);
            let file = file.expect("open the copy");
            file.write_all_at(&[byte], at as u64).expect("write a byte");
        };
        for leaf in leaves {
            let at = leaf + 200;
            set(at, sound[at] ^ 0x5a);
            let out = run(&["extract", d, "--unreached", "--list"]);
            let rows = String::from_utf8_lossy(&out.stdout).into_owned();
            // One directory is lost, and the root directory is not it.
            if rows.lines().filter(|row| row.ends_with(note)).count() != 1 {
                set(at, sound[at]);
                continue;
            }
            // A file below the name has the name its inode records.
            let there = rows.lines().find_map(|row| {
                let top = row.strip_suffix(note)?;
                let top = &top[top.rfind("/#")?..];
                let prefix = format!("{top}/the file 03 of directory ");
                let file = rows
                    .lines()
                    .find_map(|row| Some(&row[row.find(&prefix)?..]))?;
                Some((top.to_string(), prefix.len(), file.to_string()))
            });
            if let Some(there) = there {
                assert_eq!(code(&out), DEVIATED, "{family}");
                found = Some(there);
                break;
            }
            set(at, sound[at]);
        }
        let (top, prefix, there) =
            found.unwrap_or_else(|| panic!("{family}: no leaf loses a directory of files"));
        let (top, there) = (top.as_str(), there.as_str());
        let out = run(&["extract", d, "--unreached", "--list", "--json"]);
        let json = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            json.contains(r#""kind":"lost-directory""#)
                && json.contains(r#""held":"#)
                && json.contains(r#""unlinked":0"#),
            "{json}"
        );
        let number = &there[prefix..];
        let was = format!("/dir{number}/the file 03 of directory {number}");
        let out = run(&["extract", d, "--unreached", "--cat", there]);
        assert_eq!(out.stdout, ok(&["extract", i, "--cat", &was]), "{family}");
        // The path does not lead there by the filesystem's own tree, which reads the rest.
        assert_ne!(code(&run(&["extract", d, "--cat", &was])), OK, "{family}");
        let rest = run(&["extract", d, "--list"]);
        assert_eq!(
            code(&rest),
            DEVIATED,
            "{family}: {top}: {}",
            String::from_utf8_lossy(&rest.stderr)
        );
        let rest = String::from_utf8_lossy(&rest.stdout).into_owned();
        assert!(
            rest.lines().count() > 100 && !rest.contains(&was),
            "{family}: {rest}"
        );

        // The directory standing for the lost one is the tree's own, under that one's number.
        let out = run(&["extract", d, "--unreached", "--stat", top, "--json"]);
        let stat = String::from_utf8_lossy(&out.stdout);
        let number = format!(
            r#""inode":{},"#,
            top.rsplit([':', '#']).next().expect("a number")
        );
        assert!(
            stat.contains(&number) && stat.contains(r#""synthesized":["ownership","#),
            "{family}: {stat}"
        );

        // A run that reads content says so where nothing holds the content to what it was.
        let tar = at(&dir, &format!("{family}.tar"));
        let t = tar.to_str().expect("a text path");
        let out = run(&["extract", d, "--unreached", "--to-tar", t]);
        assert_eq!(code(&out), DEVIATED, "{family}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            said.contains("keeps no checksum of a file's content"),
            unchecked,
            "{family}: {said}"
        );
        let mut archive = tar::Archive::new(std::fs::File::open(&tar).expect("open"));
        let member = &format!(".{there}");
        let members: Vec<String> = archive
            .entries()
            .expect("entries")
            .map(|entry| {
                let entry = entry.expect("an entry");
                entry.path().expect("a path").to_string_lossy().into_owned()
            })
            .collect();
        assert!(
            members.contains(member),
            "{family}: the archive has no {member}: {members:?}"
        );

        // A manifest of the tree is one the tree is held to.
        let manifest = at(&dir, &format!("{family}.jsonl"));
        let m = manifest.to_str().expect("a text path");
        let recorded = run(&["extract", d, "--unreached", "--manifest", m]);
        assert_eq!(code(&recorded), DEVIATED, "{family}");
        let checked = run(&["extract", d, "--unreached", "--check-manifest", m]);
        assert_eq!(code(&checked), DEVIATED, "{family}");
        let text = std::fs::read_to_string(&manifest).expect("read");
        assert!(text.contains(r#""arguments":["--unreached"]"#), "{text}");
        assert!(
            text.contains(r#""unreached":{"kind":"lost-directory"}"#),
            "{family}: {text}"
        );
    }
}
