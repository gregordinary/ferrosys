//! Reading a filesystem whose journal needs recovery, held to e2fsprogs's own recovery.
//!
//! `debugfs` writes transactions into a journal and leaves the filesystem needing recovery,
//! and `debugfs journal_run` recovers a copy of it. The reader opens the filesystem as it was
//! left, and every block it presents must be the block that recovery leaves — except the two
//! a recovery rewrites to mark the filesystem recovered: the block holding the primary
//! superblock, and the journal's own superblock.
//!
//! The domain: the six tag layouts — journal checksums v3, v2, or none, each with and without
//! 64-bit block numbers — on an `mke2fs` filesystem; the default layout on one this crate
//! wrote; and, across them, every scenario in [`SCENARIOS`].
#![cfg(feature = "ext")]

mod util;

use std::io::{Cursor, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use ferrosys::ext::{
    FormatOptions, OpenOptions, ReadError, ReadPolicy, Reader, Severity, Timestamp, format,
};
use util::{available, tool};

const KIB: usize = 1024;
const MIB: u64 = 1024 * 1024;
const BLOCK: usize = KIB;
const MAGIC: u32 = 0xc03b_3998;

/// What recovery makes of a scenario's log, under a layout that checksums it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expect {
    /// Every transaction that committed soundly is applied.
    Replays,
    /// A copy fails its checksum and is skipped.
    SkipsCopies,
    /// A descriptor or revoke block fails its checksum, and nothing is applied.
    Aborts,
}

/// One log: the `debugfs` transactions that write it, then bytes of it to damage.
struct Scenario {
    name: &'static str,
    /// `journal_write` commands, one transaction each.
    transactions: &'static [&'static str],
    /// Bytes to flip, as (log block, offset within it): damage a log can come to by itself.
    damage: &'static [(u32, usize)],
    /// What recovery makes of it where the log carries checksums. A log without them has
    /// nothing to fail, so it replays whatever the damage left.
    expect: Expect,
}

/// Three single-block transactions: each is a descriptor, its data block, and a commit, so
/// the first occupies log blocks 1 to 3, the second 4 to 6, the third 7 to 9.
const THREE: &[&str] = &[
    "jw -b 2000 t1.bin",
    "jw -b 2001 t2.bin",
    "jw -b 2002 t3.bin",
];

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "three transactions",
        transactions: THREE,
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a later revoke",
        transactions: &["jw -b 2000 t1.bin", "jw -r 2000 t2.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a revoke in the same transaction",
        transactions: &["jw -b 2000 -r 2000 t1.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a block logged after its revoke",
        transactions: &["jw -r 2000 t1.bin", "jw -b 2000 t2.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "the last copy applies",
        transactions: &["jw -b 2000 t1.bin", "jw -b 2000 t2.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "an uncommitted transaction",
        transactions: &["jw -b 2000 t1.bin", "jw -b 2001 -c t2.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "an uncommitted revoke",
        transactions: &["jw -b 2000 t1.bin", "jw -r 2000 -c t2.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "an escaped block",
        transactions: &["jw -b 2002 magic.bin"],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "several blocks and a revoke",
        transactions: &[
            "jw -b 2000,2001 t1.bin",
            "jw -b 2001 t2.bin",
            "jw -b 2002,2003 -r 2000 t3.bin",
        ],
        damage: &[],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a damaged copy in the second transaction",
        transactions: THREE,
        damage: &[(5, 100)],
        expect: Expect::SkipsCopies,
    },
    Scenario {
        name: "a damaged copy in the first transaction",
        transactions: THREE,
        damage: &[(2, 100)],
        expect: Expect::SkipsCopies,
    },
    Scenario {
        name: "a damaged later copy leaves the earlier one",
        transactions: &["jw -b 2000 t1.bin", "jw -b 2000 t2.bin"],
        damage: &[(5, 100)],
        expect: Expect::SkipsCopies,
    },
    Scenario {
        name: "a damaged descriptor",
        transactions: THREE,
        damage: &[(4, BLOCK - 1)],
        expect: Expect::Aborts,
    },
    Scenario {
        name: "a damaged commit checksum",
        transactions: THREE,
        damage: &[(6, 0x10)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a damaged commit magic",
        transactions: THREE,
        damage: &[(6, 0)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a descriptor out of sequence",
        transactions: THREE,
        damage: &[(4, 11)],
        expect: Expect::Replays,
    },
    // A log torn while its last transaction was being written: the transaction's records
    // are damaged and no commit record follows them. The one before it is recovered.
    Scenario {
        name: "a damaged descriptor in a transaction that did not commit",
        transactions: &["jw -b 2000 t1.bin", "jw -b 2001 -c t2.bin"],
        damage: &[(4, BLOCK - 1)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a descriptor damaged among its tags in a transaction that did not commit",
        transactions: &["jw -b 2000 t1.bin", "jw -b 2001 -c t2.bin"],
        damage: &[(4, 40)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a damaged revoke block in a transaction that did not commit",
        transactions: &["jw -b 2000 t1.bin", "jw -r 2000 -c t2.bin"],
        damage: &[(4, BLOCK - 1)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a revoke block with a damaged count in a transaction that did not commit",
        transactions: &["jw -b 2000 t1.bin", "jw -r 2000 -c t2.bin"],
        damage: &[(4, 0x0d)],
        expect: Expect::Replays,
    },
    Scenario {
        name: "a damaged revoke block",
        transactions: &[
            "jw -b 2000 t1.bin",
            "jw -r 2000 t2.bin",
            "jw -b 2002 t3.bin",
        ],
        damage: &[(4, BLOCK - 1)],
        expect: Expect::Aborts,
    },
];

/// How `debugfs` is asked to set up the journal's checksums.
#[derive(Clone, Copy, Debug)]
enum Checksums {
    V3,
    V2,
    None,
}

impl Checksums {
    fn open(self) -> &'static str {
        match self {
            Checksums::V3 => "jo -c -v 3",
            Checksums::V2 => "jo -c -v 2",
            Checksums::None => "jo",
        }
    }
}

/// A scratch directory holding the transactions' data files.
struct Workspace {
    dir: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("scratch directory");
        // Four blocks of one byte each, so which transaction's copy reached a block is
        // readable off its first byte; and a block that begins with the log's magic, which
        // the log must escape.
        for (name, byte) in [("t1.bin", 0x11u8), ("t2.bin", 0x22), ("t3.bin", 0x33)] {
            std::fs::write(dir.path().join(name), vec![byte; 4 * BLOCK]).expect("data file");
        }
        let mut magic = vec![0x77u8; BLOCK];
        magic[..4].copy_from_slice(&MAGIC.to_be_bytes());
        std::fs::write(dir.path().join("magic.bin"), magic).expect("data file");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

/// An `mke2fs` filesystem of 32 MiB at 1 KiB blocks, with or without `64bit`.
fn mke2fs_base(ws: &Workspace, wide: bool) -> Vec<u8> {
    mke2fs_base_of(ws, wide, "32M")
}

/// The same, `size` long as `mke2fs` reads one.
fn mke2fs_base_of(ws: &Workspace, wide: bool, size: &str) -> Vec<u8> {
    let path = ws.path("base.img");
    let _ = std::fs::remove_file(&path);
    let mut cmd = tool("mke2fs");
    cmd.args(["-q", "-F", "-t", "ext4", "-b", "1024"]);
    if !wide {
        cmd.args(["-O", "^64bit"]);
    }
    let out = cmd.arg(&path).arg(size).output().expect("mke2fs");
    assert!(
        out.status.success(),
        "mke2fs: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&path).expect("read the base")
}

/// A filesystem this crate wrote, of 32 MiB at 1 KiB blocks, in its default profile.
fn ferrosys_base() -> Vec<u8> {
    let mut o = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [0u8; 16]);
    o.feature = o.feature.with_block_size(1024);
    format(ferrosys::ext::TreeBuilder::new(), 32 * MIB, o)
        .expect("format")
        .into_bytes()
}

/// Run `debugfs -w` with `commands` over the image at `path`.
fn debugfs(ws: &Workspace, path: &Path, commands: &[String]) {
    let script = ws.path("script");
    std::fs::write(&script, commands.join("\n") + "\n").expect("script");
    let out = tool("debugfs")
        .current_dir(ws.dir.path())
        .arg("-w")
        .arg("-f")
        .arg(&script)
        .arg(path)
        .output()
        .expect("debugfs");
    assert!(
        out.status.success(),
        "debugfs: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The block of the image holding log block `n`. The journal `mke2fs` and this crate make is
/// one contiguous run, which the test asserts rather than assumes.
fn log_home(ws: &Workspace, path: &Path, n: u32) -> u64 {
    let out = tool("debugfs")
        .current_dir(ws.dir.path())
        .arg("-R")
        .arg(format!("bmap <8> {n}"))
        .arg(path)
        .output()
        .expect("debugfs bmap");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("bmap of log block {n}: {:?}", out))
}

/// Flip one byte of the log.
fn damage(ws: &Workspace, path: &Path, n: u32, offset: usize) {
    let at = log_home(ws, path, n) * BLOCK as u64 + offset as u64;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open");
    let mut byte = [0u8; 1];
    f.seek(SeekFrom::Start(at)).expect("seek");
    f.read_exact(&mut byte).expect("read");
    byte[0] ^= 0xff;
    f.seek(SeekFrom::Start(at)).expect("seek");
    f.write_all(&byte).expect("write");
}

/// The image the oracle's recovery leaves, from a copy of `dirty`.
fn recovered(ws: &Workspace, dirty: &Path) -> Vec<u8> {
    let copy = ws.path("recovered.img");
    std::fs::copy(dirty, &copy).expect("copy");
    let out = tool("debugfs")
        .arg("-w")
        .arg("-R")
        .arg("journal_run")
        .arg(&copy)
        .output()
        .expect("debugfs journal_run");
    assert!(
        out.status.success(),
        "journal_run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&copy).expect("read the recovered image")
}

/// Hold the reader's view of `dirty` to the oracle's recovery of it, block for block, and the
/// two policies to what `expect` says recovery makes of the log.
fn hold(ws: &Workspace, label: &str, dirty: &Path, expect: Expect) {
    let bytes = std::fs::read(dirty).expect("read the dirty image");
    let oracle = recovered(ws, dirty);
    let journal_superblock = log_home(ws, dirty, 0);

    // The strict policy refuses what recovery cannot apply whole.
    let strict = Reader::open(Cursor::new(bytes.as_slice()));
    match expect {
        Expect::Replays => {
            let r = strict.unwrap_or_else(|e| panic!("{label}: a strict open: {e}"));
            assert!(r.needs_recovery(), "{label}");
            assert!(r.journal_replay().is_some(), "{label}: replayed");
        }
        Expect::SkipsCopies => assert!(
            matches!(strict, Err(ReadError::JournalCopyChecksum { .. })),
            "{label}: {:?}",
            strict.err()
        ),
        Expect::Aborts => assert!(
            matches!(strict, Err(ReadError::ChecksumMismatch { object, .. }) if object.starts_with("journal")),
            "{label}: {:?}",
            strict.err()
        ),
    }

    // The lenient policy reads what recovery leaves, and a scan says what it could not apply.
    let mut r = Reader::open_with(
        Cursor::new(bytes.as_slice()),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .unwrap_or_else(|e| panic!("{label}: a lenient open: {e}"));
    let blocks = r.superblock().blocks_count;
    assert_eq!(oracle.len() as u64, blocks * BLOCK as u64, "{label}");
    let mut differ = Vec::new();
    for block in 0..blocks {
        if block == 1 || block == journal_superblock {
            continue;
        }
        let at = block as usize * BLOCK;
        let ours = r.read_block(block).expect("read a block");
        if ours != oracle[at..at + BLOCK] {
            differ.push(block);
        }
    }
    assert!(
        differ.is_empty(),
        "{label}: blocks unlike the oracle's: {differ:?}"
    );
    // A filesystem needing recovery was not cleanly unmounted, which a scan names whatever
    // recovery made of the log. Anything past that is what recovery could not apply.
    let findings = r.scan();
    let unclean = ReadError::NotCleanlyUnmounted.anomaly();
    assert!(
        findings.anomalies().contains(&unclean),
        "{label}: the scan names the unclean shutdown: {:?}",
        findings.anomalies()
    );
    let rest: Vec<_> = findings
        .anomalies()
        .iter()
        .filter(|a| **a != unclean)
        .collect();
    match expect {
        Expect::Replays => assert!(rest.is_empty(), "{label}: {rest:?}"),
        Expect::SkipsCopies | Expect::Aborts => {
            assert!(!rest.is_empty(), "{label}: the scan names the fault");
        }
    }
}

/// Write `scenario`'s log into a copy of `base`, damage it, and hold the reader to it.
fn run(ws: &Workspace, base: &[u8], checksums: Checksums, label: &str, scenario: &Scenario) {
    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, base).expect("write the base");
    let mut commands = vec![checksums.open().to_string()];
    commands.extend(scenario.transactions.iter().map(|t| (*t).to_string()));
    commands.push("jc".to_string());
    debugfs(ws, &dirty, &commands);
    for &(n, offset) in scenario.damage {
        damage(ws, &dirty, n, offset);
    }
    let expect = match checksums {
        Checksums::None => Expect::Replays,
        Checksums::V2 | Checksums::V3 => scenario.expect,
    };
    hold(ws, &format!("{label}, {}", scenario.name), &dirty, expect);
}

#[test]
fn every_block_is_what_recovery_leaves() {
    if !available("debugfs") || !available("mke2fs") {
        return;
    }
    let ws = Workspace::new();
    let mut held = 0;
    for wide in [true, false] {
        let base = mke2fs_base(&ws, wide);
        for checksums in [Checksums::V3, Checksums::V2, Checksums::None] {
            let label = format!("{checksums:?}, {}", if wide { "64-bit" } else { "32-bit" });
            for scenario in SCENARIOS {
                run(&ws, &base, checksums, &label, scenario);
                held += 1;
            }
        }
    }
    let ours = ferrosys_base();
    for scenario in SCENARIOS {
        run(
            &ws,
            &ours,
            Checksums::V3,
            "this crate's filesystem",
            scenario,
        );
        held += 1;
    }
    assert_eq!(held, 7 * SCENARIOS.len());
}

#[test]
fn a_log_that_wraps_past_the_journal_end_is_followed() {
    // The log continues at the journal's first log block after its last. A sound log is
    // moved so it begins two blocks before the end, which puts the wrap inside the first
    // transaction's data, and the journal superblock is pointed at the new start.
    if !available("debugfs") || !available("mke2fs") {
        return;
    }
    let ws = Workspace::new();
    let base = mke2fs_base(&ws, true);
    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, &base).expect("write the base");
    let mut commands = vec![Checksums::V3.open().to_string()];
    commands.extend(THREE.iter().map(|t| (*t).to_string()));
    commands.push("jc".to_string());
    debugfs(&ws, &dirty, &commands);

    let mut image = std::fs::read(&dirty).expect("read");
    let home = |n: u32| log_home(&ws, &dirty, n) as usize * BLOCK;
    let jsb = home(0);
    let max_len = u32::from_be_bytes(image[jsb + 0x10..jsb + 0x14].try_into().unwrap());
    let first = u32::from_be_bytes(image[jsb + 0x14..jsb + 0x18].try_into().unwrap());
    let log: Vec<Vec<u8>> = (1..=9)
        .map(|n| image[home(n)..home(n) + BLOCK].to_vec())
        .collect();
    for n in 1..=9 {
        image[home(n)..home(n) + BLOCK].fill(0);
    }
    let start = max_len - 2;
    let mut at = start;
    for block in &log {
        image[home(at)..home(at) + BLOCK].copy_from_slice(block);
        at = if at + 1 >= max_len { first } else { at + 1 };
    }
    image[jsb + 0x1c..jsb + 0x20].copy_from_slice(&start.to_be_bytes());
    // The journal superblock's checksum covers the start: crc32c over the record with the
    // checksum's own four bytes as zero.
    let record = &image[jsb..jsb + 1024];
    let c = ferrosys::crc32c(!0, &record[..0xfc]);
    let c = ferrosys::crc32c(c, &[0u8; 4]);
    let c = ferrosys::crc32c(c, &record[0x100..]);
    image[jsb + 0xfc..jsb + 0x100].copy_from_slice(&c.to_be_bytes());
    std::fs::write(&dirty, &image).expect("write");

    hold(&ws, "a wrapped log", &dirty, Expect::Replays);
    let r = Reader::open(Cursor::new(image.as_slice())).expect("open");
    assert_eq!(r.journal_replay().expect("replayed").transactions, 3);
}

#[test]
fn transaction_numbers_wrap_past_the_top_of_their_range() {
    // Sequence numbers are 32 bits and wrap. A log whose first transaction is the last
    // number below 2^32 and whose third revokes the first's block is followed across the
    // wrap, and the revoke still reaches back.
    if !available("debugfs") || !available("mke2fs") {
        return;
    }
    let ws = Workspace::new();
    let mut base = mke2fs_base(&ws, true);
    // The journal superblock of a fresh filesystem expects sequence 1; it is set to expect
    // 2^32 - 2, and its checksum is left for `debugfs` to rewrite when it opens the journal
    // with checksums.
    let path = ws.path("base.img");
    std::fs::write(&path, &base).expect("write");
    let jsb = log_home(&ws, &path, 0) as usize * BLOCK;
    base[jsb + 0x18..jsb + 0x1c].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
    let scenario = Scenario {
        name: "sequence numbers past 2^32",
        transactions: &[
            "jw -b 2000 t1.bin",
            "jw -b 2001 t2.bin",
            "jw -b 2002 -r 2000 t3.bin",
        ],
        damage: &[],
        expect: Expect::Replays,
    };
    run(&ws, &base, Checksums::None, "a fresh journal", &scenario);
}

#[test]
fn a_journaled_superblock_is_the_superblock_read() {
    // A transaction carrying the block that holds the primary superblock: recovery writes it
    // home, and the reader reads the superblock through the replay. Here the copy changes the
    // label, and it is held to every check the home copy is.
    if !available("debugfs") || !available("mke2fs") {
        return;
    }
    let ws = Workspace::new();
    let base = mke2fs_base(&ws, true);
    let mut block = base[BLOCK..2 * BLOCK].to_vec();
    block[0x78..0x88].copy_from_slice(b"from-the-journal");
    // The superblock's own checksum covers the label: crc32c over everything before it,
    // stored little-endian.
    let c = ferrosys::crc32c(!0, &block[..0x3fc]);
    block[0x3fc..].copy_from_slice(&c.to_le_bytes());
    std::fs::write(ws.path("sb.bin"), &block).expect("write");

    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, &base).expect("write the base");
    debugfs(
        &ws,
        &dirty,
        &[
            Checksums::V3.open().to_string(),
            "jw -b 1 sb.bin".to_string(),
            "jc".to_string(),
        ],
    );
    let bytes = std::fs::read(&dirty).expect("read");
    let oracle = recovered(&ws, &dirty);
    let r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
    assert_eq!(&r.superblock().volume_name, b"from-the-journal");
    assert_eq!(&oracle[BLOCK + 0x78..BLOCK + 0x88], b"from-the-journal");
}

#[test]
fn a_superblock_the_journal_replaces_is_held_to_what_opens_it() {
    // A journal carrying a sound superblock over a home copy damaged in one field. A checker
    // opens the copy on disk before it has a journal to recover, so a field that opening rests
    // on is a fault whatever the journal holds, and one it does not rest on is repaired by the
    // recovery. Which is which is the pinned `e2fsck`'s to say, and it differs between a
    // filesystem of several block groups, which has a backup to go on from, and one of one.
    if !available("debugfs") || !available("mke2fs") || !available("e2fsck") {
        return;
    }
    for size in ["32M", "4M"] {
        hold_a_replaced_superblock_to_e2fsck(size);
    }
}

/// Damage the superblock on disk of a filesystem `size` long a field at a time, under a journal
/// holding a sound one, and hold what a read says of each to what the pinned `e2fsck` does.
fn hold_a_replaced_superblock_to_e2fsck(size: &str) {
    let ws = Workspace::new();
    let base = mke2fs_base_of(&ws, true, size);
    std::fs::write(ws.path("sb.bin"), &base[BLOCK..2 * BLOCK]).expect("write");
    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, &base).expect("write the base");
    debugfs(
        &ws,
        &dirty,
        &[
            Checksums::V3.open().to_string(),
            "jw -b 1 sb.bin".to_string(),
            "jc".to_string(),
        ],
    );
    let dirty = std::fs::read(&dirty).expect("read");
    let word = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(
            bytes[BLOCK + at..BLOCK + at + 4]
                .try_into()
                .expect("a word"),
        )
    };
    let blocks = word(&dirty, 0x04);
    let incompat = word(&dirty, 0x60);

    // The word damaged, what it holds, and whether the checksum over it is taken again.
    let cases = [
        ("nothing", 0x78, word(&dirty, 0x78), true),
        ("s_checksum", 0x78, 0x4141_4141, false),
        ("s_feature_incompat", 0x60, incompat | 0x4000_0000, true),
        ("s_rev_level", 0x4c, 2, true),
        ("s_log_cluster_size", 0x1c, 9, true),
        ("s_clusters_per_group", 0x24, 4096, true),
        ("s_journal_uuid", 0xd0, 77, true),
        ("s_log_groups_per_flex", 0x174, 40, true),
        ("s_r_blocks_count_lo", 0x08, blocks, true),
        ("s_reserved_gdt_blocks", 0xcc, 2000 << 16, true),
        ("two descriptor tables", 0x60, incompat | 0x10, true),
        ("s_blocks_count_lo", 0x04, blocks + 1, true),
        ("s_free_blocks_count_lo", 0x0c, 5, true),
    ];
    for (what, at, value, resealed) in cases {
        let mut bytes = dirty.clone();
        bytes[BLOCK + at..BLOCK + at + 4].copy_from_slice(&value.to_le_bytes());
        if resealed {
            let c = ferrosys::crc32c(!0, &bytes[BLOCK..BLOCK + 0x3fc]);
            bytes[BLOCK + 0x3fc..2 * BLOCK].copy_from_slice(&c.to_le_bytes());
        }
        let checked = ws.path("checked.img");
        std::fs::write(&checked, &bytes).expect("write");
        let status = tool("e2fsck")
            .args(["-f", "-y"])
            .arg(&checked)
            .output()
            .expect("e2fsck")
            .status
            .code()
            .expect("an exit status");
        // 0 is a journal recovered and nothing else to say. Past a copy it does not open, it
        // takes a backup and corrects the primary, or stops.
        let refused = status != 0;

        let lenient = OpenOptions::new().policy(ReadPolicy::Lenient);
        let mut r = Reader::open_with(Cursor::new(bytes.as_slice()), &lenient).expect(what);
        assert!(r.journal_replay().is_some(), "{what}");
        let report = r.scan();
        let named: Vec<_> = report
            .anomalies()
            .iter()
            .filter(|a| a.detail.contains("in the superblock on disk"))
            .collect();
        assert_eq!(
            !named.is_empty(),
            refused,
            "{size}, {what}: e2fsck {status}: {report:?}"
        );
        // The unclean shutdown is all that is said of the rest.
        let only_unclean = report
            .anomalies()
            .iter()
            .all(|a| a.severity == Severity::Cosmetic);
        assert_eq!(only_unclean, !refused, "{size}, {what}: {report:?}");
        if !refused {
            Reader::open(Cursor::new(bytes.as_slice())).expect(what);
        }
    }
}

#[test]
fn a_log_under_the_version_1_commit_checksum_is_refused_by_name() {
    // `debugfs` opening a journal with checksums on a filesystem without `metadata_csum`
    // writes the version 1 commit checksum, and `e2fsck` recovers such a log. This reader
    // does not compute that checksum, so a strict open refuses the log by name, and a
    // lenient one reads each block as its home holds it and a scan says why.
    if !available("debugfs") || !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let ws = Workspace::new();
    let path = ws.path("v1.img");
    let out = tool("mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "1024",
            "-O",
            "^metadata_csum",
        ])
        .arg(&path)
        .arg("32M")
        .output()
        .expect("mke2fs");
    assert!(out.status.success());
    debugfs(
        &ws,
        &path,
        &[
            "jo -c".to_string(),
            "jw -b 2000 t1.bin".to_string(),
            "jc".to_string(),
        ],
    );
    let bytes = std::fs::read(&path).expect("read");
    // The fixture is the case: the journal superblock's compatible features, the big-endian
    // word 0x24 bytes in, carry the checksum bit, 1, and no incompatible checksum version.
    let journal = log_home(&ws, &path, 0) as usize * BLOCK;
    let word =
        |at: usize| u32::from_be_bytes(bytes[journal + at..journal + at + 4].try_into().unwrap());
    assert_eq!(word(0x24) & 1, 1, "the version 1 checksum is on");
    assert_eq!(word(0x28) & (0x8 | 0x10), 0, "and neither later version");
    // And the oracle recovers it: block 2000 takes the transaction's copy.
    let recovered = {
        let copy = ws.path("v1-recovered.img");
        std::fs::copy(&path, &copy).expect("copy");
        let _ = tool("e2fsck")
            .arg("-fy")
            .arg(&copy)
            .output()
            .expect("e2fsck");
        std::fs::read(&copy).expect("read")
    };
    assert_eq!(recovered[2000 * BLOCK], 0x11, "e2fsck recovered the log");

    let strict = Reader::open(Cursor::new(bytes.as_slice()));
    assert!(
        matches!(
            strict,
            Err(ReadError::JournalUnsupported {
                feature: "the version 1 commit checksum",
                ..
            })
        ),
        "{:?}",
        strict.err()
    );
    let mut r = Reader::open_with(
        Cursor::new(bytes.as_slice()),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .expect("a lenient open");
    assert!(r.journal_replay().is_none(), "nothing was replayed");
    assert_eq!(
        r.read_block(2000).expect("read"),
        bytes[2000 * BLOCK..2001 * BLOCK],
        "the block reads as its home holds it"
    );
    let findings = r.scan();
    assert!(
        findings
            .anomalies()
            .iter()
            .any(|a| a.detail.contains("version 1 commit checksum")),
        "{:?}",
        findings.anomalies()
    );
}

/// What `e2fsck -fn` says of `bytes`, both streams together.
fn e2fsck_says(ws: &Workspace, bytes: &[u8]) -> String {
    let path = ws.path("checked.img");
    std::fs::write(&path, bytes).expect("write");
    let out = tool("e2fsck")
        .args(["-f", "-n"])
        .arg(&path)
        .output()
        .expect("e2fsck");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn a_log_holding_transactions_without_the_recovery_flag_is_named_and_refused_strictly() {
    // A filesystem whose journal holds a committed transaction and whose primary superblock
    // does not ask for recovery, which is what a superblock restored from a backup taken
    // while the filesystem was clean leaves. `e2fsck` reports it and offers to run the
    // journal. The home blocks are what a read returns, so a strict open refuses the
    // filesystem and a scan names the state.
    if !available("debugfs") || !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let ws = Workspace::new();
    let base = mke2fs_base(&ws, true);
    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, &base).expect("write the base");
    debugfs(
        &ws,
        &dirty,
        &[
            Checksums::V3.open().to_string(),
            "jw -b 2000 t1.bin".to_string(),
            "jc".to_string(),
        ],
    );
    let mut bytes = std::fs::read(&dirty).expect("read");
    // `s_feature_incompat` is the little-endian word 0x60 into the superblock, and
    // `needs_recovery` is its bit 0x4. The superblock's checksum covers it.
    let sb = BLOCK;
    assert_ne!(bytes[sb + 0x60] & 0x4, 0, "debugfs left the flag set");
    bytes[sb + 0x60] &= !0x4;
    let c = ferrosys::crc32c(!0, &bytes[sb..sb + 0x3fc]);
    bytes[sb + 0x3fc..sb + 0x400].copy_from_slice(&c.to_le_bytes());
    let said = e2fsck_says(&ws, &bytes);
    assert!(
        said.contains("needs_recovery flag is clear, but journal has data"),
        "the fixture is the state e2fsck names:\n{said}"
    );

    let strict = Reader::open(Cursor::new(bytes.as_slice()));
    assert!(
        matches!(
            strict,
            Err(ReadError::JournalHoldsTransactions { start: 1, .. })
        ),
        "{:?}",
        strict.err()
    );
    let mut r = Reader::open_with(
        Cursor::new(bytes.as_slice()),
        &OpenOptions::new().policy(ReadPolicy::Lenient),
    )
    .expect("a lenient open");
    assert!(r.journal_replay().is_none(), "nothing was replayed");
    assert_eq!(
        r.read_block(2000).expect("read"),
        bytes[2000 * BLOCK..2001 * BLOCK],
        "the block reads as its home holds it"
    );
    let findings = r.scan();
    let named: Vec<_> = findings
        .anomalies()
        .iter()
        .filter(|a| a.category == ferrosys::ext::Category::Journal)
        .collect();
    assert_eq!(named.len(), 1, "{:?}", findings.anomalies());
    assert_eq!(named[0].severity, ferrosys::ext::Severity::Integrity);

    // A new identity is refused untouched, a label's as a UUID's: running the journal
    // afterwards writes its copies home, and a new UUID would leave the log's checksums
    // seeded from the old one, which is what makes its transactions unrecoverable.
    let mut uuid = ferrosys::ext::IdentityChange::new();
    uuid.uuid = Some([0x5a; 16]);
    uuid.set_checksum_seed = true;
    let mut label = ferrosys::ext::IdentityChange::new();
    label.volume_name = Some(*b"renamed\0\0\0\0\0\0\0\0\0");
    for change in [uuid, label] {
        let mut image = bytes.clone();
        let refused = ferrosys::ext::rewrite_identity(&mut Cursor::new(&mut image), &change);
        assert!(
            matches!(
                refused,
                Err(ferrosys::ext::IdentityError::JournalHoldsTransactions)
            ),
            "{:?}",
            refused.err()
        );
        assert_eq!(image, bytes, "a refused rewrite writes nothing");
    }
}

#[test]
fn a_damaged_journal_superblock_on_a_clean_filesystem_is_reported() {
    // A filesystem that asks for no recovery still has a journal superblock, and a scan
    // holds it to its own checksum and to the journal file it describes. The base is a
    // filesystem the oracle recovered, so its journal is empty and, having been opened
    // with checksums, carries one over its superblock.
    if !available("debugfs") || !available("mke2fs") || !available("e2fsck") {
        return;
    }
    let ws = Workspace::new();
    let base = mke2fs_base(&ws, true);
    let dirty = ws.path("dirty.img");
    std::fs::write(&dirty, &base).expect("write the base");
    debugfs(
        &ws,
        &dirty,
        &[
            Checksums::V3.open().to_string(),
            "jw -b 2000 t1.bin".to_string(),
            "jc".to_string(),
        ],
    );
    let clean = recovered(&ws, &dirty);
    let journal = log_home(&ws, &dirty, 0) as usize * BLOCK;
    let word = |bytes: &[u8], at: usize| {
        u32::from_be_bytes(bytes[journal + at..journal + at + 4].try_into().unwrap())
    };
    assert_eq!(word(&clean, 0x1c), 0, "the recovered log is empty");
    assert_ne!(
        word(&clean, 0x28) & 0x10,
        0,
        "and its superblock is checksummed"
    );
    {
        let mut r = Reader::open(Cursor::new(clean.as_slice())).expect("open");
        assert!(r.scan().is_clean(), "{:?}", r.scan().anomalies());
    }

    // One byte of the record, under its checksum.
    let mut flipped = clean.clone();
    flipped[journal + 0x60] ^= 0xff;
    // And a length far past the journal file, under a checksum that holds: crc32c over the
    // record with its checksum word, the big-endian one at 0xfc, read as zero.
    let mut long = clean.clone();
    long[journal + 0x10..journal + 0x14].copy_from_slice(&0x7fff_ffffu32.to_be_bytes());
    long[journal + 0xfc..journal + 0x100].fill(0);
    let c = ferrosys::crc32c(!0, &long[journal..journal + BLOCK]);
    long[journal + 0xfc..journal + 0x100].copy_from_slice(&c.to_be_bytes());

    for (what, bytes, severity) in [
        (
            "a flipped byte",
            &flipped,
            ferrosys::ext::Severity::Integrity,
        ),
        (
            "a length past the file",
            &long,
            ferrosys::ext::Severity::Structural,
        ),
    ] {
        let said = e2fsck_says(&ws, bytes);
        assert!(
            said.to_lowercase()
                .contains("journal superblock is corrupt"),
            "{what}: the fixture is one e2fsck faults:\n{said}"
        );
        // The filesystem's own blocks are sound, so it opens under either policy, and the
        // scan is what says the journal is not.
        let mut r = Reader::open(Cursor::new(bytes.as_slice())).expect("open");
        let findings = r.scan();
        let named: Vec<_> = findings
            .anomalies()
            .iter()
            .filter(|a| a.category == ferrosys::ext::Category::Journal)
            .collect();
        assert_eq!(named.len(), 1, "{what}: {:?}", findings.anomalies());
        assert_eq!(named[0].severity, severity, "{what}");
    }
}

#[test]
fn a_version_1_journal_superblock_at_rest_is_read_and_left_where_it_is() {
    // The record an early ext3 wrote: block type 3, and nothing from the feature words on, its
    // UUID among them. The pinned `e2fsck` takes a clean filesystem holding one, so the scan
    // does, and a filesystem given a new UUID keeps the record it has.
    if !available("e2fsck") {
        return;
    }
    let mut options = FormatOptions::new([0x42; 16], Timestamp::from_secs(1_700_000_000), [1; 16]);
    options.feature = ferrosys::ext::FeatureSet::EXT3;
    let mut image = format(ferrosys::ext::TreeBuilder::new(), 32 * MIB, options)
        .expect("format an ext3")
        .into_bytes();
    let be = |word: u32| word.to_be_bytes();
    let record = (0..image.len() / (4 * KIB))
        .position(|block| image[block * 4 * KIB..][..8] == [be(MAGIC), be(4)].concat()[..])
        .expect("the journal's superblock")
        * 4
        * KIB;
    image[record + 4..record + 8].copy_from_slice(&be(3));
    image[record + 0x24..record + KIB].fill(0);

    let file = tempfile::NamedTempFile::new().expect("temp");
    std::fs::write(file.path(), &image).expect("write the image");
    util::e2fsck_clean(file.path()).expect("e2fsck takes the record");
    let scan = |image: &[u8]| Reader::open(Cursor::new(image)).expect("open").scan();
    assert!(scan(&image).is_clean(), "{:?}", scan(&image).anomalies());

    let kept = image[record..record + KIB].to_vec();
    let mut change = ferrosys::ext::IdentityChange::new();
    change.uuid = Some([0x5a; 16]);
    let report =
        ferrosys::ext::rewrite_identity(&mut Cursor::new(&mut image), &change).expect("a new UUID");
    assert!(!report.journal_superblock, "the record holds no UUID");
    assert_eq!(image[record..record + KIB], kept[..]);
    assert!(scan(&image).is_clean(), "{:?}", scan(&image).anomalies());
    std::fs::write(file.path(), &image).expect("write the image");
    util::e2fsck_clean(file.path()).expect("e2fsck takes the rewritten filesystem");

    // A log start in it is a log that holds transactions, as in a record of the second version.
    image[record + 0x1c..record + 0x20].copy_from_slice(&be(1));
    assert!(matches!(
        Reader::open(Cursor::new(&image)).map(drop),
        Err(ReadError::JournalHoldsTransactions { start: 1, .. })
    ));
}

#[test]
fn a_block_the_log_replaces_is_held_to_the_bad_ranges_where_its_copy_is() {
    use ferrosys::{BadRanges, FsTree, NodeKind};
    // A file of four blocks whose second the log holds a copy of. What a read gives of that
    // block comes from the log, so the list is asked of the log's block and not of the file's.
    if !available("debugfs") {
        return;
    }
    let ws = Workspace::new();
    let time = Timestamp::from_secs(1_700_000_000);
    let mut options = FormatOptions::new([0x42; 16], time, [0u8; 16]);
    options.feature = options.feature.with_block_size(1024);
    let content: Vec<u8> = (0..4 * BLOCK)
        .map(|n| (n / BLOCK * 64 + n % 61) as u8)
        .collect();
    let tree = ferrosys::ext::TreeBuilder::new().file(
        b"/f".to_vec(),
        content.clone(),
        ferrosys::Metadata::new(0o644, time),
    );
    let mut image = format(tree, 32 * MIB, options)
        .expect("format")
        .into_bytes();
    let home = (0..image.len())
        .step_by(BLOCK)
        .find(|&at| image[at..at + content.len()] == content)
        .expect("the file is in one run");
    let path = ws.path("logged.img");
    std::fs::write(&path, &image).expect("write");
    let logged = format!("jw -b {} t1.bin", home / BLOCK + 1);
    debugfs(&ws, &path, &["jo".to_string(), logged, "jc".to_string()]);
    image = std::fs::read(&path).expect("read");
    let copy = (0..image.len())
        .step_by(BLOCK)
        .find(|&at| image[at..at + BLOCK] == [0x11; BLOCK])
        .expect("the copy is in the log");

    let read = |bad: &[(usize, usize)], policy| {
        let list: String = bad
            .iter()
            .map(|(at, len)| format!("{at} {len} failed\n"))
            .collect();
        let options = OpenOptions::new()
            .policy(policy)
            .bad_ranges(BadRanges::parse(list.as_bytes()).expect("a list"));
        let mut reader = Reader::open_with(Cursor::new(&image), &options).expect("open");
        let found = reader.find(b"/f").expect("the file");
        assert_eq!(
            found.kind,
            NodeKind::File {
                size: 4 * BLOCK as u64
            }
        );
        let mut out = Vec::new();
        ferrosys::write_content(&mut reader, &found.node, 4 * BLOCK as u64, &mut out).map(|read| {
            assert_eq!(
                out[BLOCK..2 * BLOCK],
                [0x11; BLOCK],
                "the log's copy is read"
            );
            let parts = read.bad_ranges.iter().map(|r| (r.offset, r.length));
            parts.collect::<Vec<_>>()
        })
    };
    let lenient = |bad: &[(usize, usize)]| read(bad, ReadPolicy::Lenient).expect("a lenient read");
    assert_eq!(lenient(&[(home + BLOCK, BLOCK)]), []);
    assert_eq!(lenient(&[(copy + 10, 20)]), [(BLOCK as u64 + 10, 20)]);
    // The blocks on either side are the file's own, and a list over all four and the copy
    // comes to the whole file.
    let run = (home, 4 * BLOCK);
    let block = BLOCK as u64;
    assert_eq!(lenient(&[run]), [(0, block), (2 * block, 2 * block)]);
    assert_eq!(lenient(&[run, (copy, BLOCK)]), [(0, 4 * block)]);
    assert!(read(&[(home + BLOCK, BLOCK)], ReadPolicy::Strict).is_ok());
    assert!(read(&[(copy, 1)], ReadPolicy::Strict).is_err());
}
