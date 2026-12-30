//! Reading a filesystem as an earlier transaction left it, held to what wrote it.
//!
//! A btrfs superblock keeps the roots of its last transactions in a ring of four records. The
//! filesystems here are the pinned `mkfs.btrfs`'s, and each later transaction is one the pinned
//! `btrfs filesystem label` commits on the image with nothing mounted. The ring this crate reads
//! is held to the one `btrfs inspect-internal dump-super -f` prints, and each state the ring
//! keeps is read back and held to the newest, which every one of these transactions leaves the
//! files of as they were.
//!
//! Observed of the pinned tools: each commit writes the record of its transaction into the slot
//! after the last one's, and writes its root tree where the transaction two before it had its
//! own. So the root of the transaction before the newest reads, and the ones before that are
//! refused as blocks a later transaction wrote.
//!
//! One filesystem is a Linux 7.1 kernel's, whose last commit made a file. Observed of it: the
//! kernel fills the ring the same way and writes over the same root, and the state before that
//! commit is the filesystem without the file.

mod util;

#[cfg(feature = "btrfs")]
mod of_btrfs {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use super::util::{available, btrfs_check_clean, tool};
    use ferrosys::btrfs::{ReadError, Reader, RootChoice, Volume};
    use ferrosys::{FsTree as _, OpenOptions, ReadPolicy};

    /// How large each filesystem is: above the smallest the pin formats, and sparse.
    const BYTES: u64 = 256 << 20;

    fn lenient() -> OpenOptions {
        OpenOptions::new().policy(ReadPolicy::Lenient)
    }

    /// A filesystem the pinned `mkfs.btrfs` fills from a small tree.
    fn formatted(dir: &Path) -> PathBuf {
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("d")).expect("make the tree");
        for (name, content) in [("one", &b"first\n"[..]), ("d/inner", b"within\n")] {
            std::fs::write(tree.join(name), content).expect("write a file");
        }
        std::fs::write(tree.join("large"), vec![0x5a; 300_000]).expect("write a file");
        let image = dir.join("history.img");
        File::create(&image)
            .and_then(|file| file.set_len(BYTES))
            .expect("create the image");
        let out = tool("mkfs.btrfs")
            .args(["-q", "-f", "-r"])
            .arg(&tree)
            .arg(&image)
            .output()
            .expect("run mkfs.btrfs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        image
    }

    /// Commit one transaction on `image`, which changes its label and no file.
    fn relabel(image: &Path, label: &str) {
        let out = tool("btrfs")
            .args(["filesystem", "label"])
            .arg(image)
            .arg(label)
            .output()
            .expect("run btrfs filesystem label");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The ring as the pinned `dump-super -f` prints it, and the generation it prints for the
    /// superblock: each slot's root tree, its transaction and its level.
    fn dumped(image: &Path) -> (u64, Vec<(u64, u64, u8)>) {
        let out = tool("btrfs")
            .args(["inspect-internal", "dump-super", "-f"])
            .arg(image)
            .output()
            .expect("run btrfs inspect-internal dump-super");
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).expect("the dump is text");
        let number = |word: &str| -> u64 { word.parse().expect("a number in the dump") };
        let mut generation = None;
        let mut ring = Vec::new();
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["generation", value] => generation = Some(number(value)),
                [
                    "backup_tree_root:",
                    root,
                    "gen:",
                    transaction,
                    "level:",
                    level,
                ] => {
                    ring.push((number(root), number(transaction), number(level) as u8));
                }
                _ => {}
            }
        }
        (generation.expect("the dump names the generation"), ring)
    }

    /// Everything a read answers of a tree: each path, with what kind of thing it is and the bytes
    /// of a file.
    fn tree(reader: &mut Reader<File>) -> BTreeMap<Vec<u8>, (u32, Vec<u8>)> {
        let walked = reader.walk().expect("the tree walks");
        let mut out = BTreeMap::new();
        for entry in walked {
            let mode = entry.node.item.mode;
            let data = if mode & 0o170_000 == 0o100_000 {
                reader.read_data(&entry.node).expect("the file reads")
            } else {
                Vec::new()
            };
            out.insert(entry.path, (mode, data));
        }
        out
    }

    fn open(
        image: &Path,
        options: &OpenOptions,
        root: RootChoice,
    ) -> Result<Reader<File>, ReadError> {
        Reader::open_at(File::open(image).expect("open the image"), options, root)
    }

    /// Hold every state `image`'s ring keeps to the newest, and answer how many earlier ones read.
    fn hold_each_state(image: &Path) -> usize {
        let (live, ring) = dumped(image);
        let mut volume =
            Volume::open(File::open(image).expect("open the image")).expect("it opens");
        assert_eq!(volume.superblock().generation, live);
        let read: Vec<(u64, u64, u8)> = volume
            .superblock()
            .backup_roots
            .iter()
            .map(|backup| {
                (
                    backup.tree_root,
                    backup.tree_root_gen,
                    backup.tree_root_level,
                )
            })
            .collect();
        assert_eq!(read, ring, "the ring, slot for slot");

        let newest =
            tree(&mut open(image, &OpenOptions::new(), RootChoice::AsMounted).expect("open"));
        assert!(newest.len() >= 5, "{:?}", newest.keys());
        let mut earlier = 0;
        for root in volume.backup_roots().expect("the source reads") {
            let generation = root.backup.tree_root_gen;
            let choice = RootChoice::Generation(generation);
            assert_eq!(root.live, generation == live);
            if root.live {
                // The superblock's own generation by its number is the read a mount gives.
                assert!(root.reads);
                let mut reader = open(image, &OpenOptions::new(), choice).expect("a strict read");
                assert_eq!(tree(&mut reader), newest);
                assert!(reader.passed_deviations().is_empty());
                continue;
            }
            let strict = open(image, &OpenOptions::new(), choice).map(|_| ());
            assert!(
                matches!(strict, Err(ReadError::EarlierRoot { generation: asked, live: newest, .. })
                    if asked == generation && newest == live),
                "{strict:?}"
            );
            match open(image, &lenient(), choice) {
                Ok(mut reader) => {
                    assert!(root.reads, "generation {generation} opened");
                    assert_eq!(reader.volume().generation(), generation);
                    // The record's own chunk tree is the address space.
                    assert_eq!(reader.volume().chunk_tree().bytenr, root.backup.chunk_root);
                    assert!(!reader.volume().chunks_as_mounted());
                    assert_eq!(tree(&mut reader), newest, "generation {generation}");
                    assert_eq!(reader.passed_deviations().findings().len(), 1);
                    earlier += 1;
                }
                Err(refused) => {
                    assert!(!root.reads, "generation {generation}: {refused}");
                    assert!(
                        matches!(refused, ReadError::WrongGeneration { generation: written, .. }
                            if written > generation),
                        "{refused:?}"
                    );
                }
            }
        }
        earlier
    }

    #[test]
    fn each_state_a_btrfs_superblock_keeps_a_root_of_is_read_as_that_transaction_left_it() {
        if !available("mkfs.btrfs") || !available("btrfs") {
            return;
        }
        let dir = tempfile::tempdir().expect("a scratch directory");
        let image = formatted(dir.path());
        // As formatted: the ring is full, of the format's own last transactions.
        let (live, ring) = dumped(&image);
        assert!(ring.iter().all(|&(root, ..)| root != 0), "{ring:?}");
        assert!(ring.iter().any(|&(_, generation, _)| generation == live));
        assert_eq!(hold_each_state(&image), 1, "as formatted");

        // Each commit takes the slot after the last one's, and the state before it still reads.
        for (n, label) in ["first", "second", "third", "fourth", "fifth"]
            .into_iter()
            .enumerate()
        {
            let slot_before = dumped(&image)
                .1
                .iter()
                .position(|&(_, generation, _)| generation == live + n as u64)
                .expect("the last transaction's record");
            relabel(&image, label);
            let (now, ring) = dumped(&image);
            assert_eq!(now, live + n as u64 + 1);
            let slot = ring
                .iter()
                .position(|&(_, generation, _)| generation == now)
                .expect("the new transaction's record");
            assert_eq!(slot, (slot_before + 1) % ring.len(), "{label}");
            assert_eq!(hold_each_state(&image), 1, "after {label}");
            btrfs_check_clean(&image, &[]).expect("the checker accepts the image");
        }

        // A generation the ring has dropped is named as one it keeps no root of.
        let refused = open(&image, &lenient(), RootChoice::Generation(live)).map(|_| ());
        assert!(
            matches!(&refused, Err(ReadError::NoSuchGeneration { held, .. }) if held.len() == 3),
            "{refused:?}"
        );
    }

    /// A 128 MiB btrfs with nine subvolumes that a Linux 7.1 kernel wrote. Its last commit,
    /// transaction 10, made the file `committed` at the top. The files it then wrote in the
    /// subvolumes are in a log tree, and the guest was stopped.
    ///
    /// Stored without its zero blocks, as [`unsparse`](super::util::unsparse) reads it.
    const KERNEL_LEFT: &[u8] = include_bytes!("fixtures/btrfs-kernel-unclean.sparse");

    #[test]
    fn the_state_before_a_kernels_last_commit_is_the_filesystem_without_what_it_made() {
        use std::io::Cursor;
        let image = super::util::unsparse(KERNEL_LEFT);
        let walk = |root| {
            let mut reader = Reader::open_at(Cursor::new(&image[..]), &lenient(), root)?;
            let said: Vec<String> = reader
                .passed_deviations()
                .findings()
                .iter()
                .map(|kept| kept.detail.clone())
                .collect();
            let walked = reader.walk()?;
            let paths: Vec<Vec<u8>> = walked.into_iter().map(|entry| entry.path).collect();
            Ok::<_, ReadError>((paths, said))
        };
        let mut volume = Volume::open_with(Cursor::new(&image[..]), &lenient()).expect("it opens");
        let held = volume.backup_roots().expect("the source reads");
        let said: Vec<_> = held
            .iter()
            .map(|root| (root.backup.tree_root_gen, root.live, root.reads))
            .collect();
        // The last two transactions read, and the two before them were written over.
        assert_eq!(
            said,
            [
                (9, false, true),
                (10, true, true),
                (7, false, false),
                (8, false, false)
            ]
        );

        let (newest, of_the_log) = walk(RootChoice::AsMounted).expect("the newest state");
        assert_eq!(of_the_log.len(), 1, "{of_the_log:?}");
        assert!(of_the_log[0].contains("holds a log tree"), "{of_the_log:?}");
        let (before, of_the_choice) = walk(RootChoice::Generation(9)).expect("the one before");
        // The log is of the newest transaction, and nothing is said of it here.
        assert_eq!(of_the_choice.len(), 1, "{of_the_choice:?}");
        assert!(of_the_choice[0].starts_with("the filesystem is read as transaction 9 left it"));
        let made: Vec<&Vec<u8>> = newest
            .iter()
            .filter(|path| !before.contains(path))
            .collect();
        assert_eq!(made, [b"/committed"]);
        assert_eq!(before.len() + 1, newest.len());
        assert!(before.iter().all(|path| newest.contains(path)));

        for written_over in [7, 8] {
            let refused = walk(RootChoice::Generation(written_over)).map(|_| ());
            assert!(
                matches!(refused, Err(ReadError::WrongGeneration { generation, expected, .. })
                    if generation > expected && expected == written_over),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_filesystem_this_crate_writes_keeps_the_one_state_it_has() {
        use ferrosys::btrfs::{FormatOptions, format};
        use ferrosys::{Metadata, Timestamp, TreeBuilder};
        let time = Timestamp::from_secs(1_700_000_000);
        let source =
            TreeBuilder::new().file(b"/kept".to_vec(), "kept\n", Metadata::new(0o644, time));
        let image = format(source, 256 << 20, FormatOptions::new([0x11; 16], time))
            .expect("it formats")
            .into_bytes();
        let mut volume = Volume::open(std::io::Cursor::new(&image)).expect("it opens");
        let live = volume.superblock().generation;
        let held = volume.backup_roots().expect("the source reads");
        // One transaction, so one record, which is of the state a mount reads.
        assert_eq!(held.len(), 1);
        assert!(held[0].live && held[0].reads && held[0].slot == 0);
        let own = RootChoice::Generation(live);
        let mut reader = Reader::open_at(std::io::Cursor::new(&image), &OpenOptions::new(), own)
            .expect("it opens");
        assert_eq!(reader.walk().expect("it walks").len(), 2);
        let none = RootChoice::Generation(live + 1);
        let refused = Reader::open_at(std::io::Cursor::new(&image), &lenient(), none).map(|_| ());
        assert!(
            matches!(&refused, Err(ReadError::NoSuchGeneration { held, .. }) if held.is_empty()),
            "{refused:?}"
        );
    }
}
