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
//!
//! An APFS container keeps its last states as checkpoints in a ring. The containers here are this
//! crate's own, which hold the state before the volume was made and the one after it, and the
//! forty of the pinned macOS corpus, which macOS 14, 15, 26 and 27 wrote. Observed of those:
//! each keeps between three and eleven earlier whole checkpoints, 177 in all, and every one opens
//! and walks with nothing read past but the choice itself. Of the 269 volumes read at one, 65
//! hold other paths than the newest state does, and the 184 snapshots those volumes held then
//! read as well.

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

#[cfg(feature = "apfs")]
mod of_apfs {
    use std::io::Cursor;

    use ferrosys::apfs::ondisk::{NodeHeader, ObjectHeader, kind, seal};
    use ferrosys::apfs::{
        CheckpointChoice, Container, FormatOptions, OpenOptions, ReadError, Reader, VolumeName,
        VolumeRequest, format,
    };
    use ferrosys::{FsTree as _, Metadata, ReadPolicy, Timestamp, TreeBuilder};

    const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);

    /// A container whose one volume holds `files` small files at its top.
    fn container_of(files: u32) -> Vec<u8> {
        let names = (0..files).map(|n| format!("/file {n:05}"));
        let tree = names.fold(TreeBuilder::new(), |tree, name| {
            tree.file(name, vec![7; 600], Metadata::new(0o644, TIME))
        });
        let volume = VolumeRequest::new(VolumeName::new("Data").expect("a name"), [0x33; 16]);
        let options = FormatOptions::new([0x11; 16], TIME, volume);
        let image = format(tree, 64 << 20, options).expect("it formats");
        image.into_bytes()
    }

    fn at(image: &[u8], policy: ReadPolicy, choice: CheckpointChoice) -> OpenedAt<'_> {
        let common = ferrosys::OpenOptions::new().policy(policy);
        let options = OpenOptions::new().common(common).checkpoint(choice);
        Reader::open_with(Cursor::new(image), &options)
    }

    type OpenedAt<'a> = Result<Reader<Cursor<&'a [u8]>>, ReadError>;

    /// Every path a walk gives.
    fn paths(reader: &mut Reader<Cursor<&[u8]>>) -> Vec<Vec<u8>> {
        let walked = reader.walk().expect("the tree walks");
        walked.into_iter().map(|entry| entry.path).collect()
    }

    #[test]
    fn each_checkpoint_a_container_keeps_is_read_by_its_transaction() {
        let image = container_of(200);
        let lenient = ferrosys::OpenOptions::new().policy(ReadPolicy::Lenient);
        let container = Container::open(Cursor::new(&image[..])).expect("it opens strictly");
        // Two states: the container before its volume was made, and with it.
        let kept = container.checkpoints();
        let said: Vec<_> = kept.iter().map(|c| (c.broken, c.mounted)).collect();
        assert_eq!(said, [(None, true), (None, false)]);
        let (later, earlier) = (kept[0].xid, kept[1].xid);
        assert!(later > earlier);
        assert_eq!(container.xid(), later);
        assert_eq!(container.checkpoint_address(), kept[0].address);

        // The one a mount reads, by its transaction, is the plain read.
        let mut plain = Reader::open(Cursor::new(&image[..])).expect("it opens strictly");
        let whole = paths(&mut plain);
        assert_eq!(whole.len(), 1 + 200);
        let own = CheckpointChoice::Transaction(later);
        let mut by_number = at(&image, ReadPolicy::Strict, own).expect("the same read");
        assert_eq!(paths(&mut by_number), whole);
        assert!(by_number.passed_deviations().is_empty());

        // The one before it holds no volume, and a strict open answers for neither.
        let before = CheckpointChoice::Transaction(earlier);
        let chosen = Container::open_at(Cursor::new(&image[..]), &lenient, before).expect("opens");
        assert_eq!(chosen.xid(), earlier);
        assert_eq!(chosen.chosen_over(), Some(later));
        assert!(chosen.volumes().is_empty() && chosen.unreadable_volumes().is_empty());
        let strict = Container::open_at(Cursor::new(&image[..]), &Default::default(), before);
        assert!(
            matches!(
                strict.map(|_| ()),
                Err(ReadError::CheckpointChosen { xid, mounted, .. })
                    if xid == earlier && mounted == later
            ),
            "a strict open refuses a state a mount does not read"
        );

        // A transaction it keeps no checkpoint of is named with the ones it keeps.
        let none = CheckpointChoice::Transaction(later + 1);
        let refused = Container::open_at(Cursor::new(&image[..]), &lenient, none).map(|_| ());
        assert!(
            matches!(&refused, Err(ReadError::NoSuchCheckpoint { xid, held, .. })
                if *xid == later + 1 && held == &[later, earlier]),
            "{refused:?}"
        );
    }

    #[test]
    fn a_node_a_later_transaction_wrote_is_left_out_and_said_to_be() {
        let mut image = container_of(3000);
        let sound = paths(&mut Reader::open(Cursor::new(&image[..])).expect("it opens"));
        // A leaf of the file-system tree that holds none of the root directory's records, as
        // a later transaction would have written it: the same node at a later transaction.
        let block = 4096;
        let mut leaves = Vec::new();
        for start in (0..image.len()).step_by(block) {
            let bytes = &image[start..start + block];
            let Ok(header) = ObjectHeader::read_from(bytes) else {
                continue;
            };
            let node = [kind::BTREE_ROOT, kind::BTREE_NODE].contains(&header.kind());
            if !node || header.subtype != u32::from(kind::FS_TREE) {
                continue;
            }
            if NodeHeader::read_from(bytes).is_ok_and(|node| node.level == 0) {
                leaves.push((header.oid, start, header.xid));
            }
        }
        leaves.sort_unstable();
        assert!(
            leaves.len() > 4,
            "a tree of several leaves: {}",
            leaves.len()
        );
        let (_, start, xid) = *leaves.last().expect("a leaf");
        image[start + 16..start + 24].copy_from_slice(&(xid + 3).to_le_bytes());
        seal(&mut image[start..start + block]);

        let strict = at(&image, ReadPolicy::Strict, CheckpointChoice::AsMounted)
            .and_then(|mut reader| reader.walk().map(|_| ()));
        let written_since = "an object written after the checkpoint read";
        assert!(
            matches!(&strict, Err(ReadError::WrongObject { fault, .. }) if *fault == written_since),
            "{strict:?}"
        );
        let mut reader =
            at(&image, ReadPolicy::Lenient, CheckpointChoice::AsMounted).expect("open");
        let given = paths(&mut reader);
        assert!(given.len() < sound.len() && given.len() > sound.len() / 2);
        assert!(given.iter().all(|path| sound.contains(path)));
        let said = reader.passed_deviations().findings();
        assert!(
            said.iter().any(|kept| kept.detail.contains(written_since)),
            "{said:?}"
        );
    }

    /// The releases the pinned macOS corpus holds, one directory of ten containers each.
    const RELEASES: [&str; 4] = [
        "corpus-macos-14",
        "corpus-macos-15",
        "corpus-macos-26",
        "corpus-xcode-27",
    ];

    #[test]
    fn each_checkpoint_macos_left_in_a_container_is_read_by_its_transaction() {
        use super::util::Dump;
        let Some(corpus) = super::util::macos_corpus() else {
            return;
        };
        let strict = ferrosys::OpenOptions::new();
        let lenient = ferrosys::OpenOptions::new().policy(ReadPolicy::Lenient);
        // How many containers, earlier whole checkpoints, the ones of those that open, the
        // volumes read whole at one, and the entries those reads gave.
        let (mut containers, mut earlier, mut opened, mut volumes, mut entries) = (0, 0, 0, 0, 0);
        // Of those volumes, the ones whose paths are other than the newest state's, the ones
        // a walk met a deviation in, and the ones that did not walk.
        let (mut differing, mut deviating, mut unwalked) = (0, 0, 0);
        // The fewest and the most earlier whole checkpoints one container keeps, and how many
        // snapshots the volumes read at one held then and gave a walk of.
        let (mut fewest, mut most) = (usize::MAX, 0);
        let mut snapshots = 0;
        for release in RELEASES {
            let dir = corpus.join(release);
            let index = std::fs::read(dir.join("corpus.json")).expect("the index");
            let index: serde_json::Value = serde_json::from_slice(&index).expect("a document");
            for row in index["rows"].as_array().expect("the rows") {
                let name = row["name"].as_str().expect("a name");
                let what = format!("{release} {name}");
                let image = row["image"].as_str().expect("an image");
                let image = std::fs::read(dir.join(image)).expect("read the dump");
                let (dump, _) = Dump::parse(&image);
                let mounted = Container::open(dump.clone()).expect("it opens strictly");
                let live = mounted.xid();
                let kept = mounted.checkpoints().to_vec();
                containers += 1;
                // One of them is the one macOS mounts, and it is the one read.
                let of_macos: Vec<_> = kept.iter().filter(|c| c.mounted).collect();
                assert_eq!(of_macos.len(), 1, "{what}");
                assert_eq!(
                    (of_macos[0].xid, of_macos[0].address, of_macos[0].broken),
                    (live, mounted.checkpoint_address(), None),
                    "{what}"
                );
                assert!(
                    kept.windows(2).all(|pair| pair[0].xid >= pair[1].xid),
                    "{what}"
                );

                // By its transaction, the one macOS mounts is the read a mount gives.
                let own = CheckpointChoice::Transaction(live);
                let by_number = Container::open_at(dump.clone(), &strict, own).expect("the same");
                let mut newest = std::collections::BTreeMap::new();
                for volume in mounted.volumes().to_vec() {
                    let again = Container::open(dump.clone()).expect("it opened once");
                    let mut reader = Reader::over(again, volume.clone()).expect("the volume");
                    let walked = reader.walk().expect("the newest state walks");
                    let paths: Vec<Vec<u8>> = walked.into_iter().map(|e| e.path).collect();
                    newest.insert(volume.slot, paths);
                }
                assert_eq!(by_number.chosen_over(), None, "{what}");
                assert_eq!(by_number.block_zero(), mounted.block_zero(), "{what}");
                assert_eq!(by_number.volumes(), mounted.volumes(), "{what}");
                assert_eq!(by_number.passed_over(), mounted.passed_over(), "{what}");

                // Each earlier whole one is a state macOS does not mount.
                let before = earlier;
                let mut seen = vec![live];
                for checkpoint in kept.iter().filter(|c| c.broken.is_none()) {
                    if seen.contains(&checkpoint.xid) {
                        continue;
                    }
                    seen.push(checkpoint.xid);
                    earlier += 1;
                    let choice = CheckpointChoice::Transaction(checkpoint.xid);
                    let refused = Container::open_at(dump.clone(), &strict, choice).map(|_| ());
                    assert!(
                        matches!(
                            refused,
                            Err(ReadError::CheckpointChosen { xid, mounted, .. })
                                if xid == checkpoint.xid && mounted == live
                        ),
                        "{what} at {}: {refused:?}",
                        checkpoint.xid
                    );
                    let Ok(chosen) = Container::open_at(dump.clone(), &lenient, choice) else {
                        continue;
                    };
                    opened += 1;
                    assert_eq!(chosen.xid(), checkpoint.xid, "{what}");
                    assert_eq!(chosen.checkpoint_address(), checkpoint.address, "{what}");
                    assert_eq!(chosen.chosen_over(), Some(live), "{what}");
                    for volume in chosen.volumes().to_vec() {
                        let again = Container::open_at(dump.clone(), &lenient, choice);
                        let slot = volume.slot;
                        let reader = Reader::over(again.expect("it opened once"), volume);
                        let Ok(mut reader) = reader else {
                            unwalked += 1;
                            continue;
                        };
                        let Ok(walked) = reader.walk() else {
                            unwalked += 1;
                            continue;
                        };
                        volumes += 1;
                        entries += walked.len();
                        // The choice is the one deviation every read of such a state keeps.
                        deviating += usize::from(reader.passed_deviations().findings().len() != 1);
                        let paths: Vec<Vec<u8>> = walked.into_iter().map(|e| e.path).collect();
                        differing += usize::from(newest.get(&slot) != Some(&paths));
                        // Its snapshots are the ones the volume held at that state.
                        for snapshot in reader.snapshots().expect("its snapshots are listed") {
                            let again = Container::open_at(dump.clone(), &lenient, choice);
                            let again = again.expect("it opened once");
                            let held = again.volumes().iter().find(|v| v.slot == slot).cloned();
                            let reader = Reader::over(again, held.expect("the volume"));
                            let past = reader.expect("it opens").at_snapshot(&snapshot.name);
                            let walked = past.expect("the snapshot opens").walk();
                            walked.expect("the snapshot walks");
                            snapshots += 1;
                        }
                    }
                }
                fewest = fewest.min(earlier - before);
                most = most.max(earlier - before);
            }
        }
        eprintln!(
            "APFS earlier checkpoints: {fewest} to {most} a container, {snapshots} snapshots"
        );
        eprintln!(
            "APFS earlier checkpoints: {containers} containers, {earlier} earlier whole \
             checkpoints, {opened} open, {volumes} volumes walked, {entries} entries, \
             {differing} other than the newest, {deviating} with a deviation, {unwalked} unwalked"
        );
        // What the pinned corpus holds, so a gate that read less is one that fails.
        assert_eq!((containers, earlier, opened), (40, 177, 177));
        assert_eq!((volumes, entries, differing), (269, 587_022, 65));
        assert_eq!((deviating, unwalked), (0, 0));
        assert_eq!((fewest, most, snapshots), (3, 11, 184));
    }
}
