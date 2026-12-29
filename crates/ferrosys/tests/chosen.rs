//! A chosen part of a tree, in every family: finding the paths, and what a walk held to them
//! gives.
//!
//! What holds each case is the walk of the whole tree. A part of every path is that walk again,
//! byte for byte in an archive, and a smaller part is the entries of it that the part takes in,
//! in the order and with the fields the whole has them.
#![cfg(all(
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "btrfs",
    feature = "apfs",
    feature = "tar"
))]

use std::io::Cursor;

use ferrosys::{
    ArchiveSink, Chosen, Found, FsReader, FsTree, Metadata, OpenOptions, ReadPolicy, Timestamp,
    TreeBuilder, TreeError, choose, open_with,
};

const TIME: Timestamp = Timestamp::from_secs(1_700_000_000);

fn dir() -> Metadata {
    Metadata::new(0o755, TIME)
}

fn file() -> Metadata {
    Metadata::new(0o644, TIME)
}

/// What each family holds: directories, one of them empty, and files.
fn plain_tree() -> TreeBuilder {
    TreeBuilder::new()
        .directory("/etc", dir())
        .file("/etc/hostname", b"ferrosys\n".to_vec(), file())
        .file("/etc/A long name.conf", b"long\n".to_vec(), file())
        .directory("/srv", dir())
        .directory("/srv/empty", dir())
        .directory("/srv/www", dir())
        .file("/srv/www/index", vec![b'i'; 9000], file())
        .file("/top", b"top\n".to_vec(), file())
}

/// The same, and what the three families with links hold besides.
fn linked_tree() -> TreeBuilder {
    let link = |tree: TreeBuilder, path: &str, target: &str| {
        tree.symlink(path, target, Metadata::new(0o777, TIME))
    };
    let mut tree = plain_tree()
        .xattr(b"user.note".to_vec(), b"held".to_vec())
        .hardlink("/zz", "/etc/hostname", file());
    for (path, target) in [
        ("/web", "srv/www"),
        ("/srv/up", "../web"),
        ("/srv/www/self", "/etc/./hostname"),
        ("/loop", "loop"),
        ("/away", "/no/such"),
    ] {
        tree = link(tree, path, target);
    }
    tree
}

/// An image of each family, by its name.
fn images() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ext", ext(linked_tree())),
        ("btrfs", btrfs(linked_tree())),
        ("apfs", apfs(linked_tree(), true)),
        ("fat", fat(plain_tree())),
        ("exfat", exfat(plain_tree())),
    ]
}

fn ext(tree: TreeBuilder) -> Vec<u8> {
    use ferrosys::ext::{FormatOptions, format};
    let options = FormatOptions::new([0x33; 16], TIME, [0; 16]);
    format(tree, 16 << 20, options)
        .expect("format")
        .into_bytes()
}

fn btrfs(tree: TreeBuilder) -> Vec<u8> {
    use ferrosys::btrfs::{FormatOptions, format};
    let options = FormatOptions::new([0x44; 16], TIME);
    format(tree, 128 << 20, options)
        .expect("format")
        .into_bytes()
}

fn apfs(tree: TreeBuilder, cased: bool) -> Vec<u8> {
    use ferrosys::apfs::{FormatOptions, NameKind, VolumeName, VolumeRequest, format};
    let mut volume = VolumeRequest::new(VolumeName::new("chosen").expect("a name"), [0x22; 16]);
    if cased {
        volume.names = NameKind::CaseKeeping;
    }
    let options = FormatOptions::new([0x11; 16], TIME, volume);
    format(tree, 64 << 20, options)
        .expect("format")
        .into_bytes()
}

fn fat(tree: TreeBuilder) -> Vec<u8> {
    use ferrosys::fat::{FormatOptions, format};
    format(tree, 16 << 20, FormatOptions::new(0x1234_abcd, TIME))
        .expect("format")
        .into_bytes()
}

fn exfat(tree: TreeBuilder) -> Vec<u8> {
    use ferrosys::exfat::{FormatOptions, format};
    format(tree, 16 << 20, FormatOptions::new(0x1234_abcd))
        .expect("format")
        .into_bytes()
}

/// Run `$then` with the reader of whichever family `$image` holds as `$tree`.
macro_rules! with_tree {
    ($image:expr, $policy:expr, $tree:ident => $then:expr) => {{
        let options = OpenOptions::new().policy($policy);
        match open_with(Cursor::new(&$image[..]), &options).expect("open") {
            FsReader::Ext(mut $tree) => $then,
            FsReader::Fat(mut $tree) => $then,
            FsReader::ExFat(mut $tree) => $then,
            FsReader::Btrfs(mut $tree) => $then,
            FsReader::Apfs(mut $tree) => $then,
            _ => unreachable!("a family this file writes"),
        }
    }};
}

/// Each path a walk gives, in the order it gives them.
fn walked<T: FsTree>(tree: &mut T) -> Vec<String> {
    let mut paths = Vec::new();
    tree.walk_tree::<TreeError, _>(|_, entry| {
        paths.push(String::from_utf8(entry.path).expect("text"));
        Ok(())
    })
    .expect("a walk");
    paths
}

fn archive<T: FsTree>(tree: &mut T) -> Vec<u8> {
    let mut out = Vec::new();
    ArchiveSink::new(&mut out).write_tree(tree).expect("a sink");
    out
}

/// Hold `tree` to `paths`, and say what each came to.
fn keep<T: FsTree>(tree: &mut T, paths: &[&str]) -> Vec<ferrosys::ChosenPath> {
    let Chosen { part, paths, .. } = choose(tree, paths).expect("a choice");
    tree.keep_to(Some(part)).expect("a tree in parts");
    paths
}

fn at(path: &str) -> Found {
    Found::At(path.as_bytes().to_vec())
}

#[test]
fn a_part_of_every_path_is_the_whole_tree_byte_for_byte() {
    for (family, image) in images() {
        with_tree!(image, ReadPolicy::Strict, tree => {
            let (whole, paths) = (archive(&mut tree), walked(&mut tree));
            let given: Vec<_> = paths.iter().map(|path| match path.as_str() {
                "" => "/",
                path => path,
            }).collect();
            // The root alone, every path, and every path but the root, last first.
            let mut backwards: Vec<_> = given[1..].to_vec();
            backwards.reverse();
            for list in [&["/"][..], &given, &backwards] {
                keep(&mut tree, list);
                assert_eq!(walked(&mut tree), paths, "{family}");
                assert!(archive(&mut tree) == whole, "{family}: another archive");
            }
            // And a reader held to a part gives the whole again once it is let go.
            keep(&mut tree, &["/top"]);
            assert_eq!(walked(&mut tree), ["", "/top"], "{family}");
            tree.keep_to(None).expect("the whole");
            assert!(archive(&mut tree) == whole, "{family}: another archive");
        });
    }
}

#[test]
fn a_part_is_the_entries_of_the_whole_that_it_takes_in() {
    for (family, image) in images() {
        with_tree!(image, ReadPolicy::Strict, tree => {
            let whole = walked(&mut tree);
            for (list, held) in [
                (&["/srv/empty"][..], &["", "/srv", "/srv/empty"][..]),
                (&["/etc/hostname", "/etc"], &["", "/etc", "/etc/hostname", "/etc/A long name.conf"]),
                (&["/srv/www/index", "/top", "/top"], &["", "/srv", "/srv/www", "/srv/www/index", "/top"]),
                (&["//etc/./hostname"], &["", "/etc", "/etc/hostname"]),
                (&["/srv/www/../../top"], &["", "/top"]),
                (&["/none", "/etc/none", "/top/none", "/top/"], &[""]),
                (&[], &[""]),
            ] {
                keep(&mut tree, list);
                let mut want = whole.clone();
                want.retain(|path| held.contains(&path.as_str()));
                assert_eq!(want.len(), held.len(), "{family}: {held:?}");
                assert_eq!(walked(&mut tree), want, "{family}: {list:?}");
            }
        });
    }
}

#[test]
fn a_path_through_a_link_is_where_it_leads_and_brings_the_link() {
    for (family, image) in images().into_iter().take(3) {
        with_tree!(image, ReadPolicy::Strict, tree => {
            let links = |links: &[&str]| -> Vec<Vec<u8>> {
                links.iter().map(|link| link.as_bytes().to_vec()).collect()
            };
            for (path, found, through, held) in [
                // Through one, and through one that leads through another.
                ("/web/index", at("/srv/www/index"), &["/web"][..],
                    &["", "/srv", "/srv/www", "/srv/www/index", "/web"][..]),
                ("/srv/up/index", at("/srv/www/index"), &["/srv/up", "/web"],
                    &["", "/srv", "/srv/up", "/srv/www", "/srv/www/index", "/web"]),
                // Ending at one: what it leads to comes with all below it.
                ("/web", at("/srv/www"), &["/web"],
                    &["", "/srv", "/srv/www", "/srv/www/index", "/srv/www/self", "/web"]),
                ("/web/self", at("/etc/hostname"), &["/web", "/srv/www/self"],
                    &["", "/etc", "/etc/hostname", "/srv", "/srv/www", "/srv/www/self", "/web"]),
                // Leading nowhere, at the end of a path and in the middle of one.
                ("/loop", Found::Dangling, &["/loop"], &["", "/loop"]),
                ("/away", Found::Dangling, &["/away"], &["", "/away"]),
            ] {
                let chosen = keep(&mut tree, &[path]).remove(0);
                assert_eq!(chosen.path, path.as_bytes(), "{family}");
                assert_eq!(chosen.found, found, "{family}: {path}");
                assert_eq!(chosen.links, links(through), "{family}: {path}");
                let mut names = walked(&mut tree);
                names.sort();
                assert_eq!(names, held, "{family}: {path}");
            }
            for path in ["/away/x", "/loop/x"] {
                let chosen = keep(&mut tree, &[path]).remove(0);
                assert!(matches!(chosen.found, Found::Absent { read_past: false, .. }), "{family}");
                assert_eq!(chosen.links, links(&[]), "{family}: {path}");
                assert_eq!(walked(&mut tree), [""], "{family}: {path}");
            }
        });
    }
}

#[test]
fn a_name_whose_first_name_is_left_out_is_written_as_the_file() {
    for (family, image) in images().into_iter().take(3) {
        with_tree!(image, ReadPolicy::Strict, tree => {
            for name in ["/etc/hostname", "/zz"] {
                keep(&mut tree, &[name]);
                let bytes = archive(&mut tree);
                let mut archive = tar::Archive::new(&bytes[..]);
                let mut members = 0;
                for member in archive.entries().expect("members") {
                    use std::io::Read;
                    let mut member = member.expect("a member");
                    if member.header().entry_type().is_dir() {
                        continue;
                    }
                    assert!(member.header().entry_type().is_file(), "{family}: {name}");
                    let mut content = String::new();
                    member.read_to_string(&mut content).expect("its content");
                    assert_eq!(content, "ferrosys\n", "{family}: {name}");
                    members += 1;
                }
                assert_eq!(members, 1, "{family}: {name}");
            }
        });
    }
}

#[test]
fn a_path_is_found_by_the_familys_rule_for_a_name_and_held_by_the_name_stored() {
    let folded = [
        ("fat", fat(plain_tree())),
        ("exfat", exfat(plain_tree())),
        ("apfs", apfs(plain_tree(), false)),
    ];
    for (family, image) in folded {
        with_tree!(image, ReadPolicy::Strict, tree => {
            for (path, name) in [
                ("/ETC/a LONG name.CONF", "/etc/A long name.conf"),
                ("/SRV/Www/INDEX", "/srv/www/index"),
            ] {
                let chosen = keep(&mut tree, &[path]).remove(0);
                assert_eq!(chosen.found, at(name), "{family}");
                assert_eq!(walked(&mut tree).last().map(String::as_str), Some(name), "{family}");
            }
        });
    }
    // The short name beside a long one is a name of the entry too.
    with_tree!(fat(plain_tree()), ReadPolicy::Strict, tree => {
        let chosen = keep(&mut tree, &["/etc/ALONGN~1.CON"]).remove(0);
        assert_eq!(chosen.found, at("/etc/A long name.conf"));
    });
    // And a family whose names are bytes takes no other spelling.
    for image in [
        ext(plain_tree()),
        btrfs(plain_tree()),
        apfs(plain_tree(), true),
    ] {
        with_tree!(image, ReadPolicy::Strict, tree => {
            let chosen = keep(&mut tree, &["/ETC/hostname"]).remove(0);
            assert!(matches!(chosen.found, Found::Absent { .. }));
        });
    }
}

/// An ext image, and where the directory block of `/etc` and the inode of `/srv/www` are in it.
fn damaged_ext(etc: bool, www: bool) -> Vec<u8> {
    let mut image = ext(linked_tree());
    if etc {
        // The checksum at the end of the block, which its names are held to.
        let name = b"A long name.conf";
        let at = image
            .windows(name.len())
            .position(|w| w == name)
            .expect("the name");
        let end = at / 4096 * 4096 + 4095;
        image[end] ^= 0xff;
    }
    if www {
        // The block `/srv/www` is in, whose first entry is its `.`, given a length of none.
        let name = b"index";
        let at = image
            .windows(name.len())
            .position(|w| w == name)
            .expect("the name");
        let block = at / 4096 * 4096;
        image[block + 4..block + 6].copy_from_slice(&[0, 0]);
    }
    image
}

#[test]
fn damage_outside_the_part_is_not_met() {
    let sound = ext(linked_tree());
    let damaged = damaged_ext(true, true);
    let list = ["/top", "/srv/empty", "/away"];
    let want = with_tree!(sound, ReadPolicy::Strict, tree => {
        keep(&mut tree, &list);
        archive(&mut tree)
    });
    for policy in [ReadPolicy::Strict, ReadPolicy::Lenient] {
        with_tree!(damaged, policy, tree => {
            keep(&mut tree, &list);
            assert!(archive(&mut tree) == want);
            assert!(tree.passed_deviations().is_empty());
        });
    }
    // The same image walked whole meets it.
    with_tree!(damaged, ReadPolicy::Strict, tree => {
        assert!(tree.walk_tree::<TreeError, _>(|_, _| Ok(())).is_err());
    });
}

#[test]
fn a_path_looked_for_in_damage_says_what_is_known_of_it() {
    let damaged = damaged_ext(true, false);
    // A strict read refuses the directory, so nothing is known of a name in it, and the part
    // holds the place the read failed at.
    with_tree!(damaged, ReadPolicy::Strict, tree => {
        let chosen = choose(&mut tree, ["/etc/hostname", "/top"]).expect("a choice");
        assert!(matches!(&chosen.paths[0].found, Found::Unread(TreeError::Malformed { .. })));
        assert_eq!(chosen.paths[1].found, at("/top"));
        assert!(chosen.part.takes(b"/etc/hostname"));
        assert!(!chosen.part.takes(b"/etc/none"));
    });
    // A lenient one reads on, and a name it does not find there may be one the damage took. In
    // a directory that read as the format has it, and below one, it is simply not there.
    with_tree!(damaged, ReadPolicy::Lenient, tree => {
        let list = ["/etc/none", "/etc/other", "/none", "/srv/none", "/etc/hostname", "/srv/x/y"];
        let chosen = choose(&mut tree, list).expect("a choice");
        let past: Vec<_> = chosen.paths.iter().map(|path| match path.found {
            Found::Absent { read_past, .. } => Some(read_past),
            _ => None,
        }).collect();
        assert_eq!(past, [Some(true), Some(true), Some(false), Some(false), None, Some(false)]);
        assert_eq!(chosen.paths[4].found, at("/etc/hostname"));
    });
}

#[test]
fn a_directory_whose_own_record_is_damaged_may_have_lost_a_name() {
    // The inode of `/srv`, with a byte its checksum covers changed. The names in it read as the
    // format has them, and so does the root it is found in.
    let mut image = ext(plain_tree());
    let mut reader = ferrosys::ext::Reader::open(Cursor::new(&image[..])).expect("open");
    let number = reader.lookup(b"/srv").expect("the directory").0;
    let table = reader.group_descriptor(0).expect("a group").inode_table;
    let at = table as usize * 4096 + (number as usize - 1) * 256;
    image[at + 8] ^= 1;
    for (list, past) in [
        (["/srv/none", "/srv/other"], [true, true]),
        (["/none", "/srv/none"], [false, true]),
        (["/none", "/etc/none"], [false, false]),
    ] {
        with_tree!(image, ReadPolicy::Lenient, tree => {
            let chosen = choose(&mut tree, list).expect("a choice");
            for (path, past) in chosen.paths.iter().zip(past) {
                assert!(
                    matches!(path.found, Found::Absent { read_past, .. } if read_past == past),
                    "{list:?}: {path:?}"
                );
            }
        });
    }
}

#[test]
fn a_source_that_fails_ends_the_choice() {
    /// A source that fails once it is told to.
    struct Failing(Cursor<Vec<u8>>, std::rc::Rc<std::cell::Cell<bool>>);
    impl std::io::Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1.get() {
                return Err(std::io::Error::other("the cable came out"));
            }
            self.0.read(buf)
        }
    }
    impl std::io::Seek for Failing {
        fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
            self.0.seek(to)
        }
    }
    let failed = std::rc::Rc::new(std::cell::Cell::new(false));
    let source = Failing(Cursor::new(fat(plain_tree())), failed.clone());
    let options = ferrosys::fat::OpenOptions::new();
    let mut tree = ferrosys::fat::Reader::open_with(source, &options).expect("open");
    failed.set(true);
    let refused = choose(&mut tree, ["/top"]);
    assert!(matches!(refused, Err(TreeError::Io { .. })), "{refused:?}");
}
