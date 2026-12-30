//! The owners a tree made in a user namespace has, as a walk from outside the namespace sees
//! them.
//!
//! A user namespace maps the ids inside it onto ids of the host: its uid 0 onto the user who
//! made it, and the rest onto that user's subordinate ranges. `/etc/subuid` and `/etc/subgid`
//! record the ranges, one `NAME:START:COUNT` line each, where `NAME` is a login name or a uid
//! in decimal (`subuid(5)`). A walk of such a tree from outside the namespace reads the host's
//! ids, and those are what an image then records: the tree's uid 1000 as an id like 100999.
//!
//! `format --from-dir` says so where it meets such owners, since the image is otherwise written
//! with ids the tree does not mean and nothing in the run shows it. The note changes neither
//! the image nor the exit status.

use std::path::Path;

use ferrosys::SourceEntry;

/// The subordinate id ranges of one user, each as its first id and how many ids it has.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Ranges {
    uids: Vec<(u32, u32)>,
    gids: Vec<(u32, u32)>,
}

impl Ranges {
    /// The ranges the host records for the user this process runs as, and none where the host
    /// records none or a file that says does not read.
    pub(crate) fn of_caller() -> Self {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let Some(uid) = real_uid(&read("/proc/self/status")) else {
            return Self::default();
        };
        let mut names = vec![uid.to_string()];
        names.extend(login_name(&read("/etc/passwd"), uid));
        Self {
            uids: ranges_of(&read("/etc/subuid"), &names),
            gids: ranges_of(&read("/etc/subgid"), &names),
        }
    }

    /// Whether `uid` or `gid` is an id of these ranges.
    fn hold(&self, uid: u32, gid: u32) -> bool {
        let within = |ranges: &[(u32, u32)], id: u32| {
            ranges
                .iter()
                .any(|&(start, count)| id >= start && id - start < count)
        };
        within(&self.uids, uid) || within(&self.gids, gid)
    }

    /// What a walk of the tree at `path` that gave `entries` says of their owners, where any is
    /// an id of these ranges.
    pub(crate) fn said_of(&self, path: &Path, entries: &[SourceEntry]) -> Option<String> {
        let mut owned = entries
            .iter()
            .map(|entry| &entry.meta)
            .filter(|owner| self.hold(owner.uid, owner.gid));
        let first = owned.next()?;
        let count = 1 + owned.count();
        let (entries, belong) = if count == 1 {
            ("entry", "belongs")
        } else {
            ("entries", "belong")
        };
        Some(format!(
            "{}: {count} {entries} {belong} to ids of your subordinate ranges, such as {}:{}, and \
             the image records those ids; a tree made in a user namespace reads this way from \
             outside it, and a walk inside the namespace records the ids the tree means",
            path.display(),
            first.uid,
            first.gid
        ))
    }
}

/// The real uid a process's `/proc/self/status` records: the first number of its `Uid:` line.
fn real_uid(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    line.split_whitespace().next()?.parse().ok()
}

/// The login name the password file `passwd` gives the user `uid`.
fn login_name(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let held: u32 = fields.nth(1)?.parse().ok()?;
        (held == uid).then(|| name.to_string())
    })
}

/// Each range the table `table` records for a user known by any of `names`. A line that is no
/// `NAME:START:COUNT` is passed over.
fn ranges_of(table: &str, names: &[String]) -> Vec<(u32, u32)> {
    let range = |line: &str| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let start = fields.next()?.trim().parse().ok()?;
        let count = fields.next()?.trim().parse().ok()?;
        names
            .iter()
            .any(|known| known == name)
            .then_some((start, count))
    };
    table.lines().filter_map(range).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrosys::{Metadata, Source as _, Timestamp, TreeBuilder};

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_users_ranges_are_those_under_the_login_name_or_the_uid() {
        let table = "root:100000:65536\nana:165536:65536\n1000:300000:10\n\
                     ana:400000\nana:x:5\n# a note\n\nother:500000:65536\n";
        let held = ranges_of(table, &names(&["1000", "ana"]));
        assert_eq!(held, [(165_536, 65_536), (300_000, 10)]);
        assert_eq!(ranges_of(table, &names(&["1001"])), []);
        assert_eq!(ranges_of("", &names(&["1000", "ana"])), []);
    }

    #[test]
    fn the_caller_is_the_real_uid_and_the_name_the_password_file_gives_it() {
        let status = "Name:\tferrosys\nUid:\t1000\t1001\t1002\t1003\nGid:\t7\t7\t7\t7\n";
        assert_eq!(real_uid(status), Some(1000));
        assert_eq!(real_uid("Name:\tferrosys\n"), None);
        let passwd = "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000::/srv/ana:/bin/sh\n";
        assert_eq!(login_name(passwd, 1000).as_deref(), Some("ana"));
        assert_eq!(login_name(passwd, 0).as_deref(), Some("root"));
        assert_eq!(login_name(passwd, 7), None);
    }

    #[test]
    fn a_walk_says_which_owners_are_ids_of_the_ranges_and_nothing_of_a_tree_with_none() {
        let ranges = Ranges {
            uids: vec![(100_000, 65_536)],
            gids: vec![(200_000, 10)],
        };
        let owned = |uid, gid| {
            let mut meta = Metadata::new(0o644, Timestamp::from_secs(0));
            (meta.uid, meta.gid) = (uid, gid);
            meta
        };
        let tree = |owners: &[(u32, u32)]| {
            let mut tree = TreeBuilder::new();
            for (n, &(uid, gid)) in owners.iter().enumerate() {
                tree = tree.file(format!("/file{n}"), Vec::new(), owned(uid, gid));
            }
            tree.into_entries()
        };
        let path = Path::new("rootfs");
        // The caller's own files, and ids on either side of each range.
        let outside = tree(&[(1000, 1000), (99_999, 199_999), (165_536, 200_010)]);
        assert_eq!(ranges.said_of(path, &outside), None);
        assert_eq!(
            Ranges::default().said_of(path, &tree(&[(100_999, 7)])),
            None
        );

        let one = ranges.said_of(path, &tree(&[(1000, 1000), (100_999, 1000)]));
        let one = one.expect("an owner of the ranges");
        assert!(
            one.starts_with(
                "rootfs: 1 entry belongs to ids of your subordinate ranges, such as 100999:1000,"
            ),
            "{one}"
        );
        // By the group alone, and the first and the last id of a range.
        let more = tree(&[(0, 200_000), (100_000, 0), (165_535, 200_009), (5, 5)]);
        let more = ranges.said_of(path, &more).expect("owners of the ranges");
        assert!(
            more.starts_with(
                "rootfs: 3 entries belong to ids of your subordinate ranges, such as 0:200000,"
            ),
            "{more}"
        );
    }
}
