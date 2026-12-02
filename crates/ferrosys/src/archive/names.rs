//! The user and group names a `SCHILY.acl.*` text record may name an entry by: the
//! caller's [`AccountNames`], and the archive's own `etc/passwd` and `etc/group`.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;

use tar::EntryType;

use super::acl_text::Account;
use super::blocks::{Member, MemberBody};
use crate::source::FileRange;

/// User and group names, and the ids they stand for, that an
/// [`ArchiveSource`](crate::ArchiveSource) resolves an ACL's named entries against.
///
/// A `SCHILY.acl.access` or `SCHILY.acl.default` record names a user or group by name where
/// the host that wrote it could name the account — GNU tar writes `user:www-data:r--`. The
/// source reads such a name through this table first, and through the archive's own
/// `etc/passwd` and `etc/group` second, since the image being built is the system that
/// account belongs to. A table matters where the accounts are defined outside the archive:
/// a layer above a base system, or a tree whose name database arrives some other way.
///
/// ```
/// # use ferrosys::AccountNames;
/// let names = AccountNames::new().user("www-data", 33).group("www-data", 33);
/// ```
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct AccountNames {
    users: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
}

impl AccountNames {
    /// A table defining no names.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Define the user `name` as `uid`, replacing any earlier definition of that name.
    #[must_use]
    pub fn user(mut self, name: impl Into<String>, uid: u32) -> Self {
        self.users.insert(name.into(), uid);
        self
    }

    /// Define the group `name` as `gid`, replacing any earlier definition of that name.
    #[must_use]
    pub fn group(mut self, name: impl Into<String>, gid: u32) -> Self {
        self.groups.insert(name.into(), gid);
        self
    }

    /// The names a `passwd(5)` file and a `group(5)` file define.
    ///
    /// Each line is colon-separated fields, the first the name and the third the decimal
    /// id. The first line naming an account is its definition, as a reader of the file
    /// finds it. A line whose name is not UTF-8, or whose id is not a decimal number that
    /// fits in thirty-two bits, defines nothing.
    #[must_use]
    pub fn from_files(passwd: &[u8], group: &[u8]) -> Self {
        let mut names = Self::new();
        let mut users = Lines::default();
        users.feed(passwd, &mut names.users);
        users.finish(&mut names.users);
        let mut groups = Lines::default();
        groups.feed(group, &mut names.groups);
        groups.finish(&mut names.groups);
        names
    }

    /// The id `name` stands for, or `None` where the table defines no such account.
    pub(super) fn lookup(&self, account: Account, name: &str) -> Option<u32> {
        match account {
            Account::User => self.users.get(name),
            Account::Group => self.groups.get(name),
        }
        .copied()
    }
}

/// The longest line of a name database read. A line past it defines nothing, and what it
/// holds is not kept while the rest of it streams past.
const LINE_MAX: usize = 64 * 1024;

/// The line a name database is part-way through, as its bytes arrive a window at a time.
#[derive(Default)]
struct Lines {
    /// The line so far.
    line: Vec<u8>,
    /// Whether the line ran past [`LINE_MAX`], and is being skipped to its end.
    overlong: bool,
}

impl Lines {
    /// Take in the next bytes of the file, defining each name a complete line holds.
    fn feed(&mut self, mut bytes: &[u8], into: &mut BTreeMap<String, u32>) {
        while !bytes.is_empty() {
            let (part, rest, ended) = match bytes.iter().position(|&b| b == b'\n') {
                Some(at) => (&bytes[..at], &bytes[at + 1..], true),
                None => (bytes, &[][..], false),
            };
            if !self.overlong {
                if self.line.len() + part.len() > LINE_MAX {
                    self.overlong = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(part);
                }
            }
            if ended {
                self.finish(into);
            }
            bytes = rest;
        }
    }

    /// End the current line, defining the name it holds.
    fn finish(&mut self, into: &mut BTreeMap<String, u32>) {
        if !self.overlong {
            let mut fields = self.line.split(|&b| b == b':');
            let name = fields.next().and_then(|n| std::str::from_utf8(n).ok());
            let id = fields
                .nth(1)
                .and_then(|id| std::str::from_utf8(id).ok())
                .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|id| id.parse::<u32>().ok());
            if let (Some(name), Some(id)) = (name, id)
                && !name.is_empty()
            {
                into.entry(name.to_string()).or_insert(id);
            }
        }
        self.line.clear();
        self.overlong = false;
    }
}

/// The names the archive's own `etc/passwd` and `etc/group` define.
///
/// Each is the last regular-file member at that path, or the file a hard-link member at
/// that path names; a symbolic link there is not followed, and a database the archive does
/// not hold defines nothing. A located body is read from the archive a window at a time,
/// so a database costs one window of memory however long it is.
pub(super) fn own_names(
    members: &[Member],
    backing: Option<&(Arc<File>, PathBuf)>,
) -> std::io::Result<AccountNames> {
    let mut names = AccountNames::new();
    for (path, into) in [
        (&b"/etc/passwd"[..], &mut names.users),
        (&b"/etc/group"[..], &mut names.groups),
    ] {
        let Some(member) = database(members, path) else {
            continue;
        };
        let mut lines = Lines::default();
        match &member.body {
            MemberBody::Bytes(bytes) => lines.feed(bytes, into),
            MemberBody::Range { offset, len } => {
                let (file, archive) = backing.expect("a located body comes from a backed parse");
                let range = FileRange::new(Arc::clone(file), archive.clone(), *offset, *len);
                let mut buf = vec![0u8; usize::try_from(*len).unwrap_or(usize::MAX).min(WINDOW)];
                let mut at = 0u64;
                while at < *len {
                    let want = usize::try_from(len - at)
                        .unwrap_or(usize::MAX)
                        .min(buf.len());
                    range.read_at(at, &mut buf[..want])?;
                    lines.feed(&buf[..want], into);
                    at += want as u64;
                }
            }
        }
        lines.finish(into);
    }
    Ok(names)
}

/// The window a located name database is read in.
const WINDOW: usize = 64 * 1024;

/// The member holding the file at `path`: the last regular file there, or the file the
/// last hard link there names.
fn database<'a>(members: &'a [Member], path: &[u8]) -> Option<&'a Member> {
    let regular_at = |path: &[u8]| {
        members.iter().rev().find(|m| {
            super::normalize(&m.path).as_deref() == Some(path)
                && matches!(
                    m.header.entry_type(),
                    EntryType::Regular | EntryType::Continuous
                )
        })
    };
    let last = members
        .iter()
        .rev()
        .find(|m| super::normalize(&m.path).as_deref() == Some(path))?;
    match last.header.entry_type() {
        EntryType::Regular | EntryType::Continuous => Some(last),
        EntryType::Link => {
            let target = super::normalize(last.link.as_deref()?)?;
            regular_at(&target)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_line_naming_an_account_defines_it() {
        let names = AccountNames::from_files(
            b"root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nroot:x:9:9::/:/bin/sh",
            b"root:x:0:\nstaff:x:50:alice,bob\n",
        );
        assert_eq!(names.lookup(Account::User, "root"), Some(0));
        assert_eq!(names.lookup(Account::User, "www-data"), Some(33));
        assert_eq!(names.lookup(Account::Group, "staff"), Some(50));
        assert_eq!(names.lookup(Account::Group, "www-data"), None);
    }

    #[test]
    fn a_line_without_a_decimal_id_defines_nothing() {
        let names = AccountNames::from_files(
            b"a:x:-1:0\nb:x:0x10:0\nc:x:4294967296:0\nd:x::0\ne\n:x:5:5\nf:x:7:7",
            b"",
        );
        for name in ["a", "b", "c", "d", "e", ""] {
            assert_eq!(names.lookup(Account::User, name), None, "{name:?}");
        }
        assert_eq!(names.lookup(Account::User, "f"), Some(7));
    }

    #[test]
    fn a_database_fed_in_pieces_reads_as_it_does_whole() {
        let passwd = b"root:x:0:0::/:/bin/sh\nwww-data:x:33:33::/:/bin/sh\n";
        let mut whole = BTreeMap::new();
        let mut lines = Lines::default();
        lines.feed(passwd, &mut whole);
        lines.finish(&mut whole);
        for split in 0..passwd.len() {
            let mut pieces = BTreeMap::new();
            let mut lines = Lines::default();
            lines.feed(&passwd[..split], &mut pieces);
            lines.feed(&passwd[split..], &mut pieces);
            lines.finish(&mut pieces);
            assert_eq!(pieces, whole, "split at {split}");
        }
    }

    #[test]
    fn an_overlong_line_defines_nothing_and_the_next_line_does() {
        let mut passwd = vec![b'a'; LINE_MAX + 1];
        passwd.extend_from_slice(b":x:1:1\nb:x:2:2\n");
        let names = AccountNames::from_files(&passwd, b"");
        assert_eq!(names.lookup(Account::User, "b"), Some(2));
        assert_eq!(names.users.len(), 1);
    }
}
