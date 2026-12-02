//! The text form of a POSIX ACL that a `SCHILY.acl.access` or `SCHILY.acl.default` record
//! carries, read and written.
//!
//! # What is read
//!
//! Entries are separated by a comma or a newline, and whitespace around a separator is
//! ignored. Each entry is `tag:qualifier:permissions`, with one optional fourth field:
//!
//! - the tag is `user` or `u`, `group` or `g`, `mask` or `m`, `other` or `o`, lower case;
//! - the qualifier is empty for the owner, the owning group, the mask and other, and names a
//!   user or group otherwise — by a decimal id, or by a name the source resolves;
//! - the permissions are the letters `r`, `w` and `x` in any order, with `-` for an absent
//!   bit, and at least one character;
//! - a fourth field is a decimal id, and is the id of the user or group the entry names.
//!
//! A `#` starts a comment that runs to the end of its line. A record that holds no entry at
//! all states no list: GNU tar writes an empty `SCHILY.acl.default` for a directory that has
//! an access list and no default list (observed, GNU tar 1.35).
//!
//! This is the grammar libacl's text reader accepts (observed), with two differences. The
//! fourth field is read, since star and libarchive write one. And an id is strict decimal:
//! no sign, no hexadecimal, and nothing past thirty-two bits, where libacl's reader wraps and
//! sign-extends (observed); a qualifier that is not a decimal id is a name.
//!
//! # What is written
//!
//! The long tags, one entry per line, a trailing newline, and every named entry by its
//! numeric id — the form GNU tar writes for an id its host cannot name, and reads back
//! (observed). An id is written rather than a name because an archive written from an image
//! has no name database to consult, and stays a function of the image.

use std::fmt::Write as _;

use crate::acl::{Acl, AclEntry, AclError, AclQualifier};

/// Which name database a qualifier's name is looked up in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Account {
    /// A user name, as `passwd(5)` defines one.
    User,
    /// A group name, as `group(5)` defines one.
    Group,
}

impl Account {
    /// The word an error message names the account kind with.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Account::User => "user",
            Account::Group => "group",
        }
    }
}

/// Why a text record did not read as a list.
#[derive(Debug)]
pub(super) enum TextError {
    /// The text is not in the grammar.
    Bad(&'static str),
    /// A qualifier names an account the source's name tables do not define.
    Unresolved {
        /// Which kind of account.
        account: Account,
        /// The name as the record spells it.
        name: String,
    },
    /// The entries read, and are not a valid list.
    Acl(AclError),
}

/// Read a text record into a list, or `None` for a record that holds no entry.
///
/// `resolve` answers a name with the id it stands for, or `None` where it defines none.
pub(super) fn parse(
    value: &[u8],
    resolve: &mut dyn FnMut(Account, &str) -> Option<u32>,
) -> Result<Option<Acl>, TextError> {
    let text = std::str::from_utf8(value).map_err(|_| TextError::Bad("non-UTF-8 ACL text"))?;
    let mut entries = Vec::new();
    for line in text.split('\n') {
        // A comment runs to the end of its line, across any comma in it.
        let line = line.split_once('#').map_or(line, |(before, _)| before);
        for token in line.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            entries.push(parse_entry(token, resolve)?);
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    Acl::new(entries).map(Some).map_err(TextError::Acl)
}

/// Read one entry, its surrounding whitespace already gone.
fn parse_entry(
    token: &str,
    resolve: &mut dyn FnMut(Account, &str) -> Option<u32>,
) -> Result<AclEntry, TextError> {
    if token.contains(char::is_whitespace) {
        return Err(TextError::Bad("whitespace inside an ACL entry"));
    }
    let fields: Vec<&str> = token.split(':').collect();
    // Every entry is tag:qualifier:perms; a missing permissions field (e.g. a bare
    // `u:1000` or `mask`) is malformed, not a zero-permission entry.
    if fields.len() < 3 {
        return Err(TextError::Bad("ACL entry missing its permissions field"));
    }
    if fields.len() > 4 {
        return Err(TextError::Bad("ACL entry has more than four fields"));
    }
    let (tag, qualifier, extra_id) = (fields[0], fields[1], fields.get(3).copied());
    let perm = parse_perm(fields[2]).ok_or(TextError::Bad("invalid ACL permissions"))?;
    let who = match tag {
        "user" | "u" => named(
            qualifier,
            extra_id,
            Account::User,
            AclQualifier::UserObj,
            AclQualifier::User,
            resolve,
        )?,
        "group" | "g" => named(
            qualifier,
            extra_id,
            Account::Group,
            AclQualifier::GroupObj,
            AclQualifier::Group,
            resolve,
        )?,
        "mask" | "m" | "other" | "o" => {
            // These two name nobody, so a qualifier or an id here is a statement the list
            // has no place for.
            if !qualifier.is_empty() || extra_id.is_some() {
                return Err(TextError::Bad("a mask or other ACL entry names somebody"));
            }
            if tag.starts_with('m') {
                AclQualifier::Mask
            } else {
                AclQualifier::Other
            }
        }
        _ => return Err(TextError::Bad("unknown ACL tag")),
    };
    Ok(AclEntry { who, perm })
}

/// Resolve a user or group qualifier to its typed form.
///
/// A fourth-field id is the answer whenever it is present, so an entry carrying both a name
/// and an id is the id's, the way the archive's numeric ownership is; an empty qualifier
/// with an id is that user or group, not the owner. Otherwise an empty qualifier is the
/// owner or owning group, a decimal qualifier is that id, and any other qualifier is a name
/// the source's tables resolve.
fn named(
    qualifier: &str,
    extra_id: Option<&str>,
    account: Account,
    object: AclQualifier,
    named: fn(u32) -> AclQualifier,
    resolve: &mut dyn FnMut(Account, &str) -> Option<u32>,
) -> Result<AclQualifier, TextError> {
    if let Some(id) = extra_id {
        return decimal_id(id)
            .map(named)
            .ok_or(TextError::Bad("invalid ACL id field"));
    }
    if qualifier.is_empty() {
        return Ok(object);
    }
    if qualifier.bytes().all(|b| b.is_ascii_digit()) {
        return decimal_id(qualifier)
            .map(named)
            .ok_or(TextError::Bad("ACL id exceeds 32 bits"));
    }
    resolve(account, qualifier)
        .map(named)
        .ok_or_else(|| TextError::Unresolved {
            account,
            name: qualifier.to_string(),
        })
}

/// A non-empty run of decimal digits that fits in thirty-two bits, and nothing else: no sign,
/// no prefix, no wrap.
fn decimal_id(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse a permission field: the letters `rwx` in any order, `-` for an absent bit, at
/// least one character.
fn parse_perm(text: &str) -> Option<u16> {
    if text.is_empty() {
        return None;
    }
    let mut perm = 0u16;
    for c in text.chars() {
        match c {
            'r' => perm |= Acl::READ,
            'w' => perm |= Acl::WRITE,
            'x' => perm |= Acl::EXEC,
            '-' => {}
            _ => return None,
        }
    }
    Some(perm)
}

/// The text record for a list: long tags, numeric ids, one entry per line, a trailing
/// newline.
pub(super) fn write(acl: &Acl) -> Vec<u8> {
    let mut out = String::new();
    for e in acl.entries() {
        let (tag, qualifier) = match e.who {
            AclQualifier::UserObj => ("user", None),
            AclQualifier::User(id) => ("user", Some(id)),
            AclQualifier::GroupObj => ("group", None),
            AclQualifier::Group(id) => ("group", Some(id)),
            AclQualifier::Mask => ("mask", None),
            AclQualifier::Other => ("other", None),
        };
        let bit = |b: u16, c: char| if e.perm & b != 0 { c } else { '-' };
        // Writing to a String does not fail.
        let _ = writeln!(
            out,
            "{tag}:{}:{}{}{}",
            qualifier.map(|id| id.to_string()).unwrap_or_default(),
            bit(Acl::READ, 'r'),
            bit(Acl::WRITE, 'w'),
            bit(Acl::EXEC, 'x'),
        );
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolver that knows `root` as user and group 0, and `www-data` as 33.
    fn names(account: Account, name: &str) -> Option<u32> {
        match (account, name) {
            (_, "root") => Some(0),
            (_, "www-data") => Some(33),
            _ => None,
        }
    }

    fn read(text: &str) -> Result<Option<Acl>, TextError> {
        parse(text.as_bytes(), &mut names)
    }

    fn list(text: &str) -> Acl {
        read(text)
            .unwrap_or_else(|e| panic!("{text:?}: {e:?}"))
            .unwrap_or_else(|| panic!("{text:?} states a list"))
    }

    #[test]
    fn the_abbreviated_and_the_long_tags_read_the_same() {
        let acl = list("u::rwx,u:1000:rw-,g::r-x,m::rwx,o::r--");
        assert_eq!(acl.entries()[0].who, AclQualifier::UserObj);
        assert_eq!(acl.entries()[0].perm, Acl::READ | Acl::WRITE | Acl::EXEC);
        assert!(
            acl.entries()
                .iter()
                .any(|e| e.who == AclQualifier::User(1000))
        );
        assert_eq!(
            list("user::rwx,user:1000:rw-,group::r-x,mask::rwx,other::r--"),
            acl
        );
    }

    #[test]
    fn a_fourth_field_id_is_the_entrys_id() {
        // The id wins over the name, even a name the tables resolve.
        let acl = list("u::rwx,u:lisa:rw-:502,u:root:r--:7,g::r-x,m::rwx,o::r--");
        let users: Vec<_> = acl
            .entries()
            .iter()
            .filter_map(|e| match e.who {
                AclQualifier::User(id) => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(users, vec![7, 502]);
        // An empty qualifier with an id is that user, not a second owner entry.
        let acl = list("u::rwx,u::rw-:502,g::r-x,m::rwx,o::r--");
        assert!(
            acl.entries()
                .iter()
                .any(|e| e.who == AclQualifier::User(502))
        );
    }

    #[test]
    fn a_name_resolves_through_the_sources_tables_or_is_named_in_the_error() {
        let acl = list(
            "user::rw-\nuser:root:r--\ngroup::r--\ngroup:www-data:rw-\nmask::rwx\nother::---\n",
        );
        assert!(acl.entries().iter().any(|e| e.who == AclQualifier::User(0)));
        assert!(
            acl.entries()
                .iter()
                .any(|e| e.who == AclQualifier::Group(33))
        );
        match read("u::rwx,u:lisa:rw-,g::r-x,m::rwx,o::r--") {
            Err(TextError::Unresolved { account, name }) => {
                assert_eq!((account, name.as_str()), (Account::User, "lisa"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_record_with_no_entry_states_no_list() {
        // GNU tar writes an empty default record beside a directory's access list.
        for text in ["", "\n", " , \n", "# nothing\n"] {
            assert!(matches!(read(text), Ok(None)), "{text:?}");
        }
    }

    /// Every row of the measured table this grammar shares with libacl's text reader: the
    /// text, and whether libacl read it. Three rows are the stated differences and are
    /// listed apart.
    #[test]
    fn the_grammar_agrees_with_libacls_reader_on_every_shared_row() {
        let rows: &[(&str, bool)] = &[
            // Separators: comma or newline, a space after a comma accepted.
            ("u::rw-,g::r--,o::r--", true),
            ("u::rw-\ng::r--\no::r--", true),
            ("u::rw-, g::r--, o::r--", true),
            // Whitespace inside an entry is refused.
            ("u:: rw-,g::r--,o::r--", false),
            (" u : : rw- ,g::r--,o::r--", false),
            // Tags, lower case only.
            ("user::rw-,group::r--,other::r--", true),
            ("U::rw-,g::r--,o::r--", false),
            ("u::rw-,u:1000:r--,g::r--,mask::rw-,o::r--", true),
            // Permissions: any order, short forms; an empty field and `X` are refused.
            ("u::wr-,g::r,o::rw", true),
            ("u::rw-,g::r--,o::", false),
            ("u::rwX,g::r--,o::r--", false),
            // Entries in any order.
            ("o::r--,g::r--,u::rw-", true),
            // A comment runs to the end of the line, swallowing every entry after it.
            ("u::rw-,g::r--,o::r--#c,u:1000:r--", true),
            ("u::rw-#c,g::r--,o::r--", false),
            ("u::rw-#c\ng::r--\no::r--", true),
            // `default:` entries are refused.
            ("u::rw-,g::r--,o::r--,default:u::rwx", false),
            // Duplicates and a missing mask are refused (libacl's checker).
            ("u::rw-,u:1000:r--,u:1000:r--,g::r--,m::rw-,o::r--", false),
            ("u::rw-,u:1000:r--,g::r--,o::r--", false),
        ];
        for &(text, accepted) in rows {
            let got = read(text);
            assert_eq!(matches!(got, Ok(Some(_))), accepted, "{text:?}: {got:?}");
        }
        // The comment row reads three entries, not four.
        assert_eq!(list("u::rw-,g::r--,o::r--#c,u:1000:r--").entries().len(), 3);

        // The stated differences: a fourth field is read where libacl refuses it, and an
        // id is strict decimal where libacl wraps, sign-extends and reads hexadecimal.
        assert!(matches!(
            read("u::rw-,u:lisa:rw-:502,g::r--,m::rw-,o::r--"),
            Ok(Some(_))
        ));
        for text in [
            "u::rw-,u:4294967296:r--,g::r--,m::rw-,o::r--",
            "u::rw-,u:-1:r--,g::r--,m::rw-,o::r--",
            "u::rw-,u:0x10:r--,g::r--,m::rw-,o::r--",
            "u::rw-,u:+5:r--,g::r--,m::rw-,o::r--",
        ] {
            assert!(read(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn an_entry_that_names_nobody_holds_no_qualifier_and_no_fifth_field_is_read() {
        for text in [
            "u::rw-,g::r--,m:x:rw-,o::r--",
            "u::rw-,g::r--,o::r--:5",
            "u::rw-,u:1:r--:5:6,g::r--,m::rw-,o::r--",
            "u:1000,g::r--,o::r--",
            "u::rw-,mask,g::r--,o::r--",
        ] {
            assert!(matches!(read(text), Err(TextError::Bad(_))), "{text:?}");
        }
    }

    #[test]
    fn a_written_record_reads_back_as_the_list_it_was() {
        let acl = list("u::rw-,u:4242:r-x,g::r--,g:4243:rw-,m::rwx,o::---");
        let text = write(&acl);
        assert_eq!(
            text,
            b"user::rw-\nuser:4242:r-x\ngroup::r--\ngroup:4243:rw-\nmask::rwx\nother::---\n"
        );
        assert_eq!(parse(&text, &mut |_, _| None).unwrap(), Some(acl));
    }
}
