//! POSIX.1e access control lists, and the form they take at a boundary.
//!
//! An ACL is a set of permission entries beyond the owner/group/other mode bits. It
//! travels as the value of the `system.posix_acl_access` or `system.posix_acl_default`
//! extended attribute, and the bytes that value holds are the version-2 form
//! `getxattr` returns and `setxattr` takes (observed on Linux): a 4-byte header giving the
//! version, 2, followed by fixed 8-byte entries, each carrying an id field even for the tags
//! that identify nobody. [`Acl::encode`] produces that byte form and
//! [`Acl::decode`] parses it back.
//!
//! That is the form an [`Acl`] takes everywhere outside a filesystem — in a host tree, in
//! an archive, in a [`SourceEntry`](crate::SourceEntry) going in, and in the
//! [`Attributes`](crate::Attributes) a read hands back. How a filesystem *stores* one is
//! that family's own business, and the conversion belongs to the family's edge.
//!
//! This module is pure: it converts between an [`Acl`] value and its bytes, with no I/O.
//! A caller attaches an ACL by encoding it and adding it as the corresponding extended
//! attribute (see [`Acl::ACCESS_NAME`] and [`Acl::DEFAULT_NAME`]).
//! [`Acl`] says how ext and btrfs store one.

use crate::bytes::{get_u16, get_u32};
#[cfg(any(feature = "ext", feature = "btrfs"))]
use crate::xattr::Xattr;

/// The version of the form used at the `getxattr`/`setxattr` boundary, which is what an
/// archive carries in a binary `system.posix_acl_*` attribute.
const XATTR_ACL_VERSION: u32 = 0x0002;

/// The size of one version-2 entry: tag, permissions, and an id that
/// is present even for the tags that do not use one.
const XATTR_ENTRY_LEN: usize = 8;

/// The id a version-2 entry carries in place of a real one (`ACL_UNDEFINED_ID`), for
/// the tags that identify no particular user or group.
const ACL_UNDEFINED_ID: u32 = u32::MAX;

// The numbers the six qualifiers acl(5) names (`ACL_USER_OBJ` … `ACL_OTHER`) have in an
// encoded ACL. Linux takes these and returns them, and refuses another (observed). Every
// encoding of an ACL writes these same numbers; they are shared with the encodings a
// family stores rather than restated by each.
pub(crate) const TAG_USER_OBJ: u16 = 0x01;
pub(crate) const TAG_USER: u16 = 0x02;
pub(crate) const TAG_GROUP_OBJ: u16 = 0x04;
pub(crate) const TAG_GROUP: u16 = 0x08;
pub(crate) const TAG_MASK: u16 = 0x10;
pub(crate) const TAG_OTHER: u16 = 0x20;

/// A failure encoding or decoding an ACL.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AclError {
    /// The ACL is missing a required entry: exactly one owner, owning-group, and
    /// other entry must be present.
    #[error("ACL is missing its required {tag} entry")]
    #[non_exhaustive]
    MissingRequired {
        /// The entry tag that is absent: `owner`, `owning-group`, or `other`.
        tag: &'static str,
    },
    /// A required entry appears more than once, or a named user/group id repeats.
    #[error("ACL has a duplicate {tag} entry")]
    #[non_exhaustive]
    Duplicate {
        /// The entry tag that repeats.
        tag: &'static str,
    },
    /// The ACL names specific users or groups but carries no mask entry, which POSIX
    /// requires in that case.
    #[error("ACL names users or groups but has no mask entry")]
    MaskRequired,
    /// A permission field set bits outside read/write/execute.
    #[error("ACL entry has invalid permission bits {perm:#x}")]
    #[non_exhaustive]
    InvalidPerm {
        /// The permission field as found, including the bits outside `rwx`.
        perm: u16,
    },
    /// A named user or group carries the id the encoding reserves for "nobody in
    /// particular" (`ACL_UNDEFINED_ID`, `u32::MAX`), which the kernel refuses to parse.
    ///
    /// It is also what a reader inside a user namespace is handed for an id its namespace
    /// does not map: `getxattr` there returns the named entry carrying the reserved id
    /// (observed), so a host tree read from inside a namespace that maps fewer ids than the
    /// tree's lists name meets this error.
    #[error("ACL names a {tag} with the reserved undefined id")]
    #[non_exhaustive]
    UndefinedId {
        /// Which kind of entry carried it: `named-user` or `named-group`.
        tag: &'static str,
    },
    /// The encoded ACL was truncated, its header names a version other than the 2 its
    /// entries are read in, a tag is unknown, or its entries are out of the tag order the
    /// kernel requires.
    #[error("encoded ACL is malformed: {reason}")]
    #[non_exhaustive]
    Malformed {
        /// What about the encoding is wrong.
        reason: &'static str,
    },
    /// A default ACL is stated for something other than a directory. A default list is the
    /// one a directory's new children inherit, so only a directory carries one, and
    /// `setxattr` refuses one anywhere else.
    #[error("a default ACL is carried only by a directory")]
    DefaultOnNonDirectory,
}

/// Who an [`AclEntry`] grants permissions to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AclQualifier {
    /// The file owner (`ACL_USER_OBJ`); mirrors the owner mode bits.
    UserObj,
    /// A named user (`ACL_USER`) identified by uid.
    User(u32),
    /// The owning group (`ACL_GROUP_OBJ`).
    GroupObj,
    /// A named group (`ACL_GROUP`) identified by gid.
    Group(u32),
    /// The mask (`ACL_MASK`) bounding the permissions of named users and groups.
    Mask,
    /// Everyone else (`ACL_OTHER`); mirrors the other mode bits.
    Other,
}

impl AclQualifier {
    /// The tag value and, for a named user or group, the id that accompanies it.
    pub(crate) fn tag_and_id(self) -> (u16, Option<u32>) {
        match self {
            AclQualifier::UserObj => (TAG_USER_OBJ, None),
            AclQualifier::User(id) => (TAG_USER, Some(id)),
            AclQualifier::GroupObj => (TAG_GROUP_OBJ, None),
            AclQualifier::Group(id) => (TAG_GROUP, Some(id)),
            AclQualifier::Mask => (TAG_MASK, None),
            AclQualifier::Other => (TAG_OTHER, None),
        }
    }

    /// The qualifier a tag names, or `None` for a tag no encoding defines.
    ///
    /// The id is read for every tag and kept only by the two that identify somebody; the
    /// rest carry a placeholder in the encodings that reserve room for one, and nothing at
    /// all in the encodings that do not.
    pub(crate) fn from_tag(tag: u16, id: u32) -> Option<Self> {
        Some(match tag {
            TAG_USER_OBJ => AclQualifier::UserObj,
            TAG_USER => AclQualifier::User(id),
            TAG_GROUP_OBJ => AclQualifier::GroupObj,
            TAG_GROUP => AclQualifier::Group(id),
            TAG_MASK => AclQualifier::Mask,
            TAG_OTHER => AclQualifier::Other,
            _ => return None,
        })
    }

    /// The sort key of the canonical order: by tag, and by id within the named users and
    /// within the named groups. Linux refuses entries out of tag order and takes ids in any
    /// order (observed), so the ascending ids are this crate's own form.
    fn sort_key(self) -> (u16, u32) {
        let (tag, id) = self.tag_and_id();
        (tag, id.unwrap_or(0))
    }
}

/// One ACL entry: a qualifier and the read/write/execute bits it grants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AclEntry {
    /// Who the entry applies to.
    pub who: AclQualifier,
    /// Permission bits, an OR of [`Acl::READ`], [`Acl::WRITE`], and [`Acl::EXEC`].
    pub perm: u16,
}

/// A POSIX access control list: a canonically ordered, validated set of entries.
///
/// ext and btrfs, whose lists a Linux kernel reads, write an entry's lists as that kernel
/// leaves them after the same `setxattr` calls. An access list's bits become the mode's
/// permission bits, the group bits taken from its mask entry where it has one. A minimal
/// list — the owner, the owning group and other, and nothing else — is the mode alone, and
/// is not stored. A value with no entries states no list. A default list is stored minimal
/// or not, and only a directory carries one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Acl {
    entries: Vec<AclEntry>,
}

impl Acl {
    /// Read permission bit (`ACL_READ`).
    pub const READ: u16 = 4;
    /// Write permission bit (`ACL_WRITE`).
    pub const WRITE: u16 = 2;
    /// Execute permission bit (`ACL_EXECUTE`).
    pub const EXEC: u16 = 1;

    /// The extended-attribute name an access ACL is stored under.
    pub const ACCESS_NAME: &'static [u8] = b"system.posix_acl_access";
    /// The extended-attribute name a default ACL (inherited by new files in a
    /// directory) is stored under.
    pub const DEFAULT_NAME: &'static [u8] = b"system.posix_acl_default";

    /// Build an ACL from its entries, sorting them into canonical order and checking
    /// POSIX validity.
    ///
    /// # Errors
    ///
    /// An [`AclError`] if a required entry is missing or duplicated, a named user or
    /// group appears without a mask or carries the reserved undefined id, or a
    /// permission field has stray bits.
    pub fn new(mut entries: Vec<AclEntry>) -> Result<Self, AclError> {
        for e in &entries {
            if e.perm & !(Self::READ | Self::WRITE | Self::EXEC) != 0 {
                return Err(AclError::InvalidPerm { perm: e.perm });
            }
        }
        entries.sort_by_key(|e| e.who.sort_key());
        Self::validate(&entries)?;
        Ok(Self { entries })
    }

    /// The ACL's entries, in canonical order.
    #[must_use]
    pub fn entries(&self) -> &[AclEntry] {
        &self.entries
    }

    /// Check `entries` against what acl(5) calls a valid ACL: one entry each for the owner, the
    /// owning group and others, at most one mask, a mask wherever a user or group is named, and
    /// no user or group named twice. They are in canonical order, where two entries for one id
    /// are side by side.
    fn validate(entries: &[AclEntry]) -> Result<(), AclError> {
        let count =
            |pred: fn(&AclQualifier) -> bool| entries.iter().filter(|e| pred(&e.who)).count();
        let user_obj = count(|w| matches!(w, AclQualifier::UserObj));
        let group_obj = count(|w| matches!(w, AclQualifier::GroupObj));
        let other = count(|w| matches!(w, AclQualifier::Other));
        let mask = count(|w| matches!(w, AclQualifier::Mask));
        if user_obj == 0 {
            return Err(AclError::MissingRequired { tag: "owner" });
        }
        if group_obj == 0 {
            return Err(AclError::MissingRequired {
                tag: "owning-group",
            });
        }
        if other == 0 {
            return Err(AclError::MissingRequired { tag: "other" });
        }
        if user_obj > 1 {
            return Err(AclError::Duplicate { tag: "owner" });
        }
        if group_obj > 1 {
            return Err(AclError::Duplicate {
                tag: "owning-group",
            });
        }
        if other > 1 {
            return Err(AclError::Duplicate { tag: "other" });
        }
        if mask > 1 {
            return Err(AclError::Duplicate { tag: "mask" });
        }
        // Named users and groups must have distinct ids, and their presence requires
        // a mask entry.
        let mut named = false;
        let mut last = None;
        for e in entries {
            let (tag, id) = match e.who {
                AclQualifier::User(id) => ("named-user", id),
                AclQualifier::Group(id) => ("named-group", id),
                _ => continue,
            };
            named = true;
            // The encoding spells "no id" as `u32::MAX`, so a named entry carrying it is
            // one `setxattr` refuses (`EINVAL`, observed): an ACL no host takes, which this
            // type makes unrepresentable.
            if id == ACL_UNDEFINED_ID {
                return Err(AclError::UndefinedId { tag });
            }
            if last.replace((tag, id)) == Some((tag, id)) {
                return Err(AclError::Duplicate { tag });
            }
        }
        if named && mask == 0 {
            return Err(AclError::MaskRequired);
        }
        Ok(())
    }

    /// Encode to the version-2 bytes: the version header then one
    /// fixed 8-byte entry per ACL entry, each carrying an id — a real one for a named
    /// user or group, `ACL_UNDEFINED_ID` for the four tags that identify nobody in
    /// particular.
    ///
    /// This is the form the `getxattr`/`setxattr` boundary uses, and so the form an ACL
    /// takes in every value this crate carries: a `system.posix_acl_*` attribute written
    /// into an archive, handed to a tool that will `setxattr` it, or named in a
    /// [`SourceEntry`](crate::SourceEntry). A filesystem that stores some narrower
    /// encoding converts at its own edge, and a consumer given that stored form in place
    /// of this one reads the wrong version number and rejects the attribute.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * XATTR_ENTRY_LEN);
        out.extend_from_slice(&XATTR_ACL_VERSION.to_le_bytes());
        for e in &self.entries {
            let (tag, id) = e.who.tag_and_id();
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&e.perm.to_le_bytes());
            out.extend_from_slice(&id.unwrap_or(ACL_UNDEFINED_ID).to_le_bytes());
        }
        out
    }

    /// Parse the version-2 form into an ACL, revalidating the result.
    ///
    /// This is the form `getxattr` returns and an archive stores in a binary
    /// `system.posix_acl_access` or `system.posix_acl_default` attribute: a 4-byte
    /// version header followed by fixed 8-byte entries, each carrying an id field even
    /// for the tags that do not use one.
    ///
    /// A value with no entries — the version header alone, or no bytes at all — states
    /// that the entry has no list, which is what `setxattr` makes of it: the kernel accepts
    /// it and removes any list the file had. That is `Ok(None)`.
    ///
    /// The entries' tags arrive in the kernel's order — owner, named users, owning group,
    /// named groups, mask, other — or the value is refused, as `setxattr` refuses it. The
    /// named users, and the named groups, may arrive in any order among themselves, and
    /// the returned [`Acl`] holds them in ascending id order.
    ///
    /// # Errors
    ///
    /// [`AclError::Malformed`] if the version is not 2, the bytes are truncated or stop
    /// part-way through an entry, a tag is unknown, or the tags are out of order; or a
    /// validity error from [`new`](Self::new).
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, AclError> {
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() < 4 {
            return Err(AclError::Malformed {
                reason: "shorter than the version header",
            });
        }
        let (header, body) = bytes.split_at(4);
        let version = u32::from_le_bytes(header.try_into().expect("split at four bytes"));
        if version != XATTR_ACL_VERSION {
            return Err(AclError::Malformed {
                reason: "unexpected version",
            });
        }
        if body.len() % XATTR_ENTRY_LEN != 0 {
            return Err(AclError::Malformed {
                reason: "truncated entry",
            });
        }
        if body.is_empty() {
            return Ok(None);
        }
        let mut entries = Vec::with_capacity(body.len() / XATTR_ENTRY_LEN);
        let mut last_tag = 0;
        for e in body.as_chunks::<XATTR_ENTRY_LEN>().0 {
            let tag = get_u16(e, 0);
            let perm = get_u16(e, 2);
            // The id is meaningful only for a named user or group; the other tags carry
            // `ACL_UNDEFINED_ID` here, which the qualifier does not hold.
            let id = get_u32(e, 4);
            let who = AclQualifier::from_tag(tag, id).ok_or(AclError::Malformed {
                reason: "unknown tag",
            })?;
            // The six tag values ascend in the order the kernel requires, so a tag
            // smaller than the one before it is out of order (observed: `setxattr`
            // answers `EINVAL`). A repeated tag is in order here, and is a duplicate or
            // a second named entry, which `new` judges.
            if tag < last_tag {
                return Err(AclError::Malformed {
                    reason: "entries out of tag order",
                });
            }
            last_tag = tag;
            entries.push(AclEntry { who, perm });
        }
        Self::new(entries).map(Some)
    }

    /// Whether this is a minimal list: the owner, the owning group and other, and nothing
    /// else. A minimal list says no more than a mode's permission bits do.
    #[cfg(any(feature = "ext", feature = "btrfs"))]
    pub(crate) fn is_minimal(&self) -> bool {
        self.entries.len() == 3
    }

    /// The permissions the owning group has under this list: its own entry's, within the mask
    /// where the list has one. This is what `setfacl -b` leaves the group bits of a mode at as
    /// it takes the list off (observed, 2.3), where taking the attribute off leaves them at the
    /// mask.
    #[cfg(all(feature = "dir", any(target_os = "linux", target_os = "android")))]
    pub(crate) fn owning_group(&self) -> u16 {
        self.entries
            .iter()
            .filter(|e| matches!(e.who, AclQualifier::GroupObj | AclQualifier::Mask))
            .fold(Self::READ | Self::WRITE | Self::EXEC, |held, e| {
                held & e.perm
            })
    }

    /// The permission bits of a mode that agrees with this list: owner from the owner
    /// entry, group from the mask entry where the list has one and from the owning-group
    /// entry where it does not, other from the other entry. This is the mode `setxattr`
    /// leaves a file with when it stores the list (observed).
    #[cfg(any(feature = "ext", feature = "btrfs"))]
    pub(crate) fn mode_bits(&self) -> u16 {
        let perm = |want: fn(&AclQualifier) -> bool| {
            self.entries
                .iter()
                .find(|e| want(&e.who))
                .map_or(0, |e| e.perm)
        };
        let group = if self.entries.iter().any(|e| e.who == AclQualifier::Mask) {
            perm(|w| *w == AclQualifier::Mask)
        } else {
            perm(|w| *w == AclQualifier::GroupObj)
        };
        (perm(|w| *w == AclQualifier::UserObj) << 6)
            | (group << 3)
            | perm(|w| *w == AclQualifier::Other)
    }
}

/// An entry's mode and attributes once its POSIX ACLs are held to the rules the kernel
/// keeps when it stores them.
#[cfg(any(feature = "ext", feature = "btrfs"))]
pub(crate) struct Settled {
    /// The mode, its permission bits the access list's where the entry has one.
    pub(crate) mode: u16,
    /// The attributes, each ACL in the form the caller's encoder gives it and the lists
    /// that state nothing a mode does not left out.
    pub(crate) xattrs: Vec<Xattr>,
}

/// Hold an entry's ACLs to what the kernel makes of the same `setxattr` calls, so an image
/// carries the mode and the lists a running system would have left (all observed):
///
/// - a value with no entries states no list, and the entry carries none;
/// - a minimal access list is not stored, and its bits become the mode's;
/// - any other access list is stored, and its bits replace the mode's permission bits —
///   owner, mask (or the owning group where it has no mask), other — so `stat` and the
///   list agree; set-user-ID, set-group-ID and sticky are kept;
/// - a default list is stored, minimal or not, and only a directory carries one.
///
/// Every list leaves through `encode` — the version-2 form a family stores as given, or the
/// one it narrows that to — from its canonical order, named ids ascending, so an image is a
/// function of the lists a source states and not of the order it spelled them.
///
/// # Errors
///
/// An [`AclError`] for a value [`Acl::decode`] refuses, and
/// [`AclError::DefaultOnNonDirectory`] for a default list on anything but a directory.
#[cfg(any(feature = "ext", feature = "btrfs"))]
pub(crate) fn settle(
    mode: u16,
    directory: bool,
    xattrs: &[Xattr],
    encode: fn(&Acl) -> Vec<u8>,
) -> Result<Settled, AclError> {
    let mut mode = mode;
    let mut kept = Vec::with_capacity(xattrs.len());
    for x in xattrs {
        let access = x.name == Acl::ACCESS_NAME;
        if !access && x.name != Acl::DEFAULT_NAME {
            kept.push(x.clone());
            continue;
        }
        let Some(acl) = Acl::decode(&x.value)? else {
            continue;
        };
        if access {
            mode = (mode & !0o777) | acl.mode_bits();
            if acl.is_minimal() {
                continue;
            }
        } else if !directory {
            return Err(AclError::DefaultOnNonDirectory);
        }
        kept.push(Xattr {
            name: x.name.clone(),
            value: encode(&acl),
        });
    }
    Ok(Settled { mode, xattrs: kept })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Acl {
        // Deliberately out of order to prove canonicalization.
        Acl::new(vec![
            AclEntry {
                who: AclQualifier::Other,
                perm: Acl::READ,
            },
            AclEntry {
                who: AclQualifier::User(1000),
                perm: Acl::READ | Acl::WRITE,
            },
            AclEntry {
                who: AclQualifier::UserObj,
                perm: Acl::READ | Acl::WRITE | Acl::EXEC,
            },
            AclEntry {
                who: AclQualifier::Mask,
                perm: Acl::READ | Acl::WRITE | Acl::EXEC,
            },
            AclEntry {
                who: AclQualifier::GroupObj,
                perm: Acl::READ | Acl::EXEC,
            },
        ])
        .expect("valid ACL")
    }

    #[test]
    fn a_minimal_acl_needs_no_mask() {
        let acl = Acl::new(vec![
            AclEntry {
                who: AclQualifier::UserObj,
                perm: Acl::READ | Acl::WRITE,
            },
            AclEntry {
                who: AclQualifier::GroupObj,
                perm: Acl::READ,
            },
            AclEntry {
                who: AclQualifier::Other,
                perm: Acl::READ,
            },
        ])
        .expect("minimal ACL is valid without a mask");
        // Three entries, each with an id field: 4 + 3*8 = 28 bytes.
        assert_eq!(acl.encode().len(), 28);
    }

    #[test]
    fn named_user_without_mask_is_rejected() {
        let err = Acl::new(vec![
            AclEntry {
                who: AclQualifier::UserObj,
                perm: Acl::READ | Acl::WRITE,
            },
            AclEntry {
                who: AclQualifier::User(1000),
                perm: Acl::READ,
            },
            AclEntry {
                who: AclQualifier::GroupObj,
                perm: Acl::READ,
            },
            AclEntry {
                who: AclQualifier::Other,
                perm: Acl::READ,
            },
        ])
        .unwrap_err();
        assert_eq!(err, AclError::MaskRequired);
    }

    #[test]
    fn missing_required_and_duplicate_and_bad_perm_are_rejected() {
        assert_eq!(
            Acl::new(vec![AclEntry {
                who: AclQualifier::UserObj,
                perm: Acl::READ,
            }])
            .unwrap_err(),
            AclError::MissingRequired {
                tag: "owning-group"
            }
        );
        assert_eq!(
            Acl::new(vec![AclEntry {
                who: AclQualifier::UserObj,
                perm: 0x40,
            }])
            .unwrap_err(),
            AclError::InvalidPerm { perm: 0x40 }
        );
    }

    #[test]
    fn the_version_2_xattr_form_decodes_to_the_same_acl() {
        // The bytes `getxattr` returns for the sample ACL: version 2, then fixed 8-byte
        // entries whose id field is `ACL_UNDEFINED_ID` on every tag but the named user.
        let v2: Vec<u8> = vec![
            0x02, 0x00, 0x00, 0x00, // version 2
            0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // USER_OBJ rwx
            0x02, 0x00, 0x06, 0x00, 0xe8, 0x03, 0x00, 0x00, // USER 1000 rw-
            0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff, // GROUP_OBJ r-x
            0x10, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // MASK rwx
            0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // OTHER r--
        ];
        let acl = Acl::decode(&v2)
            .expect("valid version-2 ACL")
            .expect("a list");
        assert_eq!(acl, sample());
    }

    #[test]
    fn the_version_2_xattr_form_is_encoded_exactly_as_getxattr_returns_it() {
        // The same hand-written bytes the decode test consumes: every entry eight bytes
        // wide, the four tags that identify nobody carrying ACL_UNDEFINED_ID.
        let expected: Vec<u8> = vec![
            0x02, 0x00, 0x00, 0x00, // version 2
            0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // USER_OBJ rwx
            0x02, 0x00, 0x06, 0x00, 0xe8, 0x03, 0x00, 0x00, // USER 1000 rw-
            0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff, // GROUP_OBJ r-x
            0x10, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff, // MASK rwx
            0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, // OTHER r--
        ];
        assert_eq!(sample().encode(), expected);
    }

    #[test]
    fn an_acl_round_trips_through_the_version_2_form() {
        // The two directions are inverses, so an ACL read from a filesystem and written
        // back out to a syscall-boundary consumer is the ACL that was stored.
        let acl = sample();
        assert_eq!(Acl::decode(&acl.encode()).unwrap(), Some(acl));
    }

    #[test]
    fn a_named_entry_carrying_the_undefined_id_is_refused() {
        // The encoding spells "no id" as `u32::MAX`, so a named user or group carrying it
        // would encode indistinguishably from a tag that names nobody — and the kernel's
        // own parser refuses exactly that with `EINVAL`. This type exists so an ACL the
        // kernel cannot parse is unrepresentable, which makes the id a refusal here.
        for who in [AclQualifier::User(u32::MAX), AclQualifier::Group(u32::MAX)] {
            let err = Acl::new(vec![
                AclEntry {
                    who: AclQualifier::UserObj,
                    perm: Acl::READ | Acl::WRITE,
                },
                AclEntry {
                    who,
                    perm: Acl::READ,
                },
                AclEntry {
                    who: AclQualifier::GroupObj,
                    perm: Acl::READ,
                },
                AclEntry {
                    who: AclQualifier::Mask,
                    perm: Acl::READ,
                },
                AclEntry {
                    who: AclQualifier::Other,
                    perm: Acl::READ,
                },
            ])
            .expect_err("the reserved id is refused");
            assert!(matches!(err, AclError::UndefinedId { .. }), "{err:?}");
        }
    }

    #[test]
    fn the_version_2_xattr_form_rejects_a_bad_version_and_a_partial_entry() {
        assert!(matches!(
            Acl::decode(&[0x01, 0x00, 0x00, 0x00]),
            Err(AclError::Malformed { .. })
        ));
        let mut truncated = vec![0x02, 0x00, 0x00, 0x00];
        truncated.extend_from_slice(&[0x01, 0x00, 0x07, 0x00]); // half an entry
        assert!(matches!(
            Acl::decode(&truncated),
            Err(AclError::Malformed { .. })
        ));
    }

    /// One version-2 entry: tag, permissions, id, little-endian.
    fn entry(tag: u16, perm: u16, id: u32) -> Vec<u8> {
        let mut e = tag.to_le_bytes().to_vec();
        e.extend_from_slice(&perm.to_le_bytes());
        e.extend_from_slice(&id.to_le_bytes());
        e
    }

    /// A version-2 value from its entries.
    fn value(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut v = vec![0x02, 0x00, 0x00, 0x00];
        for e in entries {
            v.extend_from_slice(e);
        }
        v
    }

    const NONE: u32 = u32::MAX;

    #[test]
    fn a_value_with_no_entries_states_no_list() {
        // `setxattr` accepts the header alone, and a zero-length value, and removes any
        // list the file had (observed).
        assert_eq!(Acl::decode(&[0x02, 0x00, 0x00, 0x00]), Ok(None));
        assert_eq!(Acl::decode(&[]), Ok(None));
        // Anything between is a header cut short.
        assert!(matches!(
            Acl::decode(&[0x02, 0x00]),
            Err(AclError::Malformed { .. })
        ));
    }

    #[test]
    fn tags_out_of_the_kernels_order_are_refused() {
        // Both refused by `setxattr` with EINVAL (observed): other before the owning
        // group, and the mask before a named user.
        let other_first = value(&[
            entry(TAG_USER_OBJ, 6, NONE),
            entry(TAG_OTHER, 4, NONE),
            entry(TAG_GROUP_OBJ, 4, NONE),
        ]);
        let mask_first = value(&[
            entry(TAG_USER_OBJ, 6, NONE),
            entry(TAG_MASK, 6, NONE),
            entry(TAG_USER, 4, 1000),
            entry(TAG_GROUP_OBJ, 4, NONE),
            entry(TAG_OTHER, 4, NONE),
        ]);
        for bytes in [other_first, mask_first] {
            assert_eq!(
                Acl::decode(&bytes),
                Err(AclError::Malformed {
                    reason: "entries out of tag order"
                })
            );
        }
    }

    #[test]
    fn an_id_named_twice_is_found_wherever_the_two_entries_are() {
        // Given in any order, with other entries between the two, and one id a user and a
        // group both have is two entries and not one twice.
        let one = |who, perm| AclEntry { who, perm };
        let named = |users: &[u32], groups: &[u32]| {
            let mut entries = vec![
                one(AclQualifier::Other, 0),
                one(AclQualifier::Mask, Acl::READ),
            ];
            entries.extend(
                groups
                    .iter()
                    .map(|g| one(AclQualifier::Group(*g), Acl::READ)),
            );
            entries.extend(users.iter().map(|u| one(AclQualifier::User(*u), Acl::READ)));
            entries.push(one(AclQualifier::GroupObj, 0));
            entries.push(one(AclQualifier::UserObj, 0));
            Acl::new(entries)
        };
        assert!(named(&[0, 7, 9], &[9, 7, 0]).is_ok());
        let twice = |tag| Err(AclError::Duplicate { tag });
        assert_eq!(named(&[7, 3, 9, 1, 7], &[7]), twice("named-user"));
        assert_eq!(named(&[7, 3], &[0, 5, 0]), twice("named-group"));
        let every: Vec<u32> = (0..8000).rev().collect();
        assert_eq!(
            named(&every, &every).map(|acl| acl.entries().len()),
            Ok(16_004)
        );
    }

    #[test]
    fn named_ids_in_any_order_decode_to_ascending_order() {
        // `setxattr` stores named users in descending order as given (observed); the list
        // they state is the same list, and it leaves here canonical.
        let descending = value(&[
            entry(TAG_USER_OBJ, 6, NONE),
            entry(TAG_USER, 4, 2000),
            entry(TAG_USER, 4, 1000),
            entry(TAG_GROUP_OBJ, 4, NONE),
            entry(TAG_MASK, 6, NONE),
            entry(TAG_OTHER, 4, NONE),
        ]);
        let ascending = value(&[
            entry(TAG_USER_OBJ, 6, NONE),
            entry(TAG_USER, 4, 1000),
            entry(TAG_USER, 4, 2000),
            entry(TAG_GROUP_OBJ, 4, NONE),
            entry(TAG_MASK, 6, NONE),
            entry(TAG_OTHER, 4, NONE),
        ]);
        let acl = Acl::decode(&descending).unwrap().expect("a list");
        assert_eq!(acl.encode(), ascending);
        // The same user twice is in tag order, and is a duplicate.
        let twice = value(&[
            entry(TAG_USER_OBJ, 6, NONE),
            entry(TAG_USER, 4, 1000),
            entry(TAG_USER, 4, 1000),
            entry(TAG_GROUP_OBJ, 4, NONE),
            entry(TAG_MASK, 6, NONE),
            entry(TAG_OTHER, 4, NONE),
        ]);
        assert_eq!(
            Acl::decode(&twice),
            Err(AclError::Duplicate { tag: "named-user" })
        );
    }

    #[cfg(any(feature = "ext", feature = "btrfs"))]
    mod settle {
        use super::*;

        fn attr(name: &[u8], value: Vec<u8>) -> Xattr {
            Xattr {
                name: name.to_vec(),
                value,
            }
        }

        fn minimal(user: u16, group: u16, other: u16) -> Vec<u8> {
            value(&[
                entry(TAG_USER_OBJ, user, NONE),
                entry(TAG_GROUP_OBJ, group, NONE),
                entry(TAG_OTHER, other, NONE),
            ])
        }

        #[test]
        fn a_stored_access_list_sets_the_modes_permission_bits() {
            // u::rw-,u:1000:r--,g::r--,m::rw-,o::r-- on a 0644 file leaves it 0664: the
            // group bits are the mask's. Set-user-ID survives, as `setxattr` keeps it.
            let list = value(&[
                entry(TAG_USER_OBJ, 6, NONE),
                entry(TAG_USER, 4, 1000),
                entry(TAG_GROUP_OBJ, 4, NONE),
                entry(TAG_MASK, 6, NONE),
                entry(TAG_OTHER, 4, NONE),
            ]);
            let settled = settle(
                0o4644,
                false,
                &[attr(Acl::ACCESS_NAME, list.clone())],
                Acl::encode,
            )
            .expect("a valid list");
            assert_eq!(settled.mode, 0o4664);
            assert_eq!(settled.xattrs, vec![attr(Acl::ACCESS_NAME, list)]);
        }

        #[test]
        fn a_list_without_a_mask_takes_the_group_bits_from_the_owning_group() {
            // A named entry needs a mask, so the only list without one is minimal: it is
            // not stored, and its bits are the mode.
            let settled = settle(
                0o1777,
                true,
                &[
                    attr(b"user.note", b"v".to_vec()),
                    attr(Acl::ACCESS_NAME, minimal(7, 5, 0)),
                ],
                Acl::encode,
            )
            .expect("a valid list");
            assert_eq!(settled.mode, 0o1750);
            assert_eq!(settled.xattrs, vec![attr(b"user.note", b"v".to_vec())]);
        }

        #[test]
        fn a_value_stating_no_list_is_not_stored_and_leaves_the_mode() {
            let settled = settle(
                0o640,
                false,
                &[attr(Acl::ACCESS_NAME, value(&[]))],
                Acl::encode,
            )
            .expect("no list");
            assert_eq!(settled.mode, 0o640);
            assert!(settled.xattrs.is_empty());
        }

        #[test]
        fn a_default_list_is_kept_on_a_directory_minimal_or_not() {
            // A minimal default list is stored, unlike an access list (observed), and it
            // says nothing about the directory's own mode.
            let default = attr(Acl::DEFAULT_NAME, minimal(7, 5, 5));
            let settled =
                settle(0o700, true, std::slice::from_ref(&default), Acl::encode).expect("kept");
            assert_eq!(settled.mode, 0o700);
            assert_eq!(settled.xattrs, vec![default.clone()]);
            assert_eq!(
                settle(0o644, false, &[default], Acl::encode).err(),
                Some(AclError::DefaultOnNonDirectory)
            );
        }
    }
}
