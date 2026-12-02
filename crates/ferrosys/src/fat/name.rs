//! Names: the 8.3 short name every entry must have, and the long-name entries that carry
//! the name a caller actually wrote.
//!
//! Every FAT directory entry has an eleven-byte name field holding an upper-case name of at
//! most eight characters and an extension of at most three, with no dot between them. A name
//! that is anything else — lower case, longer, punctuated differently, not ASCII — is stored
//! in a run of [`LfnEntry`] values immediately before the entry, and
//! the short name becomes a fallback that a driver without long-name support sees.
//!
//! # The short name is derived, and the derivation is pinned here
//!
//! The classic numeric-tail algorithm resolves a collision in *insertion* order, which would
//! make two formats of one tree differ. The model sorts entries by path before anything is
//! placed, so the numbering is deterministic given that order — and this module is written
//! against that guarantee rather than around it. What the rules *are* is pinned by the tests
//! below rather than inherited from any particular implementation: this crate reproduces no
//! other formatter's short names, and does not claim to.
//!
//! # A long name is written whenever the short name is not the name
//!
//! Byte 12 of a directory entry carries two bits Windows NT uses to mean "the base is lower
//! case" and "the extension is lower case", which would let `readme.txt` be one entry instead
//! of two. They are left zero. The format's own specification says that byte is reserved and
//! that an implementation must never look at it, and implementations take it at its word —
//! so a name carried only there reads back as `README.TXT` under some mount options and on
//! some firmware. Once a long name is present every driver uses it, which is the property
//! worth having.

use std::collections::{HashMap, HashSet};

use crate::path::is_reserved_name_char;

use super::ondisk::{
    LFN_CHARS_PER_ENTRY, LFN_LAST_ENTRY, LFN_PADDING, LfnEntry, NAME_DELETED, NAME_LEADING_E5,
    lfn_checksum, unpadded,
};

/// Bytes in the name field of a directory entry: eight of base and three of extension.
pub(crate) const SHORT_NAME_LEN: usize = 11;

/// Characters of the base, before the extension begins.
const BASE_LEN: usize = 8;

/// Characters of the extension.
const EXT_LEN: usize = 3;

/// The most code units a long name holds. The ordinal field is six bits with zero reserved,
/// so a name spans at most twenty entries of thirteen units — and the format caps the name
/// below what those entries could carry.
pub const MAX_NAME_UNITS: usize = 255;

/// The most digits a numeric tail has. The seven characters of `~999999` leave one of the
/// base, which is as far as the field goes.
const MAX_TAIL_DIGITS: u32 = 6;

/// The highest numeric tail this crate will assign.
const MAX_TAIL: u32 = 10u32.pow(MAX_TAIL_DIGITS) - 1;

/// Characters a *short* name may not contain, beyond those a long name also excludes. Every
/// one of these is legal in a long name, so an entry carrying one keeps it there and takes an
/// underscore in the short name.
const SHORT_NAME_ALSO_FORBIDDEN: &[u8] = b"+,.;=[]";

/// Whether an eleven-byte short-name field may not hold `byte`, wherever in the field it sits.
///
/// The field reserves every control code and the nine characters a long name reserves, and
/// `+ , . ; = [ ]` besides (documented, FAT specification 1.03). It reserves 0x7F as well,
/// which the pinned `fsck.fat` refuses in a short name (observed). The writer substitutes an
/// underscore for each, and the reader reports each; two positions add rules of their own,
/// which [`is_reserved_short_byte_at`] applies.
pub(crate) fn is_reserved_short_byte(byte: u8) -> bool {
    byte == 0x7F
        || SHORT_NAME_ALSO_FORBIDDEN.contains(&byte)
        || is_reserved_name_char(char::from(byte))
}

/// Whether the byte at `position` of a short-name field is one the format reserves there.
///
/// [`is_reserved_short_byte`], less 0x05 in the first byte, where it stands for a leading
/// 0xE5, and with a space in the first byte, where the name would begin with its own padding
/// (documented).
pub(crate) fn is_reserved_short_byte_at(byte: u8, position: usize) -> bool {
    match (position, byte) {
        (0, NAME_LEADING_E5) => false,
        (0, b' ') => true,
        _ => is_reserved_short_byte(byte),
    }
}

/// The character an unrepresentable one becomes in a short name.
const SUBSTITUTE: u8 = b'_';

/// A name a FAT directory cannot hold.
///
/// Every one of these is a refusal rather than a fidelity loss: a name is what a file is
/// found by, so substituting one silently would hand back a tree whose entries are not the
/// entries that were asked for. [`Property::Name`](crate::Property) therefore never appears
/// in a FAT build's report — it is this error instead.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NameError {
    /// The name is not valid UTF-8, so it has no UTF-16 form to store.
    ///
    /// A source path is a byte string, which on a POSIX host need not be text at all. A FAT
    /// long name is a sequence of UTF-16 code units, so a name this crate cannot decode is
    /// one the format cannot represent.
    #[error("the name is not valid UTF-8, so it has no UTF-16 form a long name entry holds")]
    NotUtf8,
    /// The name is empty.
    #[error("the name is empty")]
    Empty,
    /// The name needs more code units than the format holds.
    #[error("a name of {units} UTF-16 code units exceeds the {limit} the format holds")]
    #[non_exhaustive]
    TooLong {
        /// Code units the name needs.
        units: usize,
        /// Code units the format holds.
        limit: usize,
    },
    /// The name contains a character a driver would interpret rather than store.
    #[error("{ch:?} is not a character a FAT name may contain")]
    #[non_exhaustive]
    ForbiddenCharacter {
        /// The offending character.
        ch: char,
    },
    /// The name ends in a dot or a space, which drivers strip when they create a name — so
    /// the entry would not be found under the name it was written with.
    #[error("a name ending in a dot or a space is not one a driver reads back unchanged")]
    TrailingDotOrSpace,
    /// Every numeric tail is taken: the directory already holds as many entries shortening
    /// to this same stem as the eight-character field has room to distinguish.
    #[error(
        "no short name is left for this name: all {limit} numeric tails on the stem {} are \
         taken",
        crate::escape::printable(.stem)
    )]
    #[non_exhaustive]
    TailsExhausted {
        /// The eight-character base every candidate shortens to.
        stem: Vec<u8>,
        /// The highest tail this crate assigns.
        limit: u32,
    },
}

/// A name as a directory will store it: the eleven-byte short name, and the long name where
/// the short one is not the name that was asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct PlacedName {
    /// The eleven-byte name field, space-padded, upper case, with no dot.
    pub short: [u8; SHORT_NAME_LEN],
    /// The name's UTF-16 code units, or `None` where the short name renders back to exactly
    /// the name that was given and no long-name entries are needed.
    pub long: Option<Vec<u16>>,
}

impl PlacedName {
    /// Directory entries this name occupies: its own, plus one per thirteen code units of
    /// any long name.
    pub fn slots(&self) -> usize {
        1 + self.lfn_count()
    }

    /// Long-name entries this name needs.
    fn lfn_count(&self) -> usize {
        match &self.long {
            Some(units) => units.len().div_ceil(LFN_CHARS_PER_ENTRY),
            None => 0,
        }
    }

    /// The long-name entries, in the order they are written — which is *reverse* name order,
    /// the final chunk first, because a forward reader meets them before the entry they
    /// belong to and reassembles backwards.
    ///
    /// Every entry carries the checksum of the short name, which is what stops a driver
    /// without long-name support from orphaning the name onto a different file: rename the
    /// short entry and the checksum stops matching, so the stale long name is ignored.
    pub fn lfn_entries(&self) -> Vec<LfnEntry> {
        let Some(units) = &self.long else {
            return Vec::new();
        };
        let checksum = lfn_checksum(&self.short);
        let chunks: Vec<&[u16]> = units.chunks(LFN_CHARS_PER_ENTRY).collect();
        let last = chunks.len() - 1;
        chunks
            .iter()
            .enumerate()
            .rev()
            .map(|(i, chunk)| {
                let mut name = [LFN_PADDING; LFN_CHARS_PER_ENTRY];
                name[..chunk.len()].copy_from_slice(chunk);
                // A name that does not fill its final entry is terminated by one zero and
                // padded after it. One that fills it exactly gets neither, which is why the
                // terminator is written here rather than appended to the units.
                if chunk.len() < LFN_CHARS_PER_ENTRY {
                    name[chunk.len()] = 0;
                }
                LfnEntry {
                    // The ordinal counts from one, and the entry holding the name's final
                    // characters is flagged — it is the last in the sequence and the first
                    // on disk.
                    order: (i as u8 + 1) | if i == last { LFN_LAST_ENTRY } else { 0 },
                    name,
                    checksum,
                }
            })
            .collect()
    }
}

/// The short names one directory has already handed out, so the next collision takes the
/// next numeric tail.
///
/// One of these per directory. The set is what makes the tail numbering meaningful and the
/// order the model feeds it — sorted by path — is what makes it reproducible.
#[derive(Default, Debug)]
pub(crate) struct DirNames {
    used: HashSet<[u8; SHORT_NAME_LEN]>,
    /// The short names this directory's entries are named, each held for the entry named it:
    /// a tail given to another name passes over them, whichever of the two is placed first.
    reserved: HashSet<[u8; SHORT_NAME_LEN]>,
    /// The lowest tail that may be free, for every set of names that differ in the tail alone:
    /// what is left of the base, the extension, and how many digits the tail has. Every lower
    /// one is taken, since nothing gives a short name back.
    next_tail: HashMap<([u8; SHORT_NAME_LEN], u32), u32>,
    /// How many tails have been asked after, for the test that holds what a directory of them
    /// costs.
    #[cfg(test)]
    asked: u64,
}

impl DirNames {
    /// An empty set.
    ///
    /// The `.` and `..` entries of a subdirectory are not seeded into it and cannot collide
    /// with anything it hands out: their name fields begin with a dot, and the derivation
    /// strips every leading dot before it takes a character.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty set for a directory whose entries are named `reserved`, each as
    /// [`own_short_name`] gives it.
    pub fn reserving(reserved: HashSet<[u8; SHORT_NAME_LEN]>) -> Self {
        Self {
            reserved,
            ..Self::default()
        }
    }

    /// Place `name` in this directory, assigning a short name no other entry here has.
    ///
    /// # Errors
    ///
    /// A [`NameError`] for a name the format cannot represent, or when every numeric tail on
    /// the name's stem is already taken.
    pub fn place(&mut self, name: &[u8]) -> Result<PlacedName, NameError> {
        let units = long_name_units(name)?;
        let text = core::str::from_utf8(name).map_err(|_| NameError::NotUtf8)?;
        let (base, ext) = stem(text);

        // The plain form is the name's own where reaching it lost nothing but the case of
        // its letters, and a name that lost anything else takes a numeric tail whether or not
        // the plain form is free, as the pinned `mcopy` names it (observed). A name shortened
        // into a plain form would hold the name a sibling is called: `document (1).pdf`
        // would answer to `DOCUMENT.PDF` beside the file of that name.
        let plain = assemble(&base, &ext);
        let own = render(&plain).eq_ignore_ascii_case(text);
        let short = if own && self.used.insert(plain) {
            plain
        } else {
            self.with_tail(&base, &ext)?
        };

        // The long name is needed exactly when the short name is not the name. Rendering and
        // comparing is the whole test: an upper-case 8.3 name renders back to itself, and
        // anything that was folded, substituted, truncated, or given a tail does not.
        let long = (render(&short) != text).then_some(units);
        Ok(PlacedName { short, long })
    }

    /// The first `BASE~n` form of this stem no entry here holds.
    ///
    /// The search goes on from where the last one through the same names left off, so a
    /// directory of names that shorten alike asks after each tail once rather than once for
    /// every name placed after it. Which names those are changes with the digits: a tail with
    /// one more leaves one less of the base, and stems that differed there share the next.
    fn with_tail(&mut self, base: &[u8], ext: &[u8]) -> Result<[u8; SHORT_NAME_LEN], NameError> {
        for digits in 1..=MAX_TAIL_DIGITS {
            // The tail is what must survive, so the base is what gives way. A base shorter
            // than the room left keeps all of itself.
            let kept = &base[..base.len().min(BASE_LEN - 1 - digits as usize)];
            let first = 10u32.pow(digits - 1);
            let next = self
                .next_tail
                .entry((assemble(kept, ext), digits))
                .or_insert(first);
            while *next < first * 10 {
                let tailed = [kept, b"~", next.to_string().as_bytes()].concat();
                let candidate = assemble(&tailed, ext);
                *next += 1;
                #[cfg(test)]
                {
                    self.asked += 1;
                }
                if !self.reserved.contains(&candidate) && self.used.insert(candidate) {
                    return Ok(candidate);
                }
            }
        }
        Err(NameError::TailsExhausted {
            stem: base.to_vec(),
            limit: MAX_TAIL,
        })
    }
}

/// The name's UTF-16 code units, or the reason the format cannot hold it.
///
/// This is where every refusal happens, so a name that reaches the derivation below is one
/// the format represents and the derivation has nothing left to reject.
fn long_name_units(name: &[u8]) -> Result<Vec<u16>, NameError> {
    let text = core::str::from_utf8(name).map_err(|_| NameError::NotUtf8)?;
    if text.is_empty() {
        return Err(NameError::Empty);
    }
    for ch in text.chars() {
        // U+FFFF is the unit the format pads a long name with, so a name holding one cannot
        // be told from a shorter name and its padding.
        if is_reserved_name_char(ch) || u32::from(ch) == u32::from(LFN_PADDING) {
            return Err(NameError::ForbiddenCharacter { ch });
        }
    }
    if text.ends_with('.') || text.ends_with(' ') {
        return Err(NameError::TrailingDotOrSpace);
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.len() > MAX_NAME_UNITS {
        return Err(NameError::TooLong {
            units: units.len(),
            limit: MAX_NAME_UNITS,
        });
    }
    Ok(units)
}

/// The base and extension a name shortens to, before any numeric tail.
///
/// Leading dots and spaces go first, so `.config` shortens to `CONFIG` rather than to an
/// extension; what follows the *last* remaining dot is the extension; and within each half
/// every dot and space is dropped and everything the field cannot hold becomes an
/// underscore. Both halves are then truncated to the field.
fn stem(name: &str) -> (Vec<u8>, Vec<u8>) {
    let trimmed = name.trim_start_matches(['.', ' ']);
    let (base_src, ext_src) = match trimmed.rfind('.') {
        Some(dot) => (&trimmed[..dot], &trimmed[dot + 1..]),
        None => (trimmed, ""),
    };
    let mut base = shorten(base_src, BASE_LEN);
    let ext = shorten(ext_src, EXT_LEN);
    // No legal name reaches here with an empty base: the leading dots and spaces are gone, a
    // name that was only those ends in one and was refused, and the separator is the *last*
    // dot in what remains — so the first character after the strip is always in the base. The
    // fallback stands because the alternative if that ever stopped holding is a name field of
    // eleven spaces, which is a well-formed entry for a file with no name.
    debug_assert!(
        !base.is_empty(),
        "a legal name shortened to nothing: {name:?}"
    );
    if base.is_empty() {
        base.push(SUBSTITUTE);
    }
    (base, ext)
}

/// `part` folded up, stripped of what a short name cannot hold, and truncated to `limit`.
///
/// A character outside ASCII becomes one underscore rather than one per byte: the field
/// counts characters, and a code page that could hold the character is not one this crate
/// interprets.
fn shorten(part: &str, limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limit);
    for ch in part.chars() {
        if out.len() == limit {
            break;
        }
        // A dot or a space inside the name is dropped rather than substituted: the field has
        // no dot, and a trailing space is padding, so either would make the name ambiguous
        // where an underscore only makes it different.
        if ch == '.' || ch == ' ' {
            continue;
        }
        let byte = if !ch.is_ascii() {
            SUBSTITUTE
        } else {
            let byte = (ch as u8).to_ascii_uppercase();
            if is_reserved_short_byte(byte) {
                SUBSTITUTE
            } else {
                byte
            }
        };
        out.push(byte);
    }
    out
}

/// The eleven-byte name field a base and an extension make: each space-padded into its own
/// half, with no dot between them.
fn assemble(base: &[u8], ext: &[u8]) -> [u8; SHORT_NAME_LEN] {
    let mut name = [b' '; SHORT_NAME_LEN];
    name[..base.len()].copy_from_slice(base);
    name[BASE_LEN..BASE_LEN + ext.len()].copy_from_slice(ext);
    // A leading 0xE5 marks an entry deleted, so a name that genuinely begins with it is
    // stored as 0x05 and read back the other way. The derivation above cannot produce one —
    // every byte it emits is ASCII — but the escape is applied where the byte is written
    // rather than assumed away.
    if name[0] == NAME_DELETED {
        name[0] = NAME_LEADING_E5;
    }
    name
}

/// The short name `name` is already, up to the case of its letters, or `None` where
/// shortening it loses anything else or the format cannot hold it.
///
/// The field such an entry is named in is its own name, which no tail derived for another
/// name in its directory may take.
pub(crate) fn own_short_name(name: &[u8]) -> Option<[u8; SHORT_NAME_LEN]> {
    long_name_units(name).ok()?;
    let text = core::str::from_utf8(name).ok()?;
    let (base, ext) = stem(text);
    let plain = assemble(&base, &ext);
    render(&plain).eq_ignore_ascii_case(text).then_some(plain)
}

/// The name an eleven-byte field renders back to: the base, then a dot and the extension
/// where there is one.
///
/// Every byte the derivation emits is ASCII, so this is exact rather than lossy.
pub(crate) fn render(short: &[u8; SHORT_NAME_LEN]) -> String {
    let base = unpadded(&short[..BASE_LEN]);
    let ext = unpadded(&short[BASE_LEN..]);
    let mut out = String::with_capacity(SHORT_NAME_LEN + 1);
    out.push_str(&crate::escape::printable(base));
    if !ext.is_empty() {
        out.push('.');
        out.push_str(&crate::escape::printable(ext));
    }
    out
}

/// The name folded to a single case, which is how a driver compares two of them.
///
/// FAT long names are matched case-insensitively, so two entries in one directory whose
/// names differ only in case are one name to every driver that reads the volume — a
/// directory holding both is ambiguous however well-formed each entry is. The model refuses
/// such a pair, and this is the comparison it refuses on.
///
/// The folding is Unicode's rather than ASCII's, a character at a time and through both cases,
/// which errs toward refusing. A driver compares names a code unit at a time in upper case,
/// so two letters with one capital are one name there while their lower-case forms stay two
/// (the dotless `ı` beside `i`, the long `ſ` beside `s`, a final `ς` beside `σ`). Upper-casing
/// first joins such a pair, and lower-casing after joins the letters that have two capitals.
/// A letter whose other case is more than one character has none a driver's table holds, and
/// keeps its own: `ß` is not `SS`. Whether two non-ASCII names collide for a given driver
/// depends on the code page it was mounted with, and refusing a pair that might have been
/// distinct is the safe direction when the alternative is a directory with two entries a
/// lookup cannot choose between.
pub(crate) fn folded(name: &[u8]) -> Option<String> {
    /// The one character `cased` yields, or `None` where it yields another count.
    fn single(mut cased: impl Iterator<Item = char>) -> Option<char> {
        let first = cased.next()?;
        cased.next().is_none().then_some(first)
    }
    let text = core::str::from_utf8(name).ok()?;
    Some(
        text.chars()
            .map(|ch| {
                let upper = single(ch.to_uppercase()).unwrap_or(ch);
                single(upper.to_lowercase()).unwrap_or(upper)
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The short name `name` takes in an empty directory, as text.
    fn short_of(name: &str) -> String {
        String::from_utf8(
            DirNames::new()
                .place(name.as_bytes())
                .expect("a name the format holds")
                .short
                .to_vec(),
        )
        .expect("the derivation emits ASCII")
    }

    /// Whether `name` needs long-name entries in an empty directory.
    fn needs_lfn(name: &str) -> bool {
        DirNames::new()
            .place(name.as_bytes())
            .expect("a name the format holds")
            .long
            .is_some()
    }

    #[test]
    fn a_character_a_short_name_reserves_becomes_an_underscore_there() {
        // Each is legal in a long name and reserved in a short one, 0x7F among them: the
        // pinned checker refuses it in a short name, and a long name keeps it.
        for (name, short) in [
            ("a+b.txt", "A_B~1   TXT"),
            ("a[b].txt", "A_B_~1  TXT"),
            ("a\u{7f}b.txt", "A_B~1   TXT"),
        ] {
            assert_eq!(short_of(name), short, "{name:?}");
            assert!(
                needs_lfn(name),
                "{name:?} keeps its own spelling in the long name"
            );
        }
    }

    #[test]
    fn a_long_name_holding_the_unit_the_format_pads_with_is_refused() {
        // A name holding U+FFFF could not be told from a shorter name and its padding, so a
        // read would hand back the shorter one.
        assert!(matches!(
            long_name_units("a\u{ffff}b".as_bytes()),
            Err(NameError::ForbiddenCharacter { ch: '\u{ffff}' })
        ));
    }

    #[test]
    fn the_reserved_short_name_bytes_are_the_documented_set_and_0x7f() {
        let reserved: Vec<u8> = (0u8..=0x7f)
            .filter(|&b| is_reserved_short_byte(b))
            .collect();
        let mut want: Vec<u8> = (0..0x20).collect();
        want.extend_from_slice(b"\"*+,./:;<=>?[\\]|\x7f");
        want.sort_unstable();
        assert_eq!(reserved, want);
        // Above ASCII is a code page's, which the field does not record.
        assert!(!(0x80..=0xff).any(is_reserved_short_byte));
        // The first byte's two rules.
        assert!(!is_reserved_short_byte_at(NAME_LEADING_E5, 0));
        assert!(is_reserved_short_byte_at(NAME_LEADING_E5, 1));
        assert!(is_reserved_short_byte_at(b' ', 0));
        assert!(!is_reserved_short_byte_at(b' ', 7), "padding");
    }

    #[test]
    fn a_name_that_is_already_a_short_name_is_stored_as_one() {
        // The property that keeps an ESP's own paths to one entry each, and the only case in
        // which no long name is written at all.
        for name in ["BOOTX64.EFI", "MAKEFILE", "A", "README.TXT", "X.Y"] {
            assert!(
                !needs_lfn(name),
                "{name} was given a long name it does not need"
            );
            assert_eq!(render(&assemble_of(name)), name);
        }
    }

    /// The eleven-byte field `name` is stored in.
    fn assemble_of(name: &str) -> [u8; SHORT_NAME_LEN] {
        DirNames::new().place(name.as_bytes()).expect("place").short
    }

    #[test]
    fn the_derivation_folds_strips_substitutes_and_truncates() {
        // Each rule of the derivation, one at a time, pinned rather than inherited. A name
        // that loses nothing but the case of its letters is its own short name, and one that
        // loses anything else carries a numeric tail, as the pinned `mcopy` names both
        // (observed).
        assert_eq!(short_of("readme.txt"), "README  TXT");
        assert_eq!(short_of("Makefile"), "MAKEFILE   ");
        // Longer than the field: the base truncates and so does the extension.
        assert_eq!(short_of("configuration.yaml"), "CONFIG~1YAM");
        // Dots inside the name are dropped and the last one is the separator.
        assert_eq!(short_of("archive.tar.gz"), "ARCHIV~1GZ ");
        // Spaces are dropped rather than substituted: a trailing one is padding, so an
        // embedded one would make the field ambiguous.
        assert_eq!(short_of("my file.txt"), "MYFILE~1TXT");
        // A character the short field cannot hold but a long name can.
        assert_eq!(short_of("a+b,c;d.txt"), "A_B_C_~1TXT");
        // A leading dot does not begin an extension.
        assert_eq!(short_of(".config"), "CONFIG~1   ");
        assert_eq!(short_of(".gitignore"), "GITIGN~1   ");
        // Not ASCII: one underscore per character, not per byte.
        assert_eq!(short_of("é.txt"), "_~1     TXT");
        assert_eq!(short_of("日本語.txt"), "___~1   TXT");
        // The leading strip runs before the separator is looked for, so a name whose only
        // dots are leading ones has no extension at all rather than an empty base.
        assert_eq!(short_of(". .txt"), "TXT~1      ");
        // Every one of these needed a long name, which is the other half of the claim.
        for name in [
            "readme.txt",
            "Makefile",
            "configuration.yaml",
            "archive.tar.gz",
            "my file.txt",
            ".config",
            "é.txt",
        ] {
            assert!(needs_lfn(name), "{name} lost its name to the short form");
        }
    }

    #[test]
    fn a_collision_takes_the_next_numeric_tail_in_the_order_it_is_offered() {
        // Deterministic given the order, and the model sorts by path before it places
        // anything — which is what makes two formats of one tree byte-identical.
        // All three shorten to `ALONGFIL` before any tail, which is what makes them collide:
        // the spaces are dropped and the first eight characters of what is left agree. None
        // is its own short name, so each takes a tail.
        let mut dir = DirNames::new();
        let names = [
            "A Long File Name.txt",
            "A Long File Name Also.txt",
            "A Long File Number Three.txt",
        ];
        let shorts: Vec<String> = names
            .iter()
            .map(|n| {
                String::from_utf8(dir.place(n.as_bytes()).expect("place").short.to_vec())
                    .expect("ASCII")
            })
            .collect();
        assert_eq!(shorts, ["ALONGF~1TXT", "ALONGF~2TXT", "ALONGF~3TXT"]);

        // Offered in a different order they take the tails in *that* order, so the numbering
        // is a function of the sequence and of nothing hidden — and the model's sort by path
        // is what fixes the sequence.
        let mut reversed = DirNames::new();
        assert_eq!(
            &reversed.place(names[2].as_bytes()).expect("place").short,
            b"ALONGF~1TXT"
        );
        assert_eq!(
            &reversed.place(names[0].as_bytes()).expect("place").short,
            b"ALONGF~2TXT"
        );
    }

    /// The tail a search from `~1` gives, which is what the numbering is defined as.
    fn searched(
        used: &mut HashSet<[u8; SHORT_NAME_LEN]>,
        base: &[u8],
        ext: &[u8],
    ) -> [u8; SHORT_NAME_LEN] {
        (1..=MAX_TAIL)
            .map(|n| {
                let tail = format!("~{n}");
                let keep = base.len().min(BASE_LEN - tail.len());
                assemble(&[&base[..keep], tail.as_bytes()].concat(), ext)
            })
            .find(|candidate| used.insert(*candidate))
            .expect("a tail left")
    }

    #[test]
    fn a_tail_is_the_first_one_free_whatever_was_placed_before_it() {
        // The numbering goes into the image, so where the search starts may not decide where it
        // ends. Every name here is placed against a search from the beginning: stems alike in
        // all eight characters and in fewer, so a tail with another digit brings them into one
        // set; short stems, which keep all of themselves; extensions, which are sets of their
        // own; and names that are themselves a tail of one of those stems, placed before,
        // between and after the names that would have taken it.
        let mut offered: Vec<String> = Vec::new();
        for i in 0..1500 {
            offered.push(format!("log-file-{i:04}.txt"));
            offered.push(format!("log-fil{}-{i:04}.txt", i % 7));
            match i % 10 {
                0 => offered.push(format!("ab {i}")),
                1 => offered.push(format!("log-file-{i:04}.dat")),
                2 => offered.push(format!("LOG-FI~{}.TXT", i % 9 + 1)),
                3 => offered.push(format!("LOG-F~{}.TXT", 10 + i % 90)),
                4 => offered.push(format!("LOG-~{}.TXT", 100 + i % 900)),
                5 => offered.push(format!("LOG~{}.TXT", 1000 + i)),
                6 => offered.push(format!("AB~{i}")),
                7 => offered.push(format!("stem{:04}-{i}.x", i / 2)),
                8 => offered.push(format!("stem{:04}-{i}.x", i / 2)),
                _ => {}
            }
        }
        let mut names = DirNames::new();
        let mut used = HashSet::new();
        let mut tailed = 0;
        for name in &offered {
            let (base, ext) = stem(name);
            let plain = assemble(&base, &ext);
            let own = render(&plain).eq_ignore_ascii_case(name);
            let want = if own && used.insert(plain) {
                plain
            } else {
                tailed += 1;
                searched(&mut used, &base, &ext)
            };
            let placed = names
                .place(name.as_bytes())
                .expect("a name the format holds");
            assert_eq!(placed.short, want, "{name}");
        }
        assert!(tailed > 3000, "{tailed}");
    }

    #[test]
    fn a_directory_of_names_that_shorten_alike_costs_what_it_holds() {
        // One prefix, the shape a directory of logs has, and many stems that shorten alike only
        // once a tail takes their last characters. Asked after from `~1` for every name, either
        // is a count of tails that grows with the square of the names.
        for (shape, name) in [
            (
                "one stem",
                (|i| format!("log-file-{i:06}.txt")) as fn(usize) -> String,
            ),
            ("many stems", |i| format!("l{:07}-{i}.txt", i / 2)),
        ] {
            let mut names = DirNames::new();
            let count = 4000;
            for i in 0..count {
                names
                    .place(name(i).as_bytes())
                    .expect("a name the format holds");
            }
            assert!(
                names.asked <= 2 * count as u64,
                "{shape}: {} tails asked after over {count} names",
                names.asked
            );
        }
    }

    #[test]
    fn a_literal_short_name_takes_the_slot_a_tail_would_have_used() {
        // Otherwise a generated `ALONGF~1TXT` would shadow a file genuinely called that, and
        // a lookup of the literal name would find two entries.
        let mut dir = DirNames::new();
        assert_eq!(
            &dir.place(b"ALONGF~1.TXT").expect("place").short,
            b"ALONGF~1TXT"
        );
        // A name that shortens reaches for a tail, and `~1` is the literal file's, so it
        // passes to `~2`.
        let placed = dir.place(b"A Long File Name.txt").expect("place");
        assert_eq!(
            &placed.short, b"ALONGF~2TXT",
            "the taken tail was not skipped"
        );
        let next = dir.place(b"A Long File Name Also.txt").expect("place");
        assert_eq!(&next.short, b"ALONGF~3TXT");
    }

    #[test]
    fn a_short_name_held_for_its_entry_is_passed_over_before_the_entry_is_placed() {
        // The same directory in the order a sort gives it: the name that shortens comes
        // first, and the field the literal file is named is held for it all the same.
        let literal = own_short_name(b"alongf~1.txt").expect("a short name up to its case");
        assert_eq!(&literal, b"ALONGF~1TXT");
        let mut dir = DirNames::reserving(HashSet::from([literal]));
        assert_eq!(
            &dir.place(b"A Long File Name.txt").expect("place").short,
            b"ALONGF~2TXT"
        );
        let own = dir.place(b"alongf~1.txt").expect("place");
        assert_eq!(&own.short, b"ALONGF~1TXT");
        assert!(own.long.is_some(), "its lower case is kept in a long name");
    }

    #[test]
    fn a_name_is_its_own_short_name_only_up_to_the_case_of_its_letters() {
        for (name, own) in [
            ("README.TXT", true),
            ("ReadMe.txt", true),
            ("config", true),
            ("DOCUME~1.PDF", true),
            // Shortened, stripped, substituted or cut: each loses more than case.
            ("document (1).pdf", false),
            (".config", false),
            ("a b.txt", false),
            ("a+b.txt", false),
            ("configuration.yaml", false),
            ("archive.tar.gz", false),
            ("é.txt", false),
            // A name the format refuses has no short name to hold.
            ("a:b", false),
            ("..", false),
        ] {
            assert_eq!(own_short_name(name.as_bytes()).is_some(), own, "{name}");
        }
    }

    #[test]
    fn the_tail_shortens_the_base_rather_than_overflowing_the_field() {
        let mut dir = DirNames::new();
        dir.place(b"document.txt").expect("place");
        // `~9` costs two characters of an eight-character base, and the field never grows.
        for expected in [b"DOCUME~1TXT", b"DOCUME~2TXT"] {
            let short = dir.place(b"document.txt").expect("place").short;
            assert_eq!(&short, expected);
            assert_eq!(short.len(), SHORT_NAME_LEN);
        }
        // A base shorter than the room the tail leaves keeps all of itself.
        let mut short_base = DirNames::new();
        short_base.place(b"ab").expect("place");
        assert_eq!(
            &short_base.place(b"ab").expect("place").short,
            b"AB~1       "
        );
    }

    #[test]
    fn a_name_the_format_cannot_represent_is_refused_rather_than_substituted() {
        // A renamed file is not the file that was asked for, so none of these is a fidelity
        // loss to be recorded — each is a refusal.
        let mut dir = DirNames::new();
        for (name, want) in [
            (&b"a/b"[..], NameError::ForbiddenCharacter { ch: '/' }),
            (b"a:b", NameError::ForbiddenCharacter { ch: ':' }),
            (b"a*b", NameError::ForbiddenCharacter { ch: '*' }),
            (b"a?b", NameError::ForbiddenCharacter { ch: '?' }),
            (b"a\\b", NameError::ForbiddenCharacter { ch: '\\' }),
            (b"a|b", NameError::ForbiddenCharacter { ch: '|' }),
            (b"a\"b", NameError::ForbiddenCharacter { ch: '"' }),
            (b"a<b", NameError::ForbiddenCharacter { ch: '<' }),
            (b"a>b", NameError::ForbiddenCharacter { ch: '>' }),
            (b"a\tb", NameError::ForbiddenCharacter { ch: '\t' }),
            (b"", NameError::Empty),
            (b"trailing.", NameError::TrailingDotOrSpace),
            (b"trailing ", NameError::TrailingDotOrSpace),
        ] {
            assert_eq!(
                dir.place(name),
                Err(want),
                "{} was accepted",
                String::from_utf8_lossy(name)
            );
        }
        // A byte string that is not text has no UTF-16 form, which a POSIX path may well be.
        assert_eq!(dir.place(&[0xFF, 0xFE]), Err(NameError::NotUtf8));
        // And a name past what the entries hold.
        let long = "x".repeat(MAX_NAME_UNITS + 1);
        assert_eq!(
            dir.place(long.as_bytes()),
            Err(NameError::TooLong {
                units: MAX_NAME_UNITS + 1,
                limit: MAX_NAME_UNITS
            })
        );
        // Exactly at the limit is held, which is the boundary that matters.
        assert!(dir.place("x".repeat(MAX_NAME_UNITS).as_bytes()).is_ok());

        // The characters a long name holds and a short name does not are substituted rather
        // than refused, because the long name still carries the truth.
        assert!(dir.place(b"a+b=c[d].txt").is_ok());
    }

    #[test]
    fn a_long_name_is_chunked_backwards_and_every_chunk_carries_the_checksum() {
        // The one ordering in the format that reads wrong if transcribed from prose: the
        // entries precede the name they belong to and run in reverse, so the flagged one is
        // written first and holds the name's *final* characters.
        let placed = DirNames::new()
            .place("A Long File Name.txt".as_bytes())
            .expect("place");
        let entries = placed.lfn_entries();
        assert_eq!(entries.len(), 2, "twenty characters spans two entries");
        assert_eq!(entries[0].order, 2 | LFN_LAST_ENTRY);
        assert_eq!(entries[1].order, 1);
        let checksum = lfn_checksum(&placed.short);
        assert!(entries.iter().all(|e| e.checksum == checksum));

        // Reassembled forwards, the entries are the name: the first written holds the tail.
        let mut units: Vec<u16> = Vec::new();
        for entry in entries.iter().rev() {
            units.extend(
                entry
                    .name
                    .iter()
                    .take_while(|&&u| u != 0 && u != LFN_PADDING),
            );
        }
        assert_eq!(
            String::from_utf16(&units).expect("utf16"),
            "A Long File Name.txt"
        );
    }

    #[test]
    fn a_name_that_fills_its_last_entry_gets_no_terminator() {
        // Thirteen characters exactly: the format says a name that fills the entry is not
        // terminated, and a reader that expected one would truncate the name by a character.
        let placed = DirNames::new().place(b"abcdefghijklm").expect("place");
        let entries = placed.lfn_entries();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].name.iter().all(|&u| u != 0 && u != LFN_PADDING));

        // One shorter leaves a single zero and then padding, which is the other half.
        let placed = DirNames::new().place(b"abcdefghijkl").expect("place");
        let entry = placed.lfn_entries()[0];
        assert_eq!(entry.name[12], 0);
        let placed = DirNames::new().place(b"abcdefghijk").expect("place");
        let entry = placed.lfn_entries()[0];
        assert_eq!(entry.name[11], 0);
        assert_eq!(entry.name[12], LFN_PADDING);
    }

    #[test]
    fn a_name_spans_the_entries_its_length_needs_and_the_slots_say_so() {
        for (units, entries) in [
            (1usize, 1usize),
            (13, 1),
            (14, 2),
            (26, 2),
            (27, 3),
            (255, 20),
        ] {
            let placed = DirNames::new()
                .place("x".repeat(units).as_bytes())
                .expect("place");
            assert_eq!(placed.lfn_entries().len(), entries, "{units} characters");
            assert_eq!(placed.slots(), entries + 1);
        }
        // A name stored as its own short name occupies one slot and no long-name entries.
        let placed = DirNames::new().place(b"BOOTX64.EFI").expect("place");
        assert!(placed.lfn_entries().is_empty());
        assert_eq!(placed.slots(), 1);
    }

    #[test]
    fn a_character_outside_the_basic_plane_survives_as_its_surrogate_pair() {
        // Two code units for one character, which is what the entries store — so a name is
        // capped in units rather than in characters.
        let placed = DirNames::new()
            .place("\u{1F980}.rs".as_bytes())
            .expect("place");
        let units = placed.long.expect("a long name");
        assert_eq!(units.len(), 5, "one surrogate pair, a dot, and two letters");
        assert_eq!(String::from_utf16(&units).expect("utf16"), "\u{1F980}.rs");
        assert_eq!(&placed.short, b"_~1     RS ");
    }

    #[test]
    fn two_names_a_driver_cannot_tell_apart_fold_to_one() {
        // The comparison the model refuses a directory on. A FAT lookup is case-insensitive,
        // so these are one name however distinct the source considered them.
        assert_eq!(folded(b"readme.txt"), folded(b"README.TXT"));
        assert_eq!(folded(b"MixedCase"), folded(b"mIXEDcASE"));
        assert_ne!(folded(b"readme.txt"), folded(b"readme.md"));
        // The folding is Unicode's, which errs toward refusing a pair whose distinctness
        // would depend on the code page a driver was mounted with.
        assert_eq!(folded("Ä.txt".as_bytes()), folded("ä.txt".as_bytes()));
        // Through both cases: two letters with one capital are one name to a comparison made
        // in upper case, and stay two when only lower-cased.
        for (one, other) in [
            ("\u{131}", "i"),
            ("\u{17f}", "s"),
            ("\u{b5}", "\u{3bc}"),
            ("\u{3c2}", "\u{3c3}"),
        ] {
            assert_ne!(one.to_lowercase(), other.to_lowercase());
            assert_eq!(
                folded(one.as_bytes()),
                folded(other.as_bytes()),
                "{one} {other}"
            );
        }
        // A letter whose capital is two characters keeps its own, as a driver's table does.
        assert_ne!(folded("Stra\u{df}e".as_bytes()), folded(b"STRASSE"));
        // A name with no text form has no folded form, and is refused by `place` anyway.
        assert_eq!(folded(&[0xFF]), None);
    }
}
