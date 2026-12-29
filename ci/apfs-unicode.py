#!/usr/bin/env python3
"""Generate the Unicode tables APFS names are compared with: the `ferrosys-ucd` crate's root.

    ci/apfs-unicode.py UCD-DIR > crates/ferrosys-ucd/src/lib.rs

UCD-DIR holds UnicodeData.txt, CaseFolding.txt and DerivedAge.txt of one Unicode version, as
unicode.org publishes them under https://www.unicode.org/Public/<version>/ucd/. The output is
a lookup over each of four sorted tables:

- every code point's full canonical decomposition, expanded to the end so a lookup takes one
  step (Hangul syllables are decomposed by the Unicode Standard's arithmetic, section 3.12,
  and are not listed);
- every code point's nonzero canonical combining class;
- every code point's full case folding, statuses C and F;
- every range of assigned code points, with the version that assigned them, adjacent ranges of
  one version joined.

Every input is held to the SHA-256 of the file the tables were made from, pinned below, so
the tables regenerate from the same data rather than from whatever happens to be downloaded; a
new Unicode version is a change to the pins. The generated file records the version and every
digest. Its header carries
the Unicode License v3's copyright and permission notice whole, read from the crate's
LICENSE-UNICODE, since the notice is the one condition the license sets on copies of its data.
"""

import hashlib
import os
import re
import sys

# The Unicode Character Database 17.0.0's three files, as unicode.org publishes them.
PINNED = {
    "UnicodeData.txt": "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c",
    "CaseFolding.txt": "ff8d8fefbf123574205085d6714c36149eb946d717a0c585c27f0f4ef58c4183",
    "DerivedAge.txt": "f8ecdf768bdc210f201abd271d9bc587825618a86a7046a8146cc816393f1998",
}


def read(path):
    with open(path, "rb") as f:
        data = f.read()
    return data.decode("utf-8"), hashlib.sha256(data).hexdigest()


def flat(w, table, to, mapped, which):
    """Write `mapped`, from a code point to several, as two flat tables."""
    runs, targets = [], []
    for cp in sorted(mapped):
        runs.append((cp, len(targets), len(mapped[cp])))
        targets.extend(mapped[cp])
    w("")
    w(f"/// Every code point {which}, in code-point order, with where what it maps to")
    w(f"/// starts in [`{to}`] and how many code points that is.")
    w(f"static {table}: [(u32, u16, u8); {len(runs)}] = [")
    for cp, start, count in runs:
        w(f"    (0x{cp:X}, {start}, {count}),")
    w("];")
    w("")
    w(f"/// What each entry of [`{table}`] maps to, one after another.")
    w("#[rustfmt::skip]")
    w(f"static {to}: [u32; {len(targets)}] = [")
    line = "   "
    for cp in targets:
        if len(line) + len(f" 0x{cp:X},") > 100:
            w(line)
            line = "   "
        line += f" 0x{cp:X},"
    w(line)
    w("];")


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    ucd = argv[1]
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    notice, _ = read(os.path.join(root, "crates", "ferrosys-ucd", "LICENSE-UNICODE"))
    unicode_data, unicode_digest = read(os.path.join(ucd, "UnicodeData.txt"))
    case_folding, folding_digest = read(os.path.join(ucd, "CaseFolding.txt"))
    derived_age, age_digest = read(os.path.join(ucd, "DerivedAge.txt"))
    for name, digest in (
        ("UnicodeData.txt", unicode_digest),
        ("CaseFolding.txt", folding_digest),
        ("DerivedAge.txt", age_digest),
    ):
        if digest != PINNED[name]:
            raise SystemExit(
                f"{name} has SHA-256 {digest}, not the {PINNED[name]} the tables are pinned "
                "to; a new Unicode version is a change to PINNED"
            )
    version = re.search(r"CaseFolding-(\d+)\.(\d+)\.(\d+)\.txt", case_folding)
    if not version:
        raise SystemExit("CaseFolding.txt does not name its version")

    decomp, ccc = {}, {}
    for line in unicode_data.splitlines():
        p = line.split(";")
        cp = int(p[0], 16)
        if int(p[3]):
            ccc[cp] = int(p[3])
        if p[5] and not p[5].startswith("<"):
            decomp[cp] = [int(x, 16) for x in p[5].split()]

    def full(cp):
        if cp not in decomp:
            return [cp]
        out = []
        for c in decomp[cp]:
            out.extend(full(c))
        return out

    fold = {}
    for line in case_folding.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        code, status, mapping = [x.strip() for x in line.split(";")[:3]]
        if status in ("C", "F"):
            fold[int(code, 16)] = [int(x, 16) for x in mapping.split()]

    ages = []
    for line in derived_age.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        span, age = [x.strip() for x in line.split(";")]
        first, _, last = span.partition("..")
        age_major, age_minor = (int(x) for x in age.split("."))
        ages.append((int(first, 16), int(last or first, 16), age_major, age_minor))
    ages.sort()
    assigned = []
    for first, last, age_major, age_minor in ages:
        if assigned and assigned[-1][1] + 1 == first and assigned[-1][2:] == (age_major, age_minor):
            assigned[-1] = (assigned[-1][0], last, age_major, age_minor)
        else:
            assigned.append((first, last, age_major, age_minor))

    major, minor, update = version.groups()
    out = []
    w = out.append
    w("//! The Unicode Character Database tables that ferrosys uses to compare APFS names.")
    w("//!")
    w("//! Two names on an APFS volume are the same if their canonical decompositions are equal. On a")
    w("//! volume that folds case, the decomposition is case-folded and decomposed again first. The volume")
    w("//! stores each directory entry under a hash of that form. The rules are in")
    w("//! [`ferrosys`](https://crates.io/crates/ferrosys), whose `apfs` feature depends on this crate. The")
    w("//! data is in four tables, each looked up by code point:")
    w("//!")
    w("//! - [`decomposition`]: a code point's full canonical decomposition")
    w("//! - [`combining_class`]: a code point's canonical combining class")
    w("//! - [`case_folding`]: a code point's full case folding, statuses C and F")
    w("//! - [`assigned_in`]: the version of Unicode that assigned a code point")
    w("//!")
    w(f"//! `ci/apfs-unicode.py` generates them from the Unicode Character Database {major}.{minor}.{update}:")
    w(f"//! `UnicodeData.txt` (SHA-256 {unicode_digest}),")
    w(f"//! `CaseFolding.txt` (SHA-256 {folding_digest}) and")
    w(f"//! `DerivedAge.txt` (SHA-256 {age_digest}).")
    w("//! To change the tables, run it again. Do not edit this file.")
    w("//!")
    w("//! The data is under the Unicode License v3. Its copyright and permission notice follows, and")
    w("//! `LICENSE-UNICODE` has the same text.")
    w("//!")
    for line in notice.rstrip("\n").split("\n"):
        w(f"//! {line}".rstrip())
    w("")
    w("#![no_std]")
    w("#![forbid(unsafe_code)]")
    w("#![warn(missing_docs)]")
    w("")
    w("/// The crate's README, compiled as a doctest so the example on its front page is the example")
    w("/// this crate's lookups give. The item exists only while rustdoc is collecting doctests.")
    w("#[cfg(doctest)]")
    w('#[doc = include_str!("../README.md")]')
    w("struct Readme;")
    w("")
    w("/// The code points `cp` decomposes to, its canonical decomposition taken as far as it goes, or")
    w("/// `None` where it is its own decomposition. A Hangul syllable decomposes by arithmetic, which")
    w("/// this leaves to the caller: it is `None` for one.")
    w("#[must_use]")
    w("pub fn decomposition(cp: u32) -> Option<&'static [u32]> {")
    w("    mapped(&DECOMPOSITION, &DECOMPOSED, cp)")
    w("}")
    w("")
    w("/// The code points `cp` folds to, by its full case folding, statuses C and F, or `None` where it")
    w("/// folds to itself.")
    w("#[must_use]")
    w("pub fn case_folding(cp: u32) -> Option<&'static [u32]> {")
    w("    mapped(&CASE_FOLDING, &FOLDED, cp)")
    w("}")
    w("")
    w("/// The canonical combining class of `cp`, which is zero for most.")
    w("#[must_use]")
    w("pub fn combining_class(cp: u32) -> u8 {")
    w("    COMBINING_CLASS")
    w("        .binary_search_by_key(&cp, |&(c, _)| c)")
    w("        .map_or(0, |at| COMBINING_CLASS[at].1)")
    w("}")
    w("")
    w("/// The version of Unicode that assigned `cp`, as its major and minor numbers, or `None` for a")
    w(f"/// code point {major}.{minor} leaves unassigned.")
    w("#[must_use]")
    w("pub fn assigned_in(cp: u32) -> Option<(u8, u8)> {")
    w("    let at = ASSIGNED.partition_point(|&(_, last, _, _)| last < cp);")
    w("    let &(first, _, major, minor) = ASSIGNED.get(at)?;")
    w("    (first <= cp).then_some((major, minor))")
    w("}")
    w("")
    w("/// What `table` maps `cp` to: a run of `to`, by where it starts and how many it has.")
    w("fn mapped(table: &[(u32, u16, u8)], to: &'static [u32], cp: u32) -> Option<&'static [u32]> {")
    w("    let at = table.binary_search_by_key(&cp, |&(c, _, _)| c).ok()?;")
    w("    let (_, start, len) = table[at];")
    w("    to.get(usize::from(start)..)?.get(..usize::from(len))")
    w("}")
    flat(w, "DECOMPOSITION", "DECOMPOSED", {cp: full(cp) for cp in decomp},
         "with a canonical decomposition")
    flat(w, "CASE_FOLDING", "FOLDED", fold, "that folds to something else")
    w("")
    w("/// Every code point whose canonical combining class is not zero, with the class, in")
    w("/// code-point order.")
    w(f"static COMBINING_CLASS: [(u32, u8); {len(ccc)}] = [")
    for cp in sorted(ccc):
        w(f"    (0x{cp:X}, {ccc[cp]}),")
    w("];")
    w("")
    w("/// Every range of assigned code points, first and last, with the major and minor version")
    w("/// of Unicode that assigned them, in code-point order.")
    w(f"static ASSIGNED: [(u32, u32, u8, u8); {len(assigned)}] = [")
    for first, last, age_major, age_minor in assigned:
        w(f"    (0x{first:X}, 0x{last:X}, {age_major}, {age_minor}),")
    w("];")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(sys.argv)
